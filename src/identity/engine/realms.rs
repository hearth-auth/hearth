use std::collections::HashMap;
use std::sync::atomic::Ordering;

use crate::audit::{AuditAction, AuditContext, AuditMetadata};
use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::types::{Realm, RealmStatus, UpdateRealmRequest};
use crate::identity::{keys, IdentityEngine};

use super::{audit_metadata, control, EmbeddedIdentityEngine};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredSlugReservation {
    pub(super) slug: String,
    pub(super) expires_at_micros: i64,
}

impl EmbeddedIdentityEngine {
    pub(super) fn check_allowed_auth_method(
        &self,
        realm_id: &RealmId,
        method: &'static str,
    ) -> Result<(), IdentityError> {
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if let Some(allowed) = realm.config().allowed_auth_methods.as_ref() {
                if !allowed.iter().any(|m| m == method) {
                    return Err(IdentityError::AuthMethodNotAllowed { method });
                }
            }
        }
        Ok(())
    }

    pub(super) fn purge_realm_caches(&self, realm_id: &RealmId) {
        self.session_cache_gen.fetch_add(1, Ordering::SeqCst);
        std::sync::atomic::fence(Ordering::SeqCst);
        let has_sessions = self
            .session_cache
            .load_full()
            .keys()
            .any(|(r, _)| r == realm_id);
        if has_sessions {
            self.session_cache.rcu(|map| {
                let mut m = HashMap::clone(map);
                m.retain(|(r, _), _| r != realm_id);
                m
            });
        }
        if let Ok(mut mfa) = self.mfa_dek_cache.lock() {
            mfa.remove(realm_id);
        }
        if let Ok(mut dummies) = self.dummy_hashes.lock() {
            dummies.remove(realm_id);
        }
        if let Ok(mut nonce) = self.dpop_nonce_cache.lock() {
            nonce.remove(realm_id);
        }
        self.realm_key_epoch.remove(realm_id);
    }

    pub(super) fn serialize_realm(realm: &Realm) -> Result<Vec<u8>, IdentityError> {
        serde_json::to_vec(realm).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }

    pub(super) fn deserialize_realm(bytes: &[u8]) -> Result<Realm, IdentityError> {
        serde_json::from_slice(bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }

    pub(super) fn system_realm_has_users(&self) -> Result<bool, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::user_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;
        Ok(!entries.is_empty())
    }

    pub(super) fn realm_issuer_url(&self, realm_id: &RealmId) -> String {
        let base = &self.config.oidc.issuer;
        match self.get_realm(realm_id) {
            Ok(Some(realm)) => format!("{base}/realms/{}", realm.name()),
            _ => base.clone(),
        }
    }

    pub(super) fn require_active_realm(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        match realm.status() {
            RealmStatus::Active => {}
            RealmStatus::DeletingInProgress => return Err(IdentityError::RealmSuspended),
            _ => return Err(IdentityError::RealmSuspended),
        }
        Ok(())
    }

    pub(super) fn check_resource_quota(
        &self,
        realm_id: &RealmId,
        resource: &'static str,
        prefix: &[u8],
        limit: u64,
    ) -> Result<(), IdentityError> {
        if limit == 0 {
            return Err(IdentityError::QuotaExceeded {
                resource,
                limit,
                current: 0,
            });
        }
        let current = self
            .storage
            .count_prefix(realm_id, prefix, limit)
            .unwrap_or(limit);
        if current >= limit {
            return Err(IdentityError::QuotaExceeded {
                resource,
                limit,
                current,
            });
        }
        Ok(())
    }
}

pub(super) fn realm_status_label(status: RealmStatus) -> &'static str {
    match status {
        RealmStatus::Active => "active",
        RealmStatus::Suspended => "suspended",
        RealmStatus::Archived => "archived",
        RealmStatus::DeletingInProgress => "deleting_in_progress",
    }
}

impl EmbeddedIdentityEngine {
    #[allow(clippy::too_many_lines)]
    pub(super) fn update_realm_impl(
        &self,
        realm_id: &RealmId,
        request: &UpdateRealmRequest,
        operation: &'static str,
        audit_ctx: Option<&AuditContext>,
        precondition: impl FnOnce(&Realm) -> Result<(), IdentityError>,
    ) -> Result<(RealmStatus, Realm), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected { operation });
        }
        if matches!(request.name.as_deref(), Some(n) if n == keys::SYSTEM_REALM_NAME) {
            return Err(IdentityError::SystemRealmProtected { operation });
        }
        if let Some(ref new_name) = request.name {
            super::validation::validate_realm_name(new_name)?;
        }
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");
        let mut realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;

        if realm.status() == RealmStatus::DeletingInProgress {
            return Err(IdentityError::RealmSuspended);
        }
        precondition(&realm)?;
        let previous_status = realm.status();
        let previous_mfa = crate::identity::realm_requires_mfa(realm.config());

        let now = self.clock.now();
        let old_name = realm.name().to_string();

        if let Some(ref config) = request.config {
            if let Some(ref wh) = config.pre_token_webhook {
                wh.validate()
                    .map_err(|reason| IdentityError::InvalidInput { reason })?;
            }
            if let Some(ref wh) = config.approval_webhook {
                wh.validate()
                    .map_err(|reason| IdentityError::InvalidInput { reason })?;
            }
            self.check_realm_argon2_floor(config)?;
        }

        if let Some(ref name) = request.name {
            realm.set_name(name.clone());
        }
        if let Some(status) = request.status {
            realm.set_status(status);
        }
        if let Some(ref config) = request.config {
            realm.set_config(config.clone());
        }
        realm.set_updated_at(now);

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(realm_id);
        let realm_bytes = Self::serialize_realm(&realm)?;

        if realm.name() == old_name {
            self.storage
                .put(&sys_realm, &realm_key, &realm_bytes)
                .map_err(Self::storage_err)?;
        } else {
            let old_name_key = keys::encode_realm_name(&old_name);
            let new_name_key = keys::encode_realm_name(realm.name());
            let name_value = realm_id.as_uuid().as_bytes().to_vec();
            self.storage
                .put_batch(
                    &sys_realm,
                    &[(realm_key, realm_bytes), (new_name_key, name_value)],
                )
                .map_err(Self::storage_err)?;
            let _ = self.storage.delete(&sys_realm, &old_name_key);
        }

        if request.status.is_some() {
            let id = realm_id.clone();
            let status = realm.status();
            self.publish_control(Some(control::ControlOp::SetRealmStatus(id, status)));
        }

        let attributed = audit_ctx.map(|ctx| {
            let mut metadata = ctx
                .metadata
                .clone()
                .unwrap_or_else(|| AuditMetadata::of(&audit_metadata::NoFields {}));
            if let Some(status) = request.status {
                metadata = metadata.with(&audit_metadata::RealmStatusChange {
                    previous_status: realm_status_label(previous_status),
                    status: realm_status_label(status),
                });
            }
            AuditContext {
                actor: ctx.actor.clone(),
                metadata: Some(metadata),
            }
        });
        self.record_audit(
            realm_id,
            attributed.as_ref(),
            AuditAction::RealmUpdated,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;
        self.audit_realm_mfa_change(realm_id, audit_ctx, previous_mfa, &realm)?;

        if matches!(
            request.status,
            Some(RealmStatus::Suspended | RealmStatus::Archived | RealmStatus::DeletingInProgress)
        ) {
            self.bulk_revoke_sessions(realm_id);
        }

        Ok((previous_status, realm))
    }
}
