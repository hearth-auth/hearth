use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::audit::{AuditAction, AuditContext, AuditMetadata};
use crate::core::{ClientId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::tokens::SigningKey;
use crate::identity::types::{CreateRealmRequest, Realm, RealmStatus, UpdateRealmRequest};

use super::realm_cascade::RunningDelete;
use super::retired_keys::KeyFamily;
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

    pub(super) fn require_active_or_restoring_realm(
        &self,
        realm_id: &RealmId,
    ) -> Result<(), IdentityError> {
        let restoring = self
            .get_realm(realm_id)?
            .is_some_and(|realm| realm.restore_unfinished());
        if restoring {
            return Ok(());
        }
        self.require_active_realm(realm_id)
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

impl RealmEngine for EmbeddedIdentityEngine {
    fn create_realm(&self, request: &CreateRealmRequest) -> Result<Realm, IdentityError> {
        if request.name == keys::SYSTEM_REALM_NAME {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_realm",
            });
        }
        super::validation::validate_realm_name(&request.name)?;

        let name_lower = request.name.to_ascii_lowercase();
        if self.config.reserved_slugs.iter().any(|r| r == &name_lower) {
            return Err(IdentityError::ReservedSlug {
                slug: request.name.clone(),
            });
        }

        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        if self.get_realm_by_name(&request.name)?.is_some() {
            return Err(IdentityError::DuplicateRealmName);
        }

        let sys_realm = keys::system_realm_id();
        let cooldown_key = keys::encode_realm_slug_reservation(&request.name);
        if let Some(bytes) = self
            .storage
            .get(&sys_realm, &cooldown_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(reservation) = serde_json::from_slice::<StoredSlugReservation>(&bytes) {
                let now_micros = self.clock.now().as_micros();
                if now_micros < reservation.expires_at_micros {
                    return Err(IdentityError::SlugInCooldown {
                        slug: request.name.clone(),
                    });
                }
                let _ = self.storage.delete(&sys_realm, &cooldown_key);
            }
        }

        let now = self.clock.now();
        let realm_id = RealmId::generate();
        let config = request.config.clone().unwrap_or_default();

        if let Some(ref wh) = config.pre_token_webhook {
            wh.validate()
                .map_err(|reason| IdentityError::InvalidInput { reason })?;
        }
        if let Some(ref wh) = config.approval_webhook {
            wh.validate()
                .map_err(|reason| IdentityError::InvalidInput { reason })?;
        }
        self.check_realm_argon2_floor(&config)?;

        let realm_signing_key = SigningKey::generate()?;

        let realm = Realm::new(
            realm_id.clone(),
            request.name.clone(),
            RealmStatus::Active,
            config,
            now,
            now,
        );
        let realm_bytes = Self::serialize_realm(&realm)?;
        let realm_key = keys::encode_realm_id(&realm_id);
        let key_storage_key = keys::encode_realm_signing_key(&realm_id);
        let key_plaintext = Zeroizing::new(realm_signing_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let key_stored = crate::identity::key_encryption::wrap_key(&key_plaintext, kek)?;

        let name_key = keys::encode_realm_name(&request.name);
        let name_value = realm_id.as_uuid().as_bytes().to_vec();

        self.storage
            .put_batch(
                &sys_realm,
                &[
                    (realm_key, realm_bytes),
                    (key_storage_key, key_stored),
                    (name_key, name_value),
                ],
            )
            .map_err(Self::storage_err)?;

        self.realm_signing_keys
            .insert(&realm_id, Arc::new(realm_signing_key));

        {
            let id = realm_id.clone();
            self.publish_control(Some(control::ControlOp::SetRealmStatus(
                id,
                RealmStatus::Active,
            )));
        }

        self.record_audit(
            &realm_id,
            None,
            AuditAction::RealmCreated,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;

        Ok(realm)
    }

    fn get_realm(&self, realm_id: &RealmId) -> Result<Option<Realm>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(realm_id);
        let bytes = self
            .storage
            .get(&sys_realm, &realm_key)
            .map_err(Self::storage_err)?;
        match bytes {
            Some(b) => Ok(Some(Self::deserialize_realm(&b)?)),
            None => Ok(None),
        }
    }

    fn get_realm_by_name(&self, name: &str) -> Result<Option<Realm>, IdentityError> {
        if name == keys::SYSTEM_REALM_NAME {
            return Ok(None);
        }
        let sys_realm = keys::system_realm_id();
        let name_key = keys::encode_realm_name(name);
        let id_bytes = self
            .storage
            .get(&sys_realm, &name_key)
            .map_err(Self::storage_err)?;
        match id_bytes {
            Some(b) => {
                if b.len() != 16 {
                    return Err(IdentityError::Serialization {
                        reason: "realm name index value has invalid length".to_string(),
                    });
                }
                let uuid =
                    uuid::Uuid::from_slice(&b).map_err(|e| IdentityError::Serialization {
                        reason: format!("invalid UUID in realm name index: {e}"),
                    })?;
                self.get_realm(&RealmId::new(uuid))
            }
            None => Ok(None),
        }
    }

    fn effective_mfa_requirement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: Option<&ClientId>,
    ) -> Result<bool, IdentityError> {
        crate::identity::mfa_policy::effective_mfa_requirement(
            self,
            realm_id,
            user_id,
            client_id,
            |config| self.role_requires_mfa(realm_id, user_id, config),
        )
    }

    fn apply_system_realm_mfa_required(&self, required: bool) -> Result<bool, IdentityError> {
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");
        let sys_realm = keys::system_realm_id();
        let mut realm = self
            .get_realm(&sys_realm)?
            .ok_or(IdentityError::RealmNotFound)?;
        let setting = crate::identity::MfaSetting::from(Some(required));
        if realm.config().mfa_required == setting {
            return Ok(false);
        }
        let previous = crate::identity::realm_requires_mfa(realm.config());
        let mut config = realm.config().clone();
        config.mfa_required = setting;
        realm.set_config(config);
        realm.set_updated_at(self.clock.now());
        let realm_bytes = Self::serialize_realm(&realm)?;
        self.storage
            .put(&sys_realm, &keys::encode_realm_id(&sys_realm), &realm_bytes)
            .map_err(Self::storage_err)?;
        if previous != required {
            self.record_mfa_requirement_changed(&sys_realm, None, previous, required)?;
        }
        Ok(true)
    }

    fn set_realm_suspended(
        &self,
        realm_id: &RealmId,
        suspended: bool,
        audit_ctx: &AuditContext,
    ) -> Result<(RealmStatus, Realm), IdentityError> {
        let (status, operation) = if suspended {
            (RealmStatus::Suspended, "suspend_realm")
        } else {
            (RealmStatus::Active, "unsuspend_realm")
        };
        let request = UpdateRealmRequest {
            status: Some(status),
            ..UpdateRealmRequest::default()
        };
        self.update_realm_impl(
            realm_id,
            &request,
            operation,
            Some(audit_ctx),
            |realm| match realm.status() {
                RealmStatus::Active | RealmStatus::Suspended => Ok(()),
                _ => Err(IdentityError::RealmArchived),
            },
        )
    }

    fn delete_realm(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "delete_realm",
            });
        }

        let ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");
        let Some(running) = RunningDelete::start(&self.running_realm_deletes, realm_id) else {
            return Ok(());
        };

        let existing_realm = self.get_realm(realm_id)?;
        let realm_exists = existing_realm.is_some();

        if let Some(ref realm) = existing_realm {
            if !matches!(
                realm.status(),
                RealmStatus::Archived | RealmStatus::DeletingInProgress
            ) {
                return Err(IdentityError::RealmNotArchived);
            }
        }

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(realm_id);

        if realm_exists {
            if let Some(ref t) = existing_realm {
                let mut in_progress = t.clone();
                in_progress.set_status(RealmStatus::DeletingInProgress);
                let in_progress_bytes =
                    serde_json::to_vec(&in_progress).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                self.storage
                    .put(&sys_realm, &realm_key, &in_progress_bytes)
                    .map_err(Self::storage_err)?;
                let id = realm_id.clone();
                self.publish_control(Some(control::ControlOp::SetRealmStatus(
                    id,
                    RealmStatus::DeletingInProgress,
                )));
            }
        }

        drop(ops_guard);

        self.flush_token_claims_cache();

        self.purge_realm_caches(realm_id);

        let cascade_count = self.estimate_cascade_count(realm_id);
        let chunk_size = self.config.cascade_chunk_size;
        let background_threshold = self.config.cascade_background_threshold;
        let now_micros = self.clock.now().as_micros();
        let slug_cooldown_secs = self.config.slug_cooldown_secs;

        if cascade_count > background_threshold {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                self.spawn_realm_cascade(
                    &handle,
                    realm_id,
                    existing_realm.as_ref(),
                    cascade_count,
                    now_micros,
                    running,
                );

                return Ok(());
            }
        }

        let cascade_work_done = Self::run_realm_cascade(
            &self.storage,
            realm_id,
            existing_realm.as_ref(),
            chunk_size,
            now_micros,
            slug_cooldown_secs,
        )?;

        {
            let id = realm_id.clone();
            self.realm_signing_keys.remove(&id);
            self.realm_retiring_keys.remove(&id);
            self.realm_id_token_rsa_keys.remove(&id);
            self.realm_id_token_rsa_retiring_keys.remove(&id);
            self.publish_control(Some(control::ControlOp::ForgetRealmStatus(id)));
        }
        self.purge_realm_caches(realm_id);
        self.audit.forget_realm(realm_id);
        if let Some(realm) = &existing_realm {
            Self::remove_realm_record(self.storage.as_ref(), realm)?;
        }

        if !realm_exists && !cascade_work_done {
            return Err(IdentityError::RealmNotFound);
        }

        self.record_audit(
            &sys_realm,
            None,
            AuditAction::RealmDeleted,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn list_realms(
        &self,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Realm>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_scan_prefix();
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut all: Vec<Realm> = Vec::new();
        for entry in &entries {
            let realm: Realm =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if keys::is_system_realm(realm.id()) {
                continue;
            }
            all.push(realm);
        }

        let total = all.len() as u64;
        let start = usize::try_from(page.offset)
            .unwrap_or(usize::MAX)
            .min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn search_realms(
        &self,
        query: &str,
        page: &crate::core::PageRequest,
        sort_field: Option<crate::identity::search::RealmSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<crate::core::PagedResult<Realm>, IdentityError> {
        use crate::identity::search::{RealmSortField, SearchQuery, SortDir};

        let matcher = SearchQuery::compile(query);
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut all: Vec<Realm> = Vec::new();
        for entry in &entries {
            let realm: Realm =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if keys::is_system_realm(realm.id()) {
                continue;
            }
            if matcher.matches(realm.name()) {
                all.push(realm);
            }
        }

        if let Some(field) = sort_field {
            all.sort_by(|a, b| {
                let ord = match field {
                    RealmSortField::Name => a.name().cmp(b.name()),
                    RealmSortField::Status => {
                        fn rank(s: crate::identity::types::RealmStatus) -> u8 {
                            use crate::identity::types::RealmStatus;
                            match s {
                                RealmStatus::Active => 0,
                                RealmStatus::Suspended => 1,
                                RealmStatus::Archived => 2,
                                RealmStatus::DeletingInProgress => 3,
                            }
                        }
                        rank(a.status()).cmp(&rank(b.status()))
                    }
                    RealmSortField::Created => a.created_at().cmp(&b.created_at()),
                };
                if sort_dir == SortDir::Desc {
                    ord.reverse()
                } else {
                    ord
                }
            });
        }

        let total = all.len() as u64;
        let start = usize::try_from(page.offset)
            .unwrap_or(usize::MAX)
            .min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn check_realm_network_policy(
        &self,
        realm_id: &RealmId,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError> {
        let Some(ip) = client_ip.and_then(|s| s.parse::<std::net::IpAddr>().ok()) else {
            return Ok(());
        };
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(());
        };
        match realm.config().cidr_policy.as_ref() {
            Some(policy) if crate::abuse::runtime::cidr_policy_denies(policy, ip) => {
                Err(IdentityError::Unauthorized)
            }
            _ => Ok(()),
        }
    }

    fn import_realm(
        &self,
        request: &CreateRealmRequest,
        requested_id: Option<RealmId>,
        signing_key_pkcs8: Option<&[u8]>,
        status_after_restore: Option<RealmStatus>,
    ) -> Result<Realm, IdentityError> {
        if request.name == keys::SYSTEM_REALM_NAME {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_realm",
            });
        }
        if let Some(ref id) = requested_id {
            if keys::is_system_realm(id) {
                return Err(IdentityError::SystemRealmProtected {
                    operation: "import_realm",
                });
            }
        }
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        let realm_id = requested_id.unwrap_or_else(RealmId::generate);

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(&realm_id);
        if self
            .storage
            .get(&sys_realm, &realm_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateRealmName);
        }
        if self.get_realm_by_name(&request.name)?.is_some() {
            return Err(IdentityError::DuplicateRealmName);
        }

        let now = self.clock.now();
        let config = request.config.clone().unwrap_or_default();
        let realm_signing_key = match signing_key_pkcs8 {
            Some(bytes) => SigningKey::from_pkcs8(bytes)?,
            None => SigningKey::generate()?,
        };
        self.refuse_rotated_away_active_key(
            &realm_id,
            KeyFamily::Ed25519,
            realm_signing_key.key_id(),
        )?;

        let mut realm = Realm::new(
            realm_id.clone(),
            request.name.clone(),
            status_after_restore.unwrap_or(RealmStatus::Active),
            config,
            now,
            now,
        );
        if status_after_restore.is_some() {
            realm = realm.restoring();
        }
        let realm_bytes = Self::serialize_realm(&realm)?;
        let key_storage_key = keys::encode_realm_signing_key(&realm_id);
        let key_plaintext = Zeroizing::new(realm_signing_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let key_stored = crate::identity::key_encryption::wrap_key(&key_plaintext, kek)?;

        let name_key = keys::encode_realm_name(&request.name);
        let name_value = realm_id.as_uuid().as_bytes().to_vec();

        self.storage
            .put_batch(
                &sys_realm,
                &[
                    (realm_key, realm_bytes),
                    (key_storage_key, key_stored),
                    (name_key, name_value),
                ],
            )
            .map_err(Self::storage_err)?;

        {
            let id = realm_id.clone();
            self.realm_signing_keys
                .insert(&id, Arc::new(realm_signing_key));
            self.publish_control(Some(control::ControlOp::SetRealmStatus(id, realm.status())));
        }

        self.record_audit(
            &realm_id,
            None,
            AuditAction::RealmCreated,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;

        Ok(realm)
    }

    fn finish_realm_restore(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");
        let mut realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        if realm.status() == RealmStatus::DeletingInProgress {
            return Err(IdentityError::RealmSuspended);
        }
        let Some(status) = realm.finish_restore() else {
            return Ok(());
        };
        self.storage
            .put(
                &keys::system_realm_id(),
                &keys::encode_realm_id(realm_id),
                &Self::serialize_realm(&realm)?,
            )
            .map_err(Self::storage_err)?;
        self.publish_control(Some(control::ControlOp::SetRealmStatus(
            realm_id.clone(),
            status,
        )));
        Ok(())
    }

    fn update_realm(
        &self,
        realm_id: &RealmId,
        request: &UpdateRealmRequest,
    ) -> Result<Realm, IdentityError> {
        self.update_realm_impl(realm_id, request, "update_realm", None, |_| Ok(()))
            .map(|(_, realm)| realm)
    }

    fn create_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::CreateCrossRealmPolicyRequest,
    ) -> Result<crate::identity::types::CrossRealmTrustPolicy, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.store_cross_realm_policy(realm_id, request)
    }

    fn get_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<Option<crate::identity::types::CrossRealmTrustPolicy>, IdentityError> {
        self.load_cross_realm_policy(realm_id, policy_id)
    }

    fn list_cross_realm_policies(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::types::CrossRealmTrustPolicy>, IdentityError> {
        self.load_cross_realm_policies(realm_id)
    }

    fn delete_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.remove_cross_realm_policy(realm_id, policy_id)
    }

    fn check_cross_realm_policy(
        &self,
        target_realm: &RealmId,
        source_realm: &RealmId,
        capability: &str,
    ) -> Result<bool, IdentityError> {
        self.cross_realm_policy_allows(target_realm, source_realm, capability)
    }
}
