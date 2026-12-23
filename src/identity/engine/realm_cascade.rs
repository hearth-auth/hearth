use std::ops::ControlFlow;
use std::sync::Arc;

use tokio::runtime::Handle;

use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::Realm;
use crate::storage::StorageEngine;

use super::{control, EmbeddedIdentityEngine, StoredSlugReservation};

impl EmbeddedIdentityEngine {
    pub(super) fn spawn_realm_cascade(
        &self,
        handle: &Handle,
        realm_id: &RealmId,
        existing_realm: Option<&Realm>,
        cascade_count: usize,
        now_micros: i64,
    ) {
        let chunk_size = self.config.cascade_chunk_size;
        let slug_cooldown_secs = self.config.slug_cooldown_secs;
        let storage = Arc::clone(&self.storage);
        let audit = Arc::clone(&self.audit);
        let realm_id_bg = realm_id.clone();
        let signing_keys = self.realm_signing_keys.clone();
        let retiring_keys = self.realm_retiring_keys.clone();
        let rsa_id_token_keys = self.realm_id_token_rsa_keys.clone();
        let rsa_id_token_retiring_keys = self.realm_id_token_rsa_retiring_keys.clone();
        let control = Arc::clone(&self.control);
        let existing_realm_bg = existing_realm.cloned();

        handle.spawn(async move {
            tracing::info!(
                realm_id = %realm_id_bg.as_uuid(),
                at_least = cascade_count,
                "delete_realm: backgrounding large cascade"
            );

            let sys = keys::system_realm_id();
            if let Err(e) = Self::run_realm_cascade(
                &storage,
                &realm_id_bg,
                existing_realm_bg.as_ref(),
                chunk_size,
                now_micros,
                slug_cooldown_secs,
            ) {
                tracing::warn!(
                    realm_id = %realm_id_bg.as_uuid(),
                    error = %e,
                    "delete_realm background: cascade failed; \
                     retry delete_realm to converge"
                );
            }

            let audit_event = crate::audit::CreateAuditEvent {
                realm_id: sys.clone(),
                actor: "system".to_string(),
                action: crate::audit::AuditAction::RealmDeleted,
                resource_type: "realm".to_string(),
                resource_id: realm_id_bg.as_uuid().to_string(),
                metadata: None,
            };
            let _ = audit.append(&audit_event);
            audit.forget_realm(&realm_id_bg);

            signing_keys.remove(&realm_id_bg);
            retiring_keys.remove(&realm_id_bg);
            rsa_id_token_keys.remove(&realm_id_bg);
            rsa_id_token_retiring_keys.remove(&realm_id_bg);
            control.apply(
                Some(control::ControlOp::ForgetRealmStatus(realm_id_bg.clone())),
                None,
            );

            tracing::info!(
                realm_id = %realm_id_bg.as_uuid(),
                "delete_realm: background cascade complete"
            );
        });
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn estimate_cascade_count(&self, realm_id: &RealmId) -> usize {
        let enough = self.config.cascade_background_threshold.saturating_add(1);
        let mut count = 0;
        let counted = self
            .storage
            .visit_keys(realm_id, &[], &[0xFF; 256], &mut |_| {
                count += 1;
                if count < enough {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            });
        counted.map_or(0, |()| count)
    }

    pub(super) fn sweep_realm_key_space(
        storage: &dyn StorageEngine,
        realm_id: &RealmId,
        chunk_size: usize,
    ) -> Result<usize, crate::storage::StorageError> {
        let chunk_size = chunk_size.max(1);
        let mut deleted = 0usize;
        let mut from = Vec::new();
        loop {
            let mut chunk = Vec::new();
            storage.visit_keys(realm_id, &from, &[0xFF; 256], &mut |key| {
                chunk.push(key.to_vec());
                if chunk.len() < chunk_size {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            })?;
            let Some(last) = chunk.last() else {
                return Ok(deleted);
            };
            from.clone_from(last);
            from.push(0);
            for key in &chunk {
                storage.delete(realm_id, key)?;
            }
            deleted += chunk.len();
        }
    }

    pub(super) fn run_realm_cascade(
        storage: &Arc<dyn StorageEngine>,
        realm_id: &RealmId,
        existing_realm: Option<&Realm>,
        chunk_size: usize,
        now_micros: i64,
        slug_cooldown_secs: u64,
    ) -> Result<bool, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let mut cascade_work_done = false;

        if let Some(realm) = existing_realm {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &keys::encode_realm_id(realm_id))
                .map_err(Self::storage_err)?;
            let _ = storage.delete(&sys_realm, &keys::encode_realm_name(realm.name()));
        }

        if Self::sweep_realm_key_space(storage.as_ref(), realm_id, chunk_size)
            .map_err(Self::storage_err)?
            > 0
        {
            cascade_work_done = true;
        }

        let anchor_key = crate::audit::keys::chain_anchor_key(realm_id);
        if storage
            .get(&sys_realm, &anchor_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &anchor_key)
                .map_err(Self::storage_err)?;
        }

        let saml_key_storage_key = keys::encode_realm_saml_key(realm_id);
        if storage
            .get(&sys_realm, &saml_key_storage_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &saml_key_storage_key)
                .map_err(Self::storage_err)?;
        }

        let key_storage_key = keys::encode_realm_signing_key(realm_id);
        if storage
            .get(&sys_realm, &key_storage_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &key_storage_key)
                .map_err(Self::storage_err)?;
        }

        let epoch_storage_key = keys::encode_realm_key_epoch(realm_id);
        if storage
            .get(&sys_realm, &epoch_storage_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &epoch_storage_key)
                .map_err(Self::storage_err)?;
        }

        if Self::purge_realm_retiring_keys(storage, realm_id, None) > 0 {
            cascade_work_done = true;
        }

        let rsa_key_storage_key = keys::encode_realm_id_token_rsa_key(realm_id);
        if storage
            .get(&sys_realm, &rsa_key_storage_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &rsa_key_storage_key)
                .map_err(Self::storage_err)?;
        }
        if Self::purge_realm_id_token_rsa_retiring_keys(storage, realm_id, None) > 0 {
            cascade_work_done = true;
        }

        if let Some(realm) = existing_realm {
            let cooldown_micros = i64::try_from(slug_cooldown_secs)
                .unwrap_or(i64::MAX)
                .saturating_mul(1_000_000);
            let reservation = StoredSlugReservation {
                slug: realm.name().to_string(),
                expires_at_micros: now_micros.saturating_add(cooldown_micros),
            };
            if let Ok(bytes) = serde_json::to_vec(&reservation) {
                let res_key = keys::encode_realm_slug_reservation(realm.name());
                let _ = storage.put(&sys_realm, &res_key, &bytes);
            }
        }

        Ok(cascade_work_done)
    }
}
