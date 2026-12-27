use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};

use tokio::runtime::Handle;

use crate::core::{LockUnpoisoned, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::Realm;
use crate::storage::StorageEngine;

use super::{control, AuditGap, EmbeddedIdentityEngine, StoredSlugReservation};

impl EmbeddedIdentityEngine {
    pub(super) fn spawn_realm_cascade(
        &self,
        handle: &Handle,
        realm_id: &RealmId,
        existing_realm: Option<&Realm>,
        cascade_count: usize,
        now_micros: i64,
        running: RunningDelete,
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
            let _running = running;
            tracing::info!(
                realm_id = %realm_id_bg.as_uuid(),
                at_least = cascade_count,
                "delete_realm: backgrounding large cascade"
            );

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
                     the realm stays marked as being deleted, retry delete_realm to converge"
                );
                return;
            }

            audit.forget_realm(&realm_id_bg);

            signing_keys.remove(&realm_id_bg);
            retiring_keys.remove(&realm_id_bg);
            rsa_id_token_keys.remove(&realm_id_bg);
            rsa_id_token_retiring_keys.remove(&realm_id_bg);
            control.apply(
                Some(control::ControlOp::ForgetRealmStatus(realm_id_bg.clone())),
                None,
            );

            if let Some(realm) = &existing_realm_bg {
                if let Err(e) = Self::remove_realm_record(storage.as_ref(), realm) {
                    tracing::warn!(
                        realm_id = %realm_id_bg.as_uuid(),
                        error = %e,
                        "delete_realm background: the realm record was not removed; \
                         retry delete_realm to converge"
                    );
                    return;
                }
            }

            tracing::info!(
                realm_id = %realm_id_bg.as_uuid(),
                "delete_realm: background cascade complete"
            );
        });
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn record_realm_deleted(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        self.record_audit(
            &keys::system_realm_id(),
            None,
            crate::audit::AuditAction::RealmDeleted,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    pub(super) fn record_realm_deletion_ahead(
        &self,
        realm_id: &RealmId,
    ) -> Result<(), IdentityError> {
        self.record_audit_before_change(
            &keys::system_realm_id(),
            None,
            crate::audit::AuditAction::RealmDeleted,
            "realm",
            &realm_id.as_uuid().to_string(),
        )
        .map_err(AuditGap::before_change)
    }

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
        keep: Option<&[u8]>,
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
            chunk.retain(|key| Some(key.as_slice()) != keep);
            if !chunk.is_empty() {
                storage.write_batch(realm_id, &[], &chunk)?;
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
        let _ending = crate::storage::ending_access();
        let sys_realm = keys::system_realm_id();
        let mut cascade_work_done = existing_realm.is_some();

        if Self::sweep_realm_key_space(storage.as_ref(), realm_id, chunk_size, None)
            .map_err(Self::storage_err)?
            > 0
        {
            cascade_work_done = true;
        }
        cascade_work_done |= Self::clear_realm_system_rows(storage, realm_id)?;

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

    pub(super) fn clear_realm_system_rows(
        storage: &Arc<dyn StorageEngine>,
        realm_id: &RealmId,
    ) -> Result<bool, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let mut cascade_work_done = false;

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

        Ok(cascade_work_done)
    }
}

pub(super) struct RunningDelete {
    realm_id: RealmId,
    running: Arc<Mutex<HashSet<RealmId>>>,
}

impl RunningDelete {
    pub(super) fn start(
        running: &Arc<Mutex<HashSet<RealmId>>>,
        realm_id: &RealmId,
    ) -> Option<Self> {
        running
            .lock_unpoisoned()
            .insert(realm_id.clone())
            .then(|| Self {
                realm_id: realm_id.clone(),
                running: Arc::clone(running),
            })
    }
}

impl Drop for RunningDelete {
    fn drop(&mut self) {
        self.running.lock_unpoisoned().remove(&self.realm_id);
    }
}
