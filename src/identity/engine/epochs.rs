use std::sync::atomic::{AtomicI64, Ordering};

use crate::core::RealmId;
use crate::identity::keys;

use super::{control, EmbeddedIdentityEngine};

pub(super) const EPOCH_SYNC_INTERVAL_MICROS: i64 = 200_000;

pub(super) const REALM_EPOCH_WINDOWS: usize = 1024;

pub(super) fn realm_epoch_window(realm_id: &RealmId) -> usize {
    let (hi, lo) = realm_id.as_uuid().as_u64_pair();
    #[allow(clippy::cast_possible_truncation)]
    let hash = (hi ^ lo) as usize;
    hash & (REALM_EPOCH_WINDOWS - 1)
}

impl EmbeddedIdentityEngine {
    pub(super) fn bump_control_epoch(&self) {
        self.publish_control(None);
    }

    pub(super) fn publish_control(&self, op: Option<control::ControlOp>) {
        let _in_flight = self.control.begin_local_bump();
        let epoch = self.persist_control_epoch_bump();
        self.control.apply(op, epoch);
        if epoch.is_none() {
            self.control.owe_bump();
        }
    }

    pub(super) fn persist_control_epoch_bump(&self) -> Option<u64> {
        let sys_realm = keys::system_realm_id();
        let key = keys::encode_control_epoch();
        match self.storage.increment_u64(&sys_realm, &key) {
            Ok(next) => Some(next),
            Err(err) => {
                crate::metrics::metrics()
                    .control_epoch_bump_failures_total
                    .inc();
                tracing::error!(
                    error = %err,
                    "could not persist the control epoch bump: other nodes will not reload \
                     for this control until the retried bump succeeds \
                     (hearth_control_epoch_bumps_owed)"
                );
                None
            }
        }
    }

    pub(super) fn sync_epochs_debounced(&self, realm_id: &RealmId) {
        let now = self.clock.now().as_micros();
        if Self::claim_window(&self.epoch_sync_after, now) {
            self.sync_control_epoch();
        }
        if self.claim_realm_window(realm_id, now) {
            self.sync_realm_key_epoch(realm_id);
        }
    }

    pub(super) fn claim_window(due_at: &AtomicI64, now: i64) -> bool {
        let due = due_at.load(Ordering::Acquire);
        now >= due
            && due_at
                .compare_exchange(
                    due,
                    now.saturating_add(EPOCH_SYNC_INTERVAL_MICROS),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
    }

    pub(super) fn claim_realm_window(&self, realm_id: &RealmId, now: i64) -> bool {
        Self::claim_window(&self.realm_epoch_due[realm_epoch_window(realm_id)], now)
    }

    pub(super) fn sync_control_epoch(&self) {
        let sys_realm = keys::system_realm_id();
        let key = keys::encode_control_epoch();
        match self.storage.get(&sys_realm, &key) {
            Ok(raw) => match crate::storage::decode_u64_counter(raw.as_deref()) {
                Ok(persisted) => self.control.signal(persisted),
                Err(err) => tracing::warn!(error = %err, "the control epoch row is corrupted"),
            },
            Err(err) => tracing::warn!(error = %err, "could not read the control epoch"),
        }
    }

    pub(super) fn read_persisted_key_epoch(&self, realm_id: &RealmId) -> u64 {
        let sys_realm = keys::system_realm_id();
        let epoch_key = keys::encode_realm_key_epoch(realm_id);
        match self.storage.get(&sys_realm, &epoch_key) {
            Ok(Some(bytes)) => <[u8; 8]>::try_from(bytes.as_slice())
                .map(u64::from_le_bytes)
                .unwrap_or(0),
            Ok(None) => 0,
            Err(err) => {
                tracing::warn!(
                    realm = %realm_id.as_uuid(),
                    error = %err,
                    "could not read the realm signing-key epoch; \
                     keeping the cached key for this call"
                );
                self.realm_key_epoch.get(realm_id).unwrap_or(0)
            }
        }
    }

    pub(super) fn sync_realm_key_epoch(&self, realm_id: &RealmId) {
        let persisted = self.read_persisted_key_epoch(realm_id);
        self.observe_realm_key_epoch(realm_id, persisted);
    }

    pub(super) fn observe_realm_key_epoch(&self, realm_id: &RealmId, persisted: u64) {
        let local = self.realm_key_epoch.get(realm_id).unwrap_or(0);
        if persisted <= local {
            return;
        }
        self.realm_key_epoch.insert(realm_id.clone(), persisted);
        self.realm_signing_keys.remove(realm_id);
        self.realm_retiring_keys.remove(realm_id);
        self.realm_id_token_rsa_keys.remove(realm_id);
        self.realm_id_token_rsa_retiring_keys.remove(realm_id);
        self.flush_token_claims_cache();
        tracing::info!(
            realm = %realm_id.as_uuid(),
            epoch = persisted,
            "signing key rotated on another node; local key caches invalidated"
        );
    }
}
