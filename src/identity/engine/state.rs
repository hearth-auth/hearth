use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU64};
use std::sync::{Arc, Mutex};

use crate::audit::AuditEngine;
use crate::core::{Clock, EpochCell, LockUnpoisoned, RealmId};
use crate::identity::keys;
use crate::identity::tokens::{self, SigningKey};
use crate::identity::types::{RealmStatus, RestoreRunId, SessionLimits};
use crate::storage::StorageEngine;

use super::{
    advisory_lock, control, failed_sign_ins, id_token_keys, orphan_audit, scim_paging,
    AttemptTracker, BoundedTrackers, IdentityConfig, RecentFailures, RetiringSigningKey,
    ShardedEpochMap,
};

pub struct EmbeddedIdentityEngine {
    pub(super) storage: Arc<dyn StorageEngine>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) config: IdentityConfig,
    pub(super) rbac: Arc<dyn crate::rbac::RbacEngine>,
    pub(super) audit: Arc<dyn AuditEngine>,
    pub(super) dummy_hash: String,
    pub(super) dummy_hashes: Mutex<std::collections::HashMap<RealmId, String>>,
    pub(super) orphan_audit: orphan_audit::OrphanAuditLimiter,
    pub(super) failed_sign_ins: failed_sign_ins::SignInBudget,
    pub(super) begun_sign_ins: failed_sign_ins::SignInBudget,
    pub(super) network_refusals: failed_sign_ins::SignInBudget,
    pub(super) scim_page_memo: scim_paging::PositionMemo,
    pub(super) signing_key: Arc<SigningKey>,
    pub(super) realm_signing_keys: Arc<ShardedEpochMap<RealmId, Arc<SigningKey>>>,
    pub(super) realm_retiring_keys: Arc<ShardedEpochMap<RealmId, Arc<Vec<RetiringSigningKey>>>>,
    pub(super) realm_id_token_rsa_keys:
        Arc<ShardedEpochMap<RealmId, Arc<tokens::RsaIdTokenSigningKey>>>,
    pub(super) realm_id_token_rsa_retiring_keys:
        Arc<ShardedEpochMap<RealmId, Arc<Vec<id_token_keys::RetiringRsaIdTokenKey>>>>,
    pub(super) realm_key_epoch: Arc<ShardedEpochMap<RealmId, u64>>,
    pub(super) control: Arc<control::ControlPlane>,
    pub(super) control_worker: Vec<std::thread::JoinHandle<()>>,
    pub(super) epoch_sync_after: AtomicI64,
    pub(super) realm_epoch_due: Box<[AtomicI64]>,
    pub(super) realm_status_cache: Arc<EpochCell<HashMap<RealmId, RealmStatus>>>,
    pub(super) session_limits_cache: Arc<EpochCell<HashMap<RealmId, SessionLimits>>>,
    // INVARIANT: guard is always released inside a scoped block before any I/O or storage call.
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    pub(super) attempt_trackers: Mutex<HashMap<String, AttemptTracker>>,
    // INVARIANT: guard released before method returns; no .await in scope.
    pub(super) mfa_dek_cache: Mutex<HashMap<RealmId, [u8; 32]>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    pub(super) magic_link_rate_trackers: Mutex<BoundedTrackers<AttemptTracker>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    pub(super) password_reset_rate_trackers: Mutex<BoundedTrackers<AttemptTracker>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    pub(super) registration_email_rate_trackers: Mutex<BoundedTrackers<AttemptTracker>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    pub(super) registration_ip_rate_trackers: Mutex<BoundedTrackers<RecentFailures>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    pub(super) ip_login_rate_trackers: Mutex<BoundedTrackers<RecentFailures>>,
    // INVARIANT: inner (per-user) guard held only across the sync count-check + create window; no .await in scope.
    pub(super) session_limit_locks: advisory_lock::AdvisoryLockMap,
    pub(super) token_redemption_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    // INVARIANT: outer guard released in scoped block before inner per-request lock is acquired.
    // INVARIANT: inner (per-request) guard held only across the sync read-check-mint-write window; no .await in scope.
    pub(super) approval_locks: advisory_lock::AdvisoryLockMap,
    // INVARIANT: outer guard released in scoped block before inner per-txn lock is acquired.
    // INVARIANT: inner (per-txn) guard held only across the sync guard-read + sign + guard-write; no .await in scope.
    pub(super) txn_locks: advisory_lock::AdvisoryLockMap,
    // INVARIANT: guard held across the sync realm lifecycle operation; delete_realm releases it before the cascade.
    pub(super) realm_ops_lock: Mutex<()>,
    pub(super) realm_move_lock: Mutex<()>,
    // INVARIANT: guard held only while an id is added or removed; the id stays in the set until its cascade ends.
    pub(super) running_realm_deletes: Arc<Mutex<std::collections::HashSet<RealmId>>>,
    // INVARIANT: guard held only while a run is added, removed or looked up; a run is in the set from before its claim is written until it ends.
    pub(super) running_realm_restores: Mutex<std::collections::HashSet<RestoreRunId>>,
    // INVARIANT: guard held for the entire sync org write operation; released when the method returns.
    pub(super) search_merge_lock: Mutex<std::collections::HashMap<RealmId, Vec<u8>>>,
    pub(super) hibp: Arc<crate::identity::hibp::HibpClient>,
    pub(super) session_cache: Arc<control::SessionCache>,
    pub(super) session_cache_gen: Arc<AtomicU64>,
    pub(super) token_claims_cache: Arc<control::ClaimsCache>,
    pub(super) token_claims_cache_gen: Arc<AtomicU64>,
    // INVARIANT: guard released before any I/O or storage call.
    pub(super) dpop_nonce_cache: Mutex<HashMap<RealmId, [u8; 32]>>,
    pub(super) blocked_dpop_jkt_cache: Arc<ShardedEpochMap<String, ()>>,
    pub(super) revoked_jti_cache: Arc<ShardedEpochMap<String, i64>>,
    pub(super) agent_rate_monitor: crate::abuse::agent_monitor::AgentRateMonitor,
    // INVARIANT: outer guard released in scoped block before inner per-code lock is acquired.
    // INVARIANT: inner (per-code) guard held only across the sync load and the single-use claim; no .await in scope.
    pub(super) code_exchange_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pub(super) session_row_locks: advisory_lock::AdvisoryLockMap,
    // INVARIANT: inner (per-family) guard held only across the sync rotation window; no .await in scope.
    pub(super) grant_family_locks: advisory_lock::AdvisoryLockMap,
    // INVARIANT: outer guard released inside otp_redemption_lock() before returning the inner Arc.
    // INVARIANT: inner guard (one per user for TOTP and recovery codes, one per nonce for mailed codes) held only across the sync verify window; no .await in scope.
    pub(super) otp_redemption_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl crate::identity::IdentityEngine for EmbeddedIdentityEngine {}

impl std::fmt::Debug for EmbeddedIdentityEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedIdentityEngine")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl crate::cluster::ReplicatedWriteObserver for EmbeddedIdentityEngine {
    fn on_replicated_put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) {
        self.rbac.on_replicated_row(realm_id, key);
        self.audit.on_replicated_row(realm_id, key);
        self.forget_replaced_secret(realm_id, key);
        if keys::is_system_realm(realm_id) && key == keys::encode_control_epoch().as_slice() {
            match crate::storage::decode_u64_counter(Some(value)) {
                Ok(epoch) => self.control.signal(epoch),
                Err(err) => tracing::warn!(error = %err, "replicated control epoch is corrupted"),
            }
            return;
        }
        if key.starts_with(&keys::blocked_dpop_jkt_scan_prefix()) {
            self.control.expect_a_bump_for_this_row();
            return;
        }
        if key.starts_with(&keys::user_email_scan_prefix()) {
            self.scim_page_memo.forget_realm(realm_id);
            return;
        }
        if keys::is_system_realm(realm_id) {
            if keys::parse_realm_id(key).is_some() {
                self.control.expect_a_bump_for_this_row();
                return;
            }
            if let Some(restored) = keys::parse_realm_of_retiring_key(key) {
                self.realm_retiring_keys.remove(&restored);
                self.realm_id_token_rsa_retiring_keys.remove(&restored);
                return;
            }
            if let Some(rotated) = keys::parse_realm_key_epoch_realm(key) {
                if let Ok(epoch) = <[u8; 8]>::try_from(value).map(u64::from_le_bytes) {
                    self.observe_realm_key_epoch(&rotated, epoch);
                }
                return;
            }
        }
        let prefix = keys::revoked_jti_scan_prefix();
        if let Some(jti_bytes) = key.strip_prefix(prefix.as_slice()) {
            let jti = String::from_utf8_lossy(jti_bytes);
            self.control.apply(
                Some(control::ControlOp::RevokeJti {
                    key: control::revoked_jti_cache_key(realm_id, &jti),
                    exp: control::decode_revoked_jti_expiry(value),
                }),
                None,
            );
        }
    }

    fn on_replicated_delete(&self, realm_id: &RealmId, key: &[u8]) {
        self.rbac.on_replicated_row(realm_id, key);
        self.audit.on_replicated_row(realm_id, key);
        self.forget_replaced_secret(realm_id, key);
        if keys::is_system_realm(realm_id) {
            if let Some(deleted) = keys::parse_realm_id(key) {
                self.forget_deleted_realm(&deleted);
                return;
            }
        }
        if [
            keys::live_session_scan_prefix(),
            keys::blocked_dpop_jkt_scan_prefix(),
        ]
        .iter()
        .any(|prefix| key.starts_with(prefix))
        {
            self.control.expect_a_bump_for_this_row();
            return;
        }
        let prefix = keys::revoked_jti_scan_prefix();
        if let Some(jti_bytes) = key.strip_prefix(prefix.as_slice()) {
            let jti = String::from_utf8_lossy(jti_bytes);
            self.control.apply(
                Some(control::ControlOp::ForgetJti {
                    key: control::revoked_jti_cache_key(realm_id, &jti),
                }),
                None,
            );
        }
    }

    fn on_leadership_acquired(&self) {
        self.control.on_leadership_acquired();
    }

    fn on_replicated_reset(
        &self,
        store: &dyn StorageEngine,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.rbac.on_replicated_snapshot();
        self.audit.on_replicated_snapshot();
        self.forget_all_secrets();
        self.scim_page_memo.forget_all();
        self.control.reload_after_reset(store).map_err(|e| {
            tracing::error!(
                error = %e,
                "failed to rebuild the control caches after snapshot install"
            );
            Box::new(e) as Box<dyn std::error::Error + Send + Sync>
        })
    }
}

impl Drop for EmbeddedIdentityEngine {
    fn drop(&mut self) {
        self.control.shutdown();
        for worker in std::mem::take(&mut self.control_worker) {
            let _ = worker.join();
        }
    }
}

impl EmbeddedIdentityEngine {
    fn forget_replaced_secret(&self, realm_id: &RealmId, key: &[u8]) {
        if key == keys::mfa_dek_key() {
            self.mfa_dek_cache.lock_unpoisoned().remove(realm_id);
        } else if key == keys::dpop_nonce_secret_key() {
            self.dpop_nonce_cache.lock_unpoisoned().remove(realm_id);
        }
    }

    fn forget_all_secrets(&self) {
        self.mfa_dek_cache.lock_unpoisoned().clear();
        self.dpop_nonce_cache.lock_unpoisoned().clear();
        self.realm_key_epoch.clear();
        self.realm_signing_keys.clear();
        self.realm_retiring_keys.clear();
        self.realm_id_token_rsa_keys.clear();
        self.realm_id_token_rsa_retiring_keys.clear();
    }
}
