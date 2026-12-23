use std::sync::{Arc, Mutex};

use crate::core::{AgentId, RealmId, SessionId, UserId};

use super::{advisory_lock, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn jwt_bearer_jti_lock(
        &self,
        realm_id: &RealmId,
    ) -> advisory_lock::AdvisoryLock<'_> {
        advisory_lock::AdvisoryLock::acquire(&self.jti_locks, &realm_id.as_uuid().to_string())
    }

    pub(super) fn token_redemption_lock(
        &self,
        token_hash: &str,
    ) -> advisory_lock::AdvisoryLock<'_> {
        advisory_lock::AdvisoryLock::acquire(&self.token_redemption_locks, token_hash)
    }

    pub(super) fn code_exchange_lock(&self, code_hash: &str) -> advisory_lock::AdvisoryLock<'_> {
        advisory_lock::AdvisoryLock::acquire(&self.code_exchange_locks, code_hash)
    }

    pub(super) fn session_row_lock(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> advisory_lock::AdvisoryLock<'_> {
        let key = format!("{}:{}", realm_id.as_uuid(), session_id.as_uuid());
        advisory_lock::AdvisoryLock::acquire(&self.session_row_locks, &key)
    }

    pub(super) fn grant_family_lock(
        &self,
        realm_id: &RealmId,
        fid: &str,
    ) -> advisory_lock::AdvisoryLock<'_> {
        let key = format!("{}:{}", realm_id.as_uuid(), fid);
        advisory_lock::AdvisoryLock::acquire(&self.grant_family_locks, &key)
    }

    pub(super) fn mfa_state_lock_key(realm_id: &RealmId, user_id: &UserId) -> String {
        format!("mfa-state:{}:{}", realm_id.as_uuid(), user_id.as_uuid())
    }

    pub(super) fn pending_otp_lock_key(realm_id: &RealmId, channel: &str, nonce: &str) -> String {
        format!("otp:{}:{channel}:{nonce}", realm_id.as_uuid())
    }

    pub(super) fn otp_redemption_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .otp_redemption_locks
            .lock()
            .expect("otp_redemption_locks poisoned");
        if map.len() > Self::OTP_LOCK_MAP_PRUNE_THRESHOLD {
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    pub(super) fn approval_request_lock(
        &self,
        request_id: &str,
    ) -> advisory_lock::AdvisoryLock<'_> {
        advisory_lock::AdvisoryLock::acquire(&self.approval_locks, request_id)
    }

    pub(super) fn txn_advisory_lock(
        &self,
        realm_id: &RealmId,
        txn_id: &str,
    ) -> advisory_lock::AdvisoryLock<'_> {
        let key = format!("{}:{}", realm_id.as_uuid(), txn_id);
        advisory_lock::AdvisoryLock::acquire(&self.txn_locks, &key)
    }

    pub(super) fn agent_lock(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> advisory_lock::AdvisoryLock<'_> {
        let key = format!("{}:{}", realm_id.as_uuid(), agent_id.as_uuid());
        advisory_lock::AdvisoryLock::acquire(&self.agent_locks, &key)
    }
}
