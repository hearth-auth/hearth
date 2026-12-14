use crate::core::RealmId;
use crate::identity::error::IdentityError;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn count_otp_resend(
        &self,
        realm_id: &RealmId,
        resend_key: &[u8],
        now_unix_ts: u64,
        limit_err: IdentityError,
    ) -> Result<(), IdentityError> {
        use crate::identity::otp::StoredResendCount;

        let current = match self
            .storage
            .get(realm_id, resend_key)
            .map_err(Self::storage_err)?
        {
            None => None,
            Some(bytes) => Some(serde_json::from_slice::<StoredResendCount>(&bytes).map_err(
                |e| IdentityError::Serialization {
                    reason: e.to_string(),
                },
            )?),
        };
        let next = match current {
            Some(resend) if !resend.is_window_expired(now_unix_ts) => {
                if resend.is_limit_reached() {
                    return Err(limit_err);
                }
                let mut updated = resend;
                updated.count = updated.count.saturating_add(1);
                updated
            }
            _ => StoredResendCount::new(now_unix_ts),
        };
        let bytes = serde_json::to_vec(&next).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, resend_key, &bytes)
            .map_err(Self::storage_err)
    }
}
