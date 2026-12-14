use crate::core::{RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::IdentityEngine;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(crate) fn get_session_sv(&self, realm_id: &RealmId, session_id: &SessionId) -> u64 {
        self.sv_store.get_version(realm_id, session_id).unwrap_or(1)
    }

    pub(crate) fn bump_user_sv_inner(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        retention_secs: u64,
    ) -> Result<usize, IdentityError> {
        self.sv_store
            .bump_user_sessions(realm_id, user_id, retention_secs)
    }

    pub(crate) fn sv_retention_secs(&self, realm_id: &RealmId) -> u64 {
        self.get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.delta_retention_seconds)
            .unwrap_or(3600)
    }
}

impl crate::rbac::SvBumper for EmbeddedIdentityEngine {
    fn bump_user_sessions(&self, realm_id: &RealmId, user_id: &UserId) {
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return;
        }
        let retention = self.sv_retention_secs(realm_id);
        if let Err(e) = self.bump_user_sv_inner(realm_id, user_id, retention) {
            tracing::warn!(
                realm = %realm_id,
                user = %user_id.as_uuid(),
                error = %e,
                "sv bump_user_sessions failed (rbac trigger)"
            );
        }
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn sv_list_deltas_inner(
        &self,
        realm_id: &RealmId,
        since: u64,
        limit: usize,
    ) -> Result<Option<crate::identity::session_version::SvDeltaResponse>, IdentityError> {
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return Err(IdentityError::SessionVersionDisabled);
        }
        self.sv_store.list_deltas(realm_id, since, limit)
    }

    pub(super) fn sv_bump_session_inner(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<u64, IdentityError> {
        let retention = self.sv_retention_secs(realm_id);
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return Err(IdentityError::SessionVersionDisabled);
        }
        self.sv_store.bump(realm_id, session_id, retention)
    }

    pub(super) fn sv_bump_all_inner(&self, realm_id: &RealmId) -> Result<usize, IdentityError> {
        let retention = self.sv_retention_secs(realm_id);
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return Err(IdentityError::SessionVersionDisabled);
        }
        self.sv_store.bump_all(realm_id, retention)
    }
}
