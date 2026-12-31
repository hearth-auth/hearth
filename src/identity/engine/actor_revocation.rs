use crate::audit::{Actor, AuditAction, AuditContext};
use crate::core::{ClientId, RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::StoredGrantFamily;
use crate::identity::prelude::*;
use crate::identity::tokens::{parse_issued_client_id, TokenClaims};

use super::oauth::stored_row;
use super::{AuditGap, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn revoke_actor_of_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        actor: &ClientId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        let user_sub = user_id.to_string();
        let of_actor = |actor_sub: &str| parse_issued_client_id(actor_sub).as_ref() == Some(actor);
        if self.get_client(realm_id, actor)?.is_none()
            && !self
                .delegations_of_user(realm_id, &user_sub)?
                .iter()
                .any(|grant| of_actor(&grant.actor_sub))
        {
            return Err(IdentityError::DelegationGrantNotFound);
        }
        self.storage
            .put(
                realm_id,
                &keys::encode_revoked_actor(&user_sub, actor),
                &self.clock.now().as_micros().to_le_bytes(),
            )
            .map_err(Self::storage_err)?;
        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::AgentTokenRevoked,
            "client",
            &actor.as_uuid().to_string(),
        )
        .unwrap_or_else(AuditGap::revocation_must_complete);
        for grant in self.delegations_of_user(realm_id, &user_sub)? {
            if !grant.revoked && of_actor(&grant.actor_sub) {
                self.revoke_delegation_tree(realm_id, grant, "self")?;
            }
        }
        Ok(())
    }

    pub(super) fn actor_was_revoked(
        &self,
        realm_id: &RealmId,
        actor: &ClientId,
        subject: &TokenClaims,
    ) -> Result<bool, IdentityError> {
        let Some(bytes) = self
            .storage
            .get(realm_id, &keys::encode_revoked_actor(&subject.sub, actor))
            .map_err(Self::storage_err)?
        else {
            return Ok(false);
        };
        let revoked_at =
            <[u8; 8]>::try_from(bytes.as_slice()).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(self.signed_in_at_micros(realm_id, subject)? <= i64::from_le_bytes(revoked_at))
    }

    fn signed_in_at_micros(
        &self,
        realm_id: &RealmId,
        subject: &TokenClaims,
    ) -> Result<i64, IdentityError> {
        if let Some(fid) = &subject.fid {
            let row = self
                .storage
                .get(realm_id, &keys::encode_grant_family(fid))
                .map_err(Self::storage_err)?;
            if let Some(bytes) = row {
                let family: StoredGrantFamily = stored_row(&bytes)?;
                return Ok(family.created_at.as_micros());
            }
        }
        if let Ok(session_id) = subject.sid.parse::<SessionId>() {
            if let Some(session) = self.load_session_raw(realm_id, &session_id)? {
                return Ok(session.created_at().as_micros());
            }
        }
        Ok(subject.iat.saturating_mul(1_000_000))
    }
}
