use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::{keys, IdentityEngine};

use super::{audit_metadata, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn drop_federated_links_on_verification(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        for (idp_id, external_sub) in self.list_external_identities_for_user(realm_id, user_id)? {
            let reverse_key = keys::encode_federation_ext_key(&idp_id, &external_sub);
            self.storage
                .delete(realm_id, &reverse_key)
                .map_err(Self::storage_err)?;
            self.storage
                .delete(
                    realm_id,
                    &keys::encode_federation_ext_fwd_key(user_id, &idp_id),
                )
                .map_err(Self::storage_err)?;
            let ctx = AuditContext {
                actor: Actor::System,
                metadata: Some(AuditMetadata::of(&audit_metadata::UserReason {
                    user_id: user_id.as_uuid().to_string(),
                    reason: "email_verified_outside_federated_login_browser",
                })),
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::FederationAccountUnlinked,
                "federation",
                &idp_id.as_uuid().to_string(),
            )?;
            tracing::info!(
                "email verification: federated link removed from a pending account verified \
                 outside the federated login's browser"
            );
        }
        Ok(())
    }
}
