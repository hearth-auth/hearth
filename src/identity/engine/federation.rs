use std::sync::Arc;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{OrganizationId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::{ExternalIdChange, User};

use super::scim_ids::ScimSubject;
use super::{audit_metadata, EmbeddedIdentityEngine};

pub(super) const VERIFIED_ELSEWHERE: &str = "email_verified_outside_federated_login_browser";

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
            self.record_federated_unlink(realm_id, user_id, &idp_id, VERIFIED_ELSEWHERE)?;
        }
        Ok(())
    }

    pub(super) fn record_federated_unlink(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
        reason: &str,
    ) -> Result<(), IdentityError> {
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::UserReason {
                user_id: user_id.as_uuid().to_string(),
                reason,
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
            reason,
            "federated link removed from an account that was waiting"
        );
        Ok(())
    }
}

impl FederationEngine for EmbeddedIdentityEngine {
    fn register_idp(
        &self,
        config: &crate::identity::federation::IdpConfig,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_idp_key(&config.id);
        let bytes = serde_json::to_vec(config).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.record_audit(
            &config.realm_id,
            None,
            AuditAction::FederationAccountLinked,
            "idp",
            &config.id.as_uuid().to_string(),
        )?;
        self.storage
            .put(&config.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn get_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<Option<crate::identity::federation::IdpConfig>, IdentityError> {
        let key = keys::encode_idp_key(idp_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let cfg: crate::identity::federation::IdpConfig =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(Some(cfg))
    }

    fn get_idp_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<crate::identity::federation::IdpConfig>, IdentityError> {
        let prefix = keys::fed_idp_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        for entry in &entries {
            let cfg: crate::identity::federation::IdpConfig = serde_json::from_slice(&entry.value)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if cfg.name == name {
                return Ok(Some(cfg));
            }
        }
        Ok(None)
    }

    fn list_idps(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError> {
        let prefix = keys::fed_idp_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in &entries {
            let cfg: crate::identity::federation::IdpConfig = serde_json::from_slice(&entry.value)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            out.push(cfg);
        }
        Ok(out)
    }

    fn delete_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError> {
        self.require_realm_to_configure(realm_id)?;
        let ext_prefix = keys::encode_federation_ext_prefix_for_idp(idp_id);
        let ext_end = keys::prefix_end(&ext_prefix);
        let ext_entries = self
            .storage
            .scan(realm_id, &ext_prefix, &ext_end)
            .map_err(Self::storage_err)?;
        for entry in &ext_entries {
            if entry.value.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&entry.value);
                let user_id = UserId::new(uuid::Uuid::from_bytes(b));
                let fwd_key = keys::encode_federation_ext_fwd_key(&user_id, idp_id);
                self.storage
                    .delete(realm_id, &fwd_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountUnlinked,
            "idp",
            &idp_id.as_uuid().to_string(),
        )?;
        let key = keys::encode_idp_key(idp_id);
        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)
    }

    fn put_federation_state(
        &self,
        bag: &crate::identity::federation::StateBag,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_federation_state_key(&bag.state_token);
        let bytes = serde_json::to_vec(bag).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(&bag.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn take_federation_state(
        &self,
        realm_id: &RealmId,
        state_token: &str,
    ) -> Result<crate::identity::federation::StateBag, IdentityError> {
        let bag: crate::identity::federation::StateBag = self.take_single_use_row(
            realm_id,
            &keys::encode_federation_state_key(state_token),
            &keys::encode_consumed_federation_state(&Self::sha256_hex(state_token.as_bytes())),
            || IdentityError::FederationInvalidState,
            |bag: &crate::identity::federation::StateBag| bag.expires_at,
        )?;
        if self.clock.now().as_micros() >= bag.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(bag)
    }

    fn put_confirm_link_ticket(
        &self,
        ticket: &crate::identity::federation::ConfirmLinkTicket,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_federation_confirm_key(&ticket.ticket);
        let bytes = serde_json::to_vec(ticket).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(&ticket.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn take_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<crate::identity::federation::ConfirmLinkTicket, IdentityError> {
        let t: crate::identity::federation::ConfirmLinkTicket = self.take_single_use_row(
            realm_id,
            &keys::encode_federation_confirm_key(ticket),
            &keys::encode_consumed_confirm_link(&Self::sha256_hex(ticket.as_bytes())),
            || IdentityError::FederationInvalidState,
            |t: &crate::identity::federation::ConfirmLinkTicket| t.expires_at,
        )?;
        if self.clock.now().as_micros() >= t.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(t)
    }

    fn get_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<crate::identity::federation::ConfirmLinkTicket, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, &keys::encode_federation_confirm_key(ticket))
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::FederationInvalidState)?;
        let t: crate::identity::federation::ConfirmLinkTicket = serde_json::from_slice(&bytes)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if self.clock.now().as_micros() >= t.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(t)
    }

    fn link_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<(), IdentityError> {
        let reverse = self.row_as_seen(
            realm_id,
            keys::encode_federation_ext_key(idp_id, external_sub),
        )?;
        if reverse
            .expected
            .as_deref()
            .is_some_and(|owner| owner.len() == 16 && owner != user_id.as_uuid().as_bytes())
        {
            return Err(IdentityError::FederationAlreadyLinked);
        }
        let forward = self.row_as_seen(
            realm_id,
            keys::encode_federation_ext_fwd_key(user_id, idp_id),
        )?;
        let earlier = forward
            .expected
            .as_deref()
            .and_then(|sub| std::str::from_utf8(sub).ok())
            .filter(|sub| *sub != external_sub)
            .map(|sub| keys::encode_federation_ext_key(idp_id, sub));
        let puts = [
            (reverse.key.clone(), user_id.as_uuid().as_bytes().to_vec()),
            (forward.key.clone(), external_sub.as_bytes().to_vec()),
        ];
        let deletes: Vec<Vec<u8>> = earlier.into_iter().collect();
        if !self.write_if(realm_id, &[reverse, forward], &puts, &deletes)? {
            return self.link_external_identity(realm_id, user_id, idp_id, external_sub);
        }
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountLinked,
            "federation",
            &idp_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    fn unlink_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError> {
        let forward_key = keys::encode_federation_ext_fwd_key(user_id, idp_id);
        let external_sub_bytes = self
            .storage
            .get(realm_id, &forward_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::FederationNotLinked)?;
        let external_sub =
            std::str::from_utf8(&external_sub_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let reverse_key = keys::encode_federation_ext_key(idp_id, external_sub);
        self.remove_sign_in_way(realm_id, user_id, &forward_key, &[reverse_key], || {
            IdentityError::FederationNotLinked
        })?;
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountUnlinked,
            "federation",
            &idp_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    fn find_user_by_external_identity(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<Option<UserId>, IdentityError> {
        let key = keys::encode_federation_ext_key(idp_id, external_sub);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        if bytes.len() != 16 {
            return Err(IdentityError::Serialization {
                reason: "federation reverse index has wrong length".to_string(),
            });
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&bytes);
        Ok(Some(UserId::new(uuid::Uuid::from_bytes(b))))
    }

    fn list_external_identities_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<(crate::core::IdpId, String)>, IdentityError> {
        let prefix = keys::encode_federation_ext_fwd_prefix_for_user(user_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in &entries {
            let key_str = std::str::from_utf8(&entry.key).unwrap_or("");
            let Some(idp_uuid_str) = key_str.rsplit(':').next() else {
                continue;
            };
            let Ok(idp_uuid) = uuid::Uuid::parse_str(idp_uuid_str) else {
                continue;
            };
            let external_sub = std::str::from_utf8(&entry.value)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?
                .to_string();
            out.push((crate::core::IdpId::new(idp_uuid), external_sub));
        }
        Ok(out)
    }

    fn get_or_create_saml_signing_key(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<Arc<crate::identity::tokens::RsaSigningKey>, IdentityError> {
        self.load_or_create_saml_signing_key(realm_id, issuer_cn)
    }

    fn put_saml_state(
        &self,
        bag: &crate::identity::federation::saml::SamlStateBag,
    ) -> Result<(), IdentityError> {
        self.store_saml_state(bag)
    }

    fn take_saml_state(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<crate::identity::federation::saml::SamlStateBag, IdentityError> {
        self.redeem_saml_state(realm_id, token)
    }

    fn mark_saml_assertion_consumed(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        assertion_id: &str,
        expires_at_secs: i64,
    ) -> Result<(), IdentityError> {
        self.claim_saml_assertion_id(realm_id, idp_id, assertion_id, expires_at_secs)
    }

    fn set_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        external_id: &str,
    ) -> Result<(), IdentityError> {
        self.write_external_id(
            realm_id,
            ScimSubject::User(user_id),
            &ExternalIdChange::Set(external_id.to_string()),
        )
    }

    fn clear_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.write_external_id(
            realm_id,
            ScimSubject::User(user_id),
            &ExternalIdChange::Clear,
        )
    }

    fn get_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError> {
        self.load_scim_external_id(realm_id, user_id)
    }

    fn find_user_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<User>, IdentityError> {
        self.lookup_user_by_scim_external_id(realm_id, external_id)
    }

    fn set_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        external_id: &str,
    ) -> Result<(), IdentityError> {
        self.write_external_id(
            realm_id,
            ScimSubject::Group(org_id),
            &ExternalIdChange::Set(external_id.to_string()),
        )
    }

    fn clear_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        self.write_external_id(
            realm_id,
            ScimSubject::Group(org_id),
            &ExternalIdChange::Clear,
        )
    }

    fn get_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<String>, IdentityError> {
        self.load_scim_group_external_id(realm_id, org_id)
    }

    fn find_group_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<crate::identity::Organization>, IdentityError> {
        self.lookup_group_by_scim_external_id(realm_id, external_id)
    }
}
