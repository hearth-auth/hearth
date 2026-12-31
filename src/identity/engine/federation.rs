use std::sync::Arc;

use zeroize::Zeroizing;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{IdpId, OrganizationId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::key_encryption::{unwrap, wrap, RowName};
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::{ExternalIdChange, OrganizationRole, User};
use crate::storage::Precondition;

use super::access_cut::{Ending, Made, RowChange};
use super::scim_ids::ScimSubject;
use super::{audit_metadata, AuditGap, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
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
        self.record_audit_before_change(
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

    pub(super) fn stored_idps(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError> {
        let prefix = keys::fed_idp_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        entries
            .iter()
            .map(|entry| {
                self.open_idp(realm_id, &entry.key, &entry.value)
                    .map_err(|e| {
                        let id = String::from_utf8_lossy(&entry.key[prefix.len()..]);
                        IdentityError::Internal {
                            reason: format!(
                                "the identity provider {id} of the realm {} cannot be read: {e}. \
                             Check that HEARTH_KEK is the key of this store. If it is, the record \
                             is damaged: restore the realm from a backup",
                                realm_id.as_uuid()
                            ),
                        }
                    })
            })
            .collect()
    }
}

impl EmbeddedIdentityEngine {
    fn record_kek(&self) -> Option<&[u8; 32]> {
        let kek = self.config.key_encryption_key.as_ref();
        kek.map(crate::storage::kek::StorageKek::as_bytes)
    }

    fn open_idp(
        &self,
        realm: &RealmId,
        key: &[u8],
        bytes: &[u8],
    ) -> Result<crate::identity::federation::IdpConfig, IdentityError> {
        let json = unwrap(bytes, self.record_kek(), Some(RowName { realm, key }))?;
        serde_json::from_slice(&json).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }

    pub(super) fn sealed_idp(
        &self,
        realm: &RealmId,
        key: &[u8],
        config: &crate::identity::federation::IdpConfig,
    ) -> Result<Vec<u8>, IdentityError> {
        let json = serde_json::to_vec(config).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let row = Some(RowName { realm, key });
        Ok(wrap(&Zeroizing::new(json), self.record_kek(), row)?)
    }

    pub(super) fn record_link_made(
        &self,
        realm_id: &RealmId,
        idp_id: &IdpId,
    ) -> Result<(), IdentityError> {
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountLinked,
            "federation",
            &idp_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    pub(super) fn link_write(
        &self,
        realm_id: &RealmId,
        user: &User,
        idp_id: &IdpId,
        issuer: &str,
        external_sub: &str,
    ) -> Result<RowChange, IdentityError> {
        let connector = self.row_as_seen(realm_id, keys::encode_idp_key(idp_id))?;
        let held = connector.expected.as_deref();
        let held = held.ok_or(IdentityError::FederationInvalidState)?;
        let connector_now = self.open_idp(realm_id, &keys::encode_idp_key(idp_id), held)?;
        if connector_now.disabled || connector_now.issuer != issuer {
            return Err(IdentityError::FederationInvalidState);
        }
        let owner = user.id().as_uuid().as_bytes().to_vec();
        let reverse = self.row_as_seen(
            realm_id,
            keys::encode_federation_ext_key(idp_id, external_sub),
        )?;
        if reverse.expected.as_ref().is_some_and(|held| *held != owner) {
            return Err(IdentityError::FederationAlreadyLinked);
        }
        let forward = self.row_as_seen(
            realm_id,
            keys::encode_federation_ext_fwd_key(user.id(), idp_id),
        )?;
        let earlier = forward.expected.as_deref();
        let earlier = earlier.filter(|sub| *sub != external_sub.as_bytes());
        if earlier.is_some() && !self.is_unproven(realm_id, user)? {
            return Err(IdentityError::FederationAlreadyLinked);
        }
        let deletes = earlier
            .and_then(|sub| std::str::from_utf8(sub).ok())
            .map(|sub| keys::encode_federation_ext_key(idp_id, sub))
            .into_iter()
            .collect();
        Ok(RowChange {
            puts: vec![
                (reverse.key.clone(), owner),
                (forward.key.clone(), external_sub.as_bytes().to_vec()),
            ],
            conditions: vec![connector, reverse, forward],
            deletes,
            ..RowChange::default()
        })
    }

    fn link_when(
        &self,
        (realm_id, user_id): (&RealmId, &UserId),
        (idp_id, issuer, external_sub): (&IdpId, &str, &str),
        allowed: impl Fn() -> Result<Option<[Precondition; 2]>, IdentityError>,
    ) -> Result<(), IdentityError> {
        loop {
            let (user, unchanged) = self
                .load_user_row(realm_id, user_id)?
                .ok_or(IdentityError::UserNotFound)?;
            let mut link = self.link_write(realm_id, &user, idp_id, issuer, external_sub)?;
            link.conditions.push(unchanged);
            link.conditions.extend(allowed()?.into_iter().flatten());
            if self.write_if(realm_id, &link.conditions, &link.puts, &link.deletes)? {
                return self.record_link_made(realm_id, idp_id);
            }
        }
    }

    fn remove_idp_links(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<usize, IdentityError> {
        self.end_sessions_through(realm_id, idp_id, LinksOfUsers::Remove)?
            .finish()
    }

    fn end_sessions_through(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        links: LinksOfUsers,
    ) -> Result<Made<usize>, IdentityError> {
        let removes = links == LinksOfUsers::Remove;
        let prefix = keys::encode_federation_ext_prefix_for_idp(idp_id);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        let mut ended = Made::new(entries.len());
        for entry in &entries {
            let owner = <[u8; 16]>::try_from(entry.value.as_slice()).ok();
            let owner = owner.map(|user| UserId::new(uuid::Uuid::from_bytes(user)));
            if let Some(user_id) = &owner {
                let of_user =
                    self.end_access_with(realm_id, user_id, Ending::Through(idp_id), || {
                        let mut change = RowChange::default();
                        if removes {
                            let forward = keys::encode_federation_ext_fwd_key(user_id, idp_id);
                            change.deletes = vec![forward, entry.key.clone()];
                        }
                        Ok(change)
                    })?;
                ended = ended.and(of_user.finish().map(drop));
            } else if removes {
                self.storage
                    .delete(realm_id, &entry.key)
                    .map_err(Self::storage_err)?;
            }
        }
        Ok(ended)
    }

    fn holds_admin_permission(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        org_id: Option<&OrganizationId>,
    ) -> Result<bool, IdentityError> {
        let resolved = self
            .rbac
            .resolve_permissions(user_id, realm_id, org_id, None)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac resolve failed: {e}"),
            })?;
        Ok(resolved.permissions.iter().any(|permission| {
            let name = permission.as_str();
            name.starts_with("hearth.") || name.rsplit('.').next() == Some("admin")
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LinksOfUsers {
    Keep,
    Remove,
}

impl FederationEngine for EmbeddedIdentityEngine {
    fn register_idp(
        &self,
        config: &crate::identity::federation::IdpConfig,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_idp_key(&config.id);
        let bytes = self.sealed_idp(&config.realm_id, &key, config)?;
        let mut moved = false;
        loop {
            let unchanged = self.row_as_seen(&config.realm_id, key.clone())?;
            if let Some(before) = unchanged.expected.as_deref() {
                let before = self.open_idp(&config.realm_id, &key, before)?;
                moved |= before.issuer != config.issuer || before.kind != config.kind;
            }
            if moved {
                let removed = self.remove_idp_links(&config.realm_id, &config.id)?;
                tracing::warn!(
                    idp = %config.name,
                    removed,
                    "the connector points at another issuer: its links to accounts were removed"
                );
            }
            let puts = [(key.clone(), bytes.clone())];
            if self.write_if(&config.realm_id, &[unchanged], &puts, &[])? {
                break;
            }
        }
        self.record_audit(
            &config.realm_id,
            None,
            AuditAction::FederationAccountLinked,
            "idp",
            &config.id.as_uuid().to_string(),
        )?;
        if moved {
            self.remove_idp_links(&config.realm_id, &config.id)?;
        }
        Ok(())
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
        Ok(Some(self.open_idp(realm_id, &key, &bytes)?).filter(|cfg| !cfg.disabled))
    }

    fn get_idp_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<crate::identity::federation::IdpConfig>, IdentityError> {
        let mut idps = self.list_idps(realm_id)?.into_iter();
        Ok(idps.find(|idp| idp.name == name))
    }

    fn list_idps(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError> {
        let mut idps = self.stored_idps(realm_id)?;
        idps.retain(|idp| !idp.disabled);
        Ok(idps)
    }

    fn disable_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        if self.get_idp(realm_id, idp_id)?.is_none() {
            return Ok(());
        }
        let ended = self.end_sessions_through(realm_id, idp_id, LinksOfUsers::Keep)?;
        self.record_audit_before_change(
            realm_id,
            None,
            AuditAction::FederationAccountUnlinked,
            "idp",
            &idp_id.as_uuid().to_string(),
        )
        .map_err(AuditGap::before_change)?;
        let key = keys::encode_idp_key(idp_id);
        loop {
            let unchanged = self.row_as_seen(realm_id, key.clone())?;
            let Some(before) = unchanged.expected.as_deref() else {
                break;
            };
            let mut idp = self.open_idp(realm_id, &key, before)?;
            idp.disabled = true;
            let bytes = self.sealed_idp(realm_id, &key, &idp)?;
            if self.write_if(realm_id, &[unchanged], &[(key.clone(), bytes)], &[])? {
                break;
            }
        }
        let late = self
            .end_sessions_through(realm_id, idp_id, LinksOfUsers::Keep)
            .and_then(Made::finish);
        ended.map(drop).and(late.map(drop)).finish()
    }

    fn is_administrator(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        if self.holds_admin_permission(realm_id, user_id, None)? {
            return Ok(true);
        }
        let mut cursor = None;
        loop {
            let page = self.load_user_organizations(realm_id, user_id, cursor.as_deref(), 100)?;
            for membership in &page.items {
                if membership.role() != OrganizationRole::Member
                    || self.holds_admin_permission(realm_id, user_id, Some(membership.org_id()))?
                {
                    return Ok(true);
                }
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                return Ok(false);
            }
        }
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
        let ticket = crate::identity::federation::ConfirmLinkTicket {
            offered_under: self.access_generation(&ticket.realm_id, &ticket.user_id)?,
            ..ticket.clone()
        };
        let bytes = serde_json::to_vec(&ticket).map_err(|e| IdentityError::Serialization {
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

    fn get_federation_state(
        &self,
        realm_id: &RealmId,
        state_token: &str,
    ) -> Result<crate::identity::federation::StateBag, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, &keys::encode_federation_state_key(state_token))
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::FederationInvalidState)?;
        let bag: crate::identity::federation::StateBag =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if self.clock.now().as_micros() >= bag.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(bag)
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
        issuer: &str,
        external_sub: &str,
    ) -> Result<(), IdentityError> {
        self.link_when((realm_id, user_id), (idp_id, issuer, external_sub), || {
            Ok(None)
        })
    }

    fn link_confirmed_identity(
        &self,
        ticket: &crate::identity::federation::ConfirmLinkTicket,
    ) -> Result<(), IdentityError> {
        let (realm_id, user_id, outside) = (&ticket.realm_id, &ticket.user_id, &ticket.identity);
        self.link_when(
            (realm_id, user_id),
            (&outside.idp_id, &outside.issuer, &outside.external_sub),
            || {
                self.access_unchanged_since(realm_id, user_id, ticket.offered_under)?
                    .ok_or(IdentityError::FederationInvalidState)
                    .map(Some)
            },
        )
    }

    fn unlink_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        let unlinked = self.end_access_with(realm_id, user_id, Ending::All, || {
            let forward = keys::encode_federation_ext_fwd_key(user_id, idp_id);
            let forward = self.row_as_seen(realm_id, forward)?;
            let held = forward.expected.as_deref();
            let held = std::str::from_utf8(held.ok_or(IdentityError::FederationNotLinked)?);
            let external_sub = held.map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            let deletes = vec![
                keys::encode_federation_ext_key(idp_id, external_sub),
                forward.key.clone(),
            ];
            let other = self.another_way_in(realm_id, user_id, &forward.key)?;
            let conditions = other.into_iter().chain([forward]).collect();
            Ok(RowChange {
                conditions,
                deletes,
                ..RowChange::default()
            })
        })?;
        let audited = self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountUnlinked,
            "federation",
            &idp_id.as_uuid().to_string(),
        );
        unlinked.and(audited).finish().map(drop)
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

    fn saml_signing_certificates(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<Vec<Vec<u8>>, IdentityError> {
        self.saml_certificates(realm_id, issuer_cn)
    }

    fn replace_saml_signing_key(
        &self,
        realm_id: &RealmId,
        step: crate::identity::SamlKeyStep,
    ) -> Result<Vec<u8>, IdentityError> {
        self.replace_saml_key(realm_id, step)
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
