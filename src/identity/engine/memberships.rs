use std::collections::HashMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{InvitationId, LockUnpoisoned, OrganizationId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::prelude::*;
use crate::identity::types::{
    CreateInvitationRequest, CreateUserRequest, InvitationStatus, Organization,
    OrganizationInvitation, OrganizationMembership, OrganizationRole, OrganizationStatus, Page,
};
use crate::identity::{keys, validation};
use crate::storage::Precondition;

use super::access_cut::RowChange;
use super::{audit_metadata, hex_encode, EmbeddedIdentityEngine};

const MEMBERS_PER_WRITE: usize = 1_000;

#[derive(Default)]
pub(super) struct MemberStep {
    joining: Vec<UserId>,
    leaving: Vec<UserId>,
    role_rows: Vec<Vec<u8>>,
    pub(super) complete: bool,
}

impl EmbeddedIdentityEngine {
    pub(super) fn insert_membership(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_or_importing_realm(realm_id)?;
        let membership = OrganizationMembership::new(
            org_id.clone(),
            user_id.clone(),
            role,
            self.clock.now(),
            None,
        );
        let fwd_key = keys::encode_membership_by_org(org_id, user_id);

        self.modify_organization(realm_id, org_id, Self::require_active_organization, |org| {
            let (_, still_a_user) = self
                .load_user_row(realm_id, user_id)?
                .ok_or(IdentityError::UserNotFound)?;
            if self
                .storage
                .get(realm_id, &fwd_key)
                .map_err(Self::storage_err)?
                .is_some()
            {
                return Err(IdentityError::AlreadyMember);
            }
            if let Some(max) = org.config().max_members {
                let member_prefix = keys::membership_by_org_prefix(org_id);
                let member_end = keys::prefix_end(&member_prefix);
                let count = self
                    .storage
                    .scan(realm_id, &member_prefix, &member_end)
                    .map_err(Self::storage_err)?
                    .len();
                if count >= max as usize {
                    return Err(IdentityError::MemberLimitReached);
                }
            }
            let mut rows = RowChange::default();
            Self::push_joining_member(&mut rows, &membership, still_a_user)?;
            Ok(rows)
        })?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::GroupMemberAdded,
            "org_membership",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(membership)
    }

    pub(super) fn delete_membership(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let fwd_key = keys::encode_membership_by_org(org_id, user_id);
        let rev_key = keys::encode_membership_by_user(user_id, org_id);
        self.modify_organization(
            realm_id,
            org_id,
            |_| Ok(()),
            |_| {
                let (membership, unchanged) = self.membership_row(realm_id, &fwd_key)?;
                if membership.role() == OrganizationRole::Owner
                    && self.owner_count(realm_id, org_id)? <= 1
                {
                    return Err(IdentityError::LastOwner);
                }
                Ok(RowChange {
                    conditions: vec![unchanged],
                    deletes: vec![fwd_key.clone(), rev_key.clone()],
                    ..RowChange::default()
                })
            },
        )?;

        self.rbac
            .purge_org_roles_for_user(realm_id, org_id, user_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during remove_member: {e}"),
            })?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::GroupMemberRemoved,
            "org_membership",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn push_joining_member(
        rows: &mut RowChange,
        membership: &OrganizationMembership,
        still_a_user: Precondition,
    ) -> Result<(), IdentityError> {
        let (org_id, user_id) = (membership.org_id(), membership.user_id());
        rows.conditions.push(still_a_user);
        let fwd_key = keys::encode_membership_by_org(org_id, user_id);
        let bytes = serde_json::to_vec(membership).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        rows.conditions.push(Precondition::absent(fwd_key.clone()));
        rows.puts.push((fwd_key, bytes.clone()));
        rows.puts
            .push((keys::encode_membership_by_user(user_id, org_id), bytes));
        Ok(())
    }

    pub(super) fn plan_member_changes(
        &self,
        realm_id: &RealmId,
        org: &Organization,
        add: &[UserId],
        remove: &[UserId],
        rows: &mut RowChange,
    ) -> Result<MemberStep, IdentityError> {
        let prefix = keys::membership_by_org_prefix(org.id());
        let mut current = HashMap::new();
        for entry in self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?
        {
            let member: OrganizationMembership =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let unchanged = Precondition::unchanged(entry.key, entry.value);
            current.insert(member.user_id().clone(), (member.role(), unchanged));
        }
        let mut joining = Vec::new();
        for user_id in add.iter().filter(|id| !current.contains_key(id)) {
            let Some((_, still_a_user)) = self.load_user_row(realm_id, user_id)? else {
                return Err(IdentityError::InvalidInput {
                    reason: format!("member {} is not a user of this realm", user_id.as_uuid()),
                });
            };
            joining.push((user_id.clone(), still_a_user));
        }
        let mut leaving: Vec<UserId> = Vec::new();
        for user_id in remove {
            match current.get(user_id) {
                Some((OrganizationRole::Owner | OrganizationRole::Admin, _)) => {
                    return Err(IdentityError::OrganizationAdministrator {
                        user_id: user_id.clone(),
                    })
                }
                Some(_) => leaving.push(user_id.clone()),
                None => {}
            }
        }
        if !joining.is_empty() {
            if org.status() != OrganizationStatus::Active {
                return Err(IdentityError::OrganizationSuspended);
            }
            let after = current.len() + joining.len() - leaving.len();
            if org
                .config()
                .max_members
                .is_some_and(|max| after > max as usize)
            {
                return Err(IdentityError::MemberLimitReached);
            }
        }

        let complete = joining.len() + leaving.len() <= MEMBERS_PER_WRITE;
        leaving.truncate(MEMBERS_PER_WRITE);
        joining.truncate(MEMBERS_PER_WRITE - leaving.len());
        for user_id in &leaving {
            if let Some((_, unchanged)) = current.remove(user_id) {
                rows.deletes.push(unchanged.key.clone());
                rows.conditions.push(unchanged);
            }
            rows.deletes
                .push(keys::encode_membership_by_user(user_id, org.id()));
        }
        let role_rows = self
            .rbac
            .org_role_rows(realm_id, org.id(), &leaving)
            .map_err(|e| IdentityError::Internal {
                reason: format!("reading the organization roles of a member failed: {e}"),
            })?;
        rows.deletes.extend(role_rows.iter().cloned());
        let mut joined = Vec::with_capacity(joining.len());
        for (user_id, still_a_user) in joining {
            let membership = OrganizationMembership::new(
                org.id().clone(),
                user_id.clone(),
                OrganizationRole::Member,
                self.clock.now(),
                None,
            );
            Self::push_joining_member(rows, &membership, still_a_user)?;
            joined.push(user_id);
        }
        Ok(MemberStep {
            joining: joined,
            leaving,
            role_rows,
            complete,
        })
    }

    pub(super) fn record_member_changes(
        &self,
        realm_id: &RealmId,
        step: &MemberStep,
    ) -> Result<(), IdentityError> {
        for key in &step.role_rows {
            self.rbac.on_replicated_row(realm_id, key);
        }
        let removed = step
            .leaving
            .iter()
            .map(|id| (AuditAction::GroupMemberRemoved, id));
        let added = step
            .joining
            .iter()
            .map(|id| (AuditAction::GroupMemberAdded, id));
        for (action, user_id) in removed.chain(added) {
            self.record_audit(
                realm_id,
                None,
                action,
                "org_membership",
                &user_id.as_uuid().to_string(),
            )?;
        }
        Ok(())
    }

    fn require_active_organization(org: &mut Organization) -> Result<(), IdentityError> {
        if org.status() == OrganizationStatus::Active {
            Ok(())
        } else {
            Err(IdentityError::OrganizationSuspended)
        }
    }

    fn membership_row(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<(OrganizationMembership, Precondition), IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::NotAMember)?;
        let membership =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok((membership, Precondition::unchanged(key.to_vec(), bytes)))
    }

    fn owner_count(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<usize, IdentityError> {
        let member_prefix = keys::membership_by_org_prefix(org_id);
        let member_end = keys::prefix_end(&member_prefix);
        Ok(self
            .storage
            .scan(realm_id, &member_prefix, &member_end)
            .map_err(Self::storage_err)?
            .iter()
            .filter_map(|e| serde_json::from_slice::<OrganizationMembership>(&e.value).ok())
            .filter(|m| m.role() == OrganizationRole::Owner)
            .count())
    }

    pub(super) fn store_member_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        new_role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_realm(realm_id)?;
        let fwd_key = keys::encode_membership_by_org(org_id, user_id);
        let rev_key = keys::encode_membership_by_user(user_id, org_id);
        self.modify_organization(realm_id, org_id, Self::require_active_organization, |_| {
            let (mut membership, unchanged) = self.membership_row(realm_id, &fwd_key)?;
            if membership.role() == OrganizationRole::Owner
                && new_role != OrganizationRole::Owner
                && self.owner_count(realm_id, org_id)? <= 1
            {
                return Err(IdentityError::LastOwner);
            }
            membership.set_role(new_role);
            let bytes =
                serde_json::to_vec(&membership).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            Ok(RowChange {
                conditions: vec![unchanged],
                puts: vec![(fwd_key.clone(), bytes.clone()), (rev_key.clone(), bytes)],
                ..RowChange::default()
            })
        })?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::GroupMemberRoleChanged,
            "org_membership",
            &user_id.as_uuid().to_string(),
        )?;

        self.load_membership(realm_id, org_id, user_id)?
            .ok_or(IdentityError::NotAMember)
    }

    pub(super) fn load_membership(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Option<OrganizationMembership>, IdentityError> {
        let key = keys::encode_membership_by_org(org_id, user_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let membership: OrganizationMembership =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(membership))
            }
            None => Ok(None),
        }
    }

    pub(super) fn load_org_members(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError> {
        let prefix = keys::membership_by_org_prefix(org_id);
        let start = if let Some(cursor_str) = cursor {
            let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key =
                format!("orgm:org:{}:user:{}", org_id.as_uuid(), decoded).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let membership: OrganizationMembership =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(membership);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.user_id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    pub(super) fn load_user_organizations(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError> {
        let prefix = keys::membership_by_user_prefix(user_id);
        let start = if let Some(cursor_str) = cursor {
            let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key =
                format!("orgm:user:{}:org:{}", user_id.as_uuid(), decoded).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let membership: OrganizationMembership =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(membership);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.org_id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    pub(super) fn store_invitation(
        &self,
        realm_id: &RealmId,
        request: &CreateInvitationRequest,
    ) -> Result<(OrganizationInvitation, String), IdentityError> {
        self.require_active_realm(realm_id)?;

        let org = self
            .get_organization(realm_id, &request.org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }

        let email = validation::validate_email(&request.email)?;

        let dedup_key = keys::encode_invitation_org_email(&request.org_id, &email);
        if self
            .storage
            .get(realm_id, &dedup_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateInvitation);
        }

        if let Some(user) = self.get_user_by_email(realm_id, &email)? {
            if self
                .get_membership(realm_id, &request.org_id, user.id())?
                .is_some()
            {
                return Err(IdentityError::AlreadyMember);
            }
        }

        let rng = ring::rand::SystemRandom::new();
        let mut token_bytes = [0u8; 32];
        rng.fill(&mut token_bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "RNG failure".to_string(),
            })?;
        let plaintext_token = URL_SAFE_NO_PAD.encode(token_bytes);

        let token_hash = {
            use ring::digest;
            let digest = digest::digest(&digest::SHA256, plaintext_token.as_bytes());
            hex_encode(digest.as_ref())
        };

        let now = self.clock.now();
        let expires_at = now.add_micros(7 * 24 * 60 * 60 * 1_000_000);

        let invitation_id = InvitationId::generate();
        let invitation = OrganizationInvitation::new(
            invitation_id.clone(),
            request.org_id.clone(),
            email.clone(),
            request.role,
            token_hash.clone(),
            InvitationStatus::Pending,
            expires_at,
            request.invited_by.clone(),
            now,
        );

        let inv_bytes =
            serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let id_key = keys::encode_invitation_id(&invitation_id);
        self.storage
            .put(realm_id, &id_key, &inv_bytes)
            .map_err(Self::storage_err)?;

        let token_key = keys::encode_invitation_token(&token_hash);
        self.storage
            .put(realm_id, &token_key, invitation_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;

        self.storage
            .put(realm_id, &dedup_key, invitation_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;

        let list_key = keys::encode_invitation_list(&request.org_id, &invitation_id);
        self.storage
            .put(realm_id, &list_key, &[])
            .map_err(Self::storage_err)?;

        let ctx = AuditContext {
            actor: Actor::User(request.invited_by.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::InvitationCreated {
                org_id: request.org_id.as_uuid().to_string(),
                email: &email,
                role: format!("{:?}", request.role),
                expires_at_micros: expires_at.as_micros(),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationCreated,
            "org_invitation",
            &invitation_id.as_uuid().to_string(),
        )?;

        Ok((invitation, plaintext_token))
    }

    pub(super) fn redeem_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_realm(realm_id)?;

        let _inv_guard = self.org_write_lock.lock_unpoisoned();

        let token_hash = {
            use ring::digest;
            let digest = digest::digest(&digest::SHA256, token.as_bytes());
            hex_encode(digest.as_ref())
        };

        let token_key = keys::encode_invitation_token(&token_hash);
        let inv_id_bytes = self
            .storage
            .get(realm_id, &token_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;

        let inv_uuid =
            uuid::Uuid::from_slice(&inv_id_bytes).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid invitation UUID: {e}"),
            })?;
        let invitation_id = InvitationId::new(inv_uuid);

        let inv_key = keys::encode_invitation_id(&invitation_id);
        let inv_bytes = self
            .storage
            .get(realm_id, &inv_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;

        let mut invitation: OrganizationInvitation =
            serde_json::from_slice(&inv_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if invitation.status() != InvitationStatus::Pending {
            return Err(IdentityError::InvitationInvalid);
        }

        let now = self.clock.now();
        if now >= invitation.expires_at() {
            return Err(IdentityError::InvitationInvalid);
        }

        let org = self
            .get_organization(realm_id, invitation.org_id())?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }
        if let Some(existing) = self.get_user_by_email(realm_id, invitation.email())? {
            if self
                .get_membership(realm_id, invitation.org_id(), existing.id())?
                .is_some()
            {
                return Err(IdentityError::AlreadyMember);
            }
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_invitation(&invitation_id),
            invitation.expires_at(),
        )? {
            return Err(IdentityError::InvitationInvalid);
        }

        let existing_user = self.get_user_by_email(realm_id, invitation.email())?;
        let user_created = existing_user.is_none();
        let user = if let Some(u) = existing_user {
            u
        } else {
            self.create_user(
                realm_id,
                &CreateUserRequest {
                    email: invitation.email().to_string(),
                    display_name: invitation.email().to_string(),
                    ..Default::default()
                },
            )?
        };

        let membership =
            self.add_member(realm_id, invitation.org_id(), user.id(), invitation.role())?;

        invitation.set_accepted();
        let updated_bytes =
            serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let dedup_key = keys::encode_invitation_org_email(invitation.org_id(), invitation.email());
        self.storage
            .write_batch(realm_id, &[(inv_key, updated_bytes)], &[dedup_key])
            .map_err(Self::storage_err)?;

        let ctx = AuditContext {
            actor: Actor::User(user.id().clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::InvitationAccepted {
                org_id: invitation.org_id().as_uuid().to_string(),
                role: format!("{:?}", invitation.role()),
                user_id: user.id().as_uuid().to_string(),
                user_created,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationAccepted,
            "org_invitation",
            &invitation_id.as_uuid().to_string(),
        )?;

        Ok(membership)
    }

    pub(super) fn cancel_invitation(
        &self,
        realm_id: &RealmId,
        invitation_id: &InvitationId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let inv_key = keys::encode_invitation_id(invitation_id);
        let inv_bytes = self
            .storage
            .get(realm_id, &inv_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;

        let mut invitation: OrganizationInvitation =
            serde_json::from_slice(&inv_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if invitation.status() != InvitationStatus::Pending {
            return Err(IdentityError::InvitationInvalid);
        }
        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_invitation(invitation_id),
            invitation.expires_at(),
        )? {
            return Err(IdentityError::InvitationInvalid);
        }

        invitation.set_revoked();
        let updated_bytes =
            serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &inv_key, &updated_bytes)
            .map_err(Self::storage_err)?;

        let dedup_key = keys::encode_invitation_org_email(invitation.org_id(), invitation.email());
        self.storage
            .delete(realm_id, &dedup_key)
            .map_err(Self::storage_err)?;

        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::InvitationRole {
                org_id: invitation.org_id().as_uuid().to_string(),
                role: format!("{:?}", invitation.role()),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationRevoked,
            "org_invitation",
            &invitation_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    pub(super) fn load_invitations(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationInvitation>, IdentityError> {
        let prefix = keys::invitation_list_prefix(org_id);
        let start = if let Some(cursor_str) = cursor {
            let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key = format!("orgi:list:{}:{}", org_id.as_uuid(), decoded).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let key_str =
                std::str::from_utf8(&entry.key).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if let Some(inv_uuid_str) = key_str.rsplit(':').next() {
                if let Ok(uuid) = uuid::Uuid::parse_str(inv_uuid_str) {
                    let inv_id = InvitationId::new(uuid);
                    let inv_key = keys::encode_invitation_id(&inv_id);
                    if let Some(inv_bytes) = self
                        .storage
                        .get(realm_id, &inv_key)
                        .map_err(Self::storage_err)?
                    {
                        let invitation: OrganizationInvitation = serde_json::from_slice(&inv_bytes)
                            .map_err(|e| IdentityError::Serialization {
                                reason: e.to_string(),
                            })?;
                        items.push(invitation);
                    }
                }
            }
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }
}
