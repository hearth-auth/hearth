use crate::audit::{AuditAction, AuditContext, AuditMetadata};
use crate::core::{InvitationId, OrganizationId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::mfa_policy::check_org_requirement;
use crate::identity::prelude::*;
use crate::identity::types::{
    AgentOwner, CreateInvitationRequest, CreateOrganizationRequest, ExternalIdChange,
    InvitationAcceptor, InvitationDetails, Organization, OrganizationInvitation,
    OrganizationMembership, OrganizationRole, OrganizationStatus, Page, ScimMembersStored,
    UpdateOrganizationRequest, UpdateScimOrganizationRequest,
};
use crate::identity::{keys, validation};
use crate::rbac::RbacError;
use crate::storage::Precondition;

use super::access_cut::{Made, RowChange};
use super::memberships::MemberStep;
use super::scim_ids::ScimSubject;
use super::{audit_metadata, EmbeddedIdentityEngine, StoredSlugReservation};

impl EmbeddedIdentityEngine {
    pub(super) fn create_organization_impl(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
        scim_external_id: Option<&ExternalIdChange>,
    ) -> Result<Organization, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_organization",
            });
        }
        self.require_active_or_importing_realm(realm_id)?;
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if let Some(quotas) = &realm.config().quotas {
                if let Some(max) = quotas.max_orgs {
                    let prefix = keys::org_id_scan_prefix();
                    self.check_resource_quota(realm_id, "orgs", &prefix, max)?;
                }
            }
        }
        let (slug, name) = validation::validate_organization(&request.slug, &request.name)?;

        let slug_lower = slug.to_ascii_lowercase();
        if self.config.reserved_slugs.iter().any(|r| r == &slug_lower) {
            return Err(IdentityError::ReservedSlug { slug: slug.clone() });
        }

        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        let org_attr_defs = realm
            .config()
            .attribute_definitions
            .as_ref()
            .map(|d| d.organizations.as_slice());
        validation::validate_attributes(&request.attributes, org_attr_defs)?;

        let now = self.clock.now();
        let org_id = OrganizationId::generate();
        let description = request.description.clone().unwrap_or_default();
        let config = request.config.clone().unwrap_or_default();
        check_org_requirement(realm.config(), false.into(), config.mfa_required)?;

        let mut org = Organization::new(
            org_id.clone(),
            name,
            slug.clone(),
            description,
            OrganizationStatus::Active,
            config,
            now,
            now,
        );
        org.set_attributes(request.attributes.clone());
        if scim_external_id.is_some() {
            org.mark_scim_provisioned();
        }
        let link = || {
            let change = scim_external_id.unwrap_or(&ExternalIdChange::Keep);
            self.external_id_rows(realm_id, ScimSubject::Group(&org_id), change)
        };
        let id_key = keys::encode_org_id(&org_id);
        let org_bytes = serde_json::to_vec(&org).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let slug_key = keys::encode_org_slug(&slug);
        let reservation_key = keys::encode_org_slug_reservation(realm_id, &slug);
        let puts = [
            (id_key, org_bytes),
            (slug_key.clone(), org_id.as_uuid().as_bytes().to_vec()),
        ];
        loop {
            if self
                .storage
                .get(realm_id, &slug_key)
                .map_err(Self::storage_err)?
                .is_some()
            {
                return Err(IdentityError::DuplicateOrgSlug);
            }
            let reserved = self
                .storage
                .get(realm_id, &reservation_key)
                .map_err(Self::storage_err)?;
            if self.slug_in_cooldown(reserved.as_deref()) {
                return Err(IdentityError::SlugInCooldown { slug });
            }
            let mut rows = link()?;
            rows.puts.extend(puts.clone());
            rows.deletes
                .extend(reserved.iter().map(|_| reservation_key.clone()));
            rows.conditions.extend([
                Precondition::absent(slug_key.clone()),
                Precondition {
                    key: reservation_key.clone(),
                    expected: reserved,
                },
            ]);
            if self.write_if(realm_id, &rows.conditions, &rows.puts, &rows.deletes)? {
                break;
            }
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::OrgCreated,
            "org",
            &org_id.as_uuid().to_string(),
        )?;

        Ok(org)
    }
}

impl OrganizationEngine for EmbeddedIdentityEngine {
    fn get_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<Organization>, IdentityError> {
        let key = keys::encode_org_id(org_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let org: Organization =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(org))
            }
            None => Ok(None),
        }
    }

    fn get_organization_by_slug(
        &self,
        realm_id: &RealmId,
        slug: &str,
    ) -> Result<Option<Organization>, IdentityError> {
        let slug_key = keys::encode_org_slug(slug);
        match self
            .storage
            .get(realm_id, &slug_key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let uuid =
                    uuid::Uuid::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: format!("invalid org UUID in slug index: {e}"),
                    })?;
                let org_id = OrganizationId::new(uuid);
                self.get_organization(realm_id, &org_id)
            }
            None => Ok(None),
        }
    }

    fn update_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        request: &UpdateOrganizationRequest,
    ) -> Result<Organization, IdentityError> {
        self.require_active_realm(realm_id)?;
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "update_organization",
            });
        }
        let change = |org: &mut Organization| {
            if let Some(ref name) = request.name {
                let validated = validation::validate_display_name(name)?;
                org.set_name(validated);
            }
            if let Some(ref description) = request.description {
                org.set_description(description.clone());
            }
            if let Some(status) = request.status {
                org.set_status(status);
            }
            if let Some(ref config) = request.config {
                let realm = self
                    .get_realm(realm_id)?
                    .ok_or(IdentityError::RealmNotFound)?;
                let before = org.config().mfa_required;
                check_org_requirement(realm.config(), before, config.mfa_required)?;
                org.set_config(config.clone());
            }
            if let Some(ref attrs) = request.attributes {
                let realm = self
                    .get_realm(realm_id)?
                    .ok_or(IdentityError::RealmNotFound)?;
                let org_attr_defs = realm
                    .config()
                    .attribute_definitions
                    .as_ref()
                    .map(|d| d.organizations.as_slice());
                validation::validate_attributes(attrs, org_attr_defs)?;
                org.set_attributes(attrs.clone());
            }
            Ok(())
        };
        let (before, org) =
            self.modify_organization(realm_id, org_id, change, |_| Ok(RowChange::default()))?;
        let previous_mfa = before.config().mfa_required;

        let mut updated = Made::new(()).and(self.record_audit(
            realm_id,
            None,
            AuditAction::OrgUpdated,
            "org",
            &org_id.as_uuid().to_string(),
        ));
        if org.status() != OrganizationStatus::Active {
            let owner = AgentOwner::Organization(org_id.clone());
            updated = updated.and(self.cut_off_owned_agents(realm_id, &owner));
        }
        let mfa = org.config().mfa_required;
        if mfa != previous_mfa {
            let ctx = AuditContext {
                actor: crate::audit::Actor::System,
                metadata: Some(AuditMetadata::of(&audit_metadata::Change {
                    old: previous_mfa,
                    new: mfa,
                })),
            };
            updated = updated.and(self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::MfaRequirementChanged,
                "org",
                &org_id.as_uuid().to_string(),
            ));
        }

        updated.finish().map(|()| org)
    }

    fn delete_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        self.require_active_realm(realm_id)?;
        let org = self
            .get_organization(realm_id, org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;

        self.delete_org_invitations(realm_id, org_id)?;
        self.release_org_slug(realm_id, &org)?;
        let agents =
            self.delete_owned_agents(realm_id, &AgentOwner::Organization(org_id.clone()))?;

        self.rbac
            .purge_org_roles_for_org(realm_id, org_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during delete_organization: {e}"),
            })?;

        self.delete_org_row(realm_id, org_id)?;

        agents
            .and(self.record_audit(
                realm_id,
                None,
                AuditAction::OrgDeleted,
                "org",
                &org_id.as_uuid().to_string(),
            ))
            .finish()
            .map(drop)
    }

    fn list_organizations(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Organization>, IdentityError> {
        let prefix = keys::org_id_scan_prefix();
        let (entries, total) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            let org: Organization =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(org);
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn create_scim_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
        external_id: Option<&str>,
    ) -> Result<Organization, IdentityError> {
        let external_id = external_id.map_or(ExternalIdChange::Keep, |id| {
            ExternalIdChange::Set(id.to_string())
        });
        self.create_organization_impl(realm_id, request, Some(&external_id))
    }

    fn update_scim_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        request: &UpdateScimOrganizationRequest,
    ) -> Result<ScimMembersStored, IdentityError> {
        self.require_active_realm(realm_id)?;
        let mut step = MemberStep::default();
        self.modify_organization(
            realm_id,
            org_id,
            |org| {
                if request
                    .expected_updated_at
                    .is_some_and(|expected| expected != org.updated_at())
                {
                    return Err(IdentityError::VersionMismatch);
                }
                if let Some(name) = &request.name {
                    org.set_name(validation::validate_display_name(name)?);
                }
                Ok(())
            },
            |org| {
                let mut rows = self.external_id_rows(
                    realm_id,
                    ScimSubject::Group(org_id),
                    &request.external_id,
                )?;
                step = self.plan_member_changes(
                    realm_id,
                    org,
                    &request.add_members,
                    &request.remove_members,
                    &mut rows,
                )?;
                Ok(rows)
            },
        )?;
        let stored = if step.complete {
            ScimMembersStored::All
        } else {
            ScimMembersStored::Part
        };
        Made::new(stored)
            .and(self.record_member_changes(realm_id, org_id, &step, request.audit.as_ref()))
            .and(self.record_audit(
                realm_id,
                request.audit.as_ref(),
                AuditAction::OrgUpdated,
                "org",
                &org_id.as_uuid().to_string(),
            ))
            .finish()
    }

    fn create_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError> {
        self.create_organization_impl(realm_id, request, None)
    }

    fn add_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.insert_membership(realm_id, org_id, user_id, role)
    }

    fn grant_organization_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
    ) -> Result<bool, IdentityError> {
        loop {
            let still_member = [self
                .membership_as_stored(realm_id, org_id, user_id)?
                .ok_or(IdentityError::NotAMember)?];
            match self.rbac.add_additional_role_while(
                realm_id,
                org_id,
                user_id,
                role_name,
                &still_member,
            ) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(RbacError::RoleNotFound) => return Ok(false),
                Err(e @ RbacError::RoleScopeKind { .. }) => {
                    return Err(IdentityError::InvalidInput {
                        reason: e.to_string(),
                    })
                }
                Err(e) => {
                    return Err(IdentityError::Internal {
                        reason: format!("extra organization role: {e}"),
                    })
                }
            }
        }
    }

    fn remove_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        self.delete_membership(realm_id, org_id, user_id)
    }

    fn update_member_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        new_role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.store_member_role(realm_id, org_id, user_id, new_role)
    }

    fn get_membership(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Option<OrganizationMembership>, IdentityError> {
        self.load_membership(realm_id, org_id, user_id)
    }

    fn organization_as_stored(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Precondition, IdentityError> {
        self.row_as_seen(realm_id, keys::encode_org_id(org_id))
    }

    fn membership_as_stored(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Option<Precondition>, IdentityError> {
        let key = keys::encode_membership_by_org(org_id, user_id);
        let stored = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        Ok(stored.map(|row| Precondition::unchanged(key, row)))
    }

    fn list_members(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError> {
        self.load_org_members(realm_id, org_id, cursor, limit)
    }

    fn list_user_organizations(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError> {
        self.load_user_organizations(realm_id, user_id, cursor, limit)
    }

    fn create_invitation(
        &self,
        realm_id: &RealmId,
        request: &CreateInvitationRequest,
    ) -> Result<(OrganizationInvitation, String), IdentityError> {
        self.store_invitation(realm_id, request)
    }

    fn accept_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
        acceptor: &InvitationAcceptor,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.redeem_invitation(realm_id, token, acceptor)
    }

    fn invitation_details(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<InvitationDetails, IdentityError> {
        self.invitation_details(realm_id, token)
    }

    fn revoke_invitation(
        &self,
        realm_id: &RealmId,
        invitation_id: &InvitationId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        self.cancel_invitation(realm_id, invitation_id)
    }

    fn list_invitations(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationInvitation>, IdentityError> {
        self.load_invitations(realm_id, org_id, cursor, limit)
    }
}

impl EmbeddedIdentityEngine {
    fn delete_org_row(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        let id_key = keys::encode_org_id(org_id);
        while let Some(row) = self
            .storage
            .get(realm_id, &id_key)
            .map_err(Self::storage_err)?
        {
            self.delete_org_memberships(realm_id, org_id)?;
            self.delete_org_scim_link(realm_id, org_id)?;
            let unchanged = Precondition::unchanged(id_key.clone(), row);
            if self.write_if(realm_id, &[unchanged], &[], std::slice::from_ref(&id_key))? {
                break;
            }
        }
        Ok(())
    }

    fn delete_org_memberships(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        let member_prefix = keys::membership_by_org_prefix(org_id);
        let member_end = keys::prefix_end(&member_prefix);
        let members = self
            .storage
            .scan(realm_id, &member_prefix, &member_end)
            .map_err(Self::storage_err)?;

        for entry in &members {
            if let Ok(membership) = serde_json::from_slice::<OrganizationMembership>(&entry.value) {
                let reverse_key = keys::encode_membership_by_user(membership.user_id(), org_id);
                self.storage
                    .delete(realm_id, &reverse_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }
        Ok(())
    }

    fn delete_org_invitations(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        let inv_list_prefix = keys::invitation_list_prefix(org_id);
        let inv_list_end = keys::prefix_end(&inv_list_prefix);
        let inv_list_entries = self
            .storage
            .scan(realm_id, &inv_list_prefix, &inv_list_end)
            .map_err(Self::storage_err)?;

        for entry in &inv_list_entries {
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
                        if let Ok(invitation) =
                            serde_json::from_slice::<OrganizationInvitation>(&inv_bytes)
                        {
                            let token_key = keys::encode_invitation_token(invitation.token_hash());
                            self.storage
                                .delete(realm_id, &token_key)
                                .map_err(Self::storage_err)?;
                            let email_key =
                                keys::encode_invitation_org_email(org_id, invitation.email());
                            self.storage
                                .delete(realm_id, &email_key)
                                .map_err(Self::storage_err)?;
                        }
                    }
                    self.storage
                        .delete(realm_id, &inv_key)
                        .map_err(Self::storage_err)?;
                }
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }
        Ok(())
    }

    fn release_org_slug(
        &self,
        realm_id: &RealmId,
        org: &Organization,
    ) -> Result<(), IdentityError> {
        let slug_key = keys::encode_org_slug(org.slug());
        let now_micros = self.clock.now().as_micros();
        let cooldown_micros = i64::try_from(self.config.slug_cooldown_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000);
        let reservation = StoredSlugReservation {
            slug: org.slug().to_string(),
            expires_at_micros: now_micros.saturating_add(cooldown_micros),
        };
        let bytes = serde_json::to_vec(&reservation).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let owner = org.id().as_uuid().as_bytes().to_vec();
        let reservation_key = keys::encode_org_slug_reservation(realm_id, org.slug());
        self.write_if(
            realm_id,
            &[Precondition::unchanged(slug_key.clone(), owner)],
            &[(reservation_key, bytes)],
            &[slug_key],
        )?;
        Ok(())
    }

    fn delete_org_scim_link(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        let scim_fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        if let Some(ext_bytes) = self
            .storage
            .get(realm_id, &scim_fwd_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(ext_str) = std::str::from_utf8(&ext_bytes) {
                let reverse_key = keys::encode_scim_ext_group_key(ext_str);
                self.storage
                    .delete(realm_id, &reverse_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &scim_fwd_key)
                .map_err(Self::storage_err)?;
        }
        Ok(())
    }
}
