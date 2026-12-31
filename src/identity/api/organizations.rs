use crate::core::{InvitationId, OrganizationId, PageRequest, PagedResult, RealmId, UserId};
use crate::identity::{
    CreateInvitationRequest, CreateOrganizationRequest, IdentityError, InvitationAcceptor,
    InvitationDetails, Organization, OrganizationInvitation, OrganizationMembership,
    OrganizationRole, Page, ScimMembersStored, UpdateOrganizationRequest,
    UpdateScimOrganizationRequest,
};
use crate::storage::Precondition;

pub trait OrganizationEngine: Send + Sync {
    fn create_scim_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
        external_id: Option<&str>,
    ) -> Result<Organization, IdentityError>;

    fn update_scim_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        request: &UpdateScimOrganizationRequest,
    ) -> Result<ScimMembersStored, IdentityError>;

    fn create_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError>;

    fn get_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<Organization>, IdentityError>;

    fn get_organization_by_slug(
        &self,
        realm_id: &RealmId,
        slug: &str,
    ) -> Result<Option<Organization>, IdentityError>;

    fn update_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        request: &UpdateOrganizationRequest,
    ) -> Result<Organization, IdentityError>;

    fn delete_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError>;

    fn list_organizations(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Organization>, IdentityError>;

    fn add_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError>;

    fn grant_organization_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
    ) -> Result<bool, IdentityError>;

    fn remove_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn update_member_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        new_role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError>;

    fn get_membership(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Option<OrganizationMembership>, IdentityError>;

    fn organization_as_stored(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Precondition, IdentityError>;

    fn membership_as_stored(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Option<Precondition>, IdentityError>;

    fn list_members(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError>;

    fn list_user_organizations(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError>;

    fn create_invitation(
        &self,
        realm_id: &RealmId,
        request: &CreateInvitationRequest,
    ) -> Result<(OrganizationInvitation, String), IdentityError>;

    fn accept_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
        acceptor: &InvitationAcceptor,
    ) -> Result<OrganizationMembership, IdentityError>;

    fn invitation_details(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<InvitationDetails, IdentityError>;

    fn revoke_invitation(
        &self,
        realm_id: &RealmId,
        invitation_id: &InvitationId,
    ) -> Result<(), IdentityError>;

    fn list_invitations(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationInvitation>, IdentityError>;
}
