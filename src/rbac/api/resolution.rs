use crate::core::{OrganizationId, RealmId, UserId};
use crate::rbac::{
    AccessRemoval, GroupId, Permission, PermissionSource, RbacError, ResolvedPermissions, RoleId,
    ScopeRequest, Watched,
};
use crate::storage::Precondition;

pub trait ResolutionEngine: Send + Sync {
    fn resolve_permissions(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
        requested_scope: Option<&str>,
    ) -> Result<ResolvedPermissions, RbacError>;

    fn resolve_uncapped(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
    ) -> Result<ResolvedPermissions, RbacError>;

    fn resolve_without(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
        removal: Option<&AccessRemoval>,
    ) -> Result<ResolvedPermissions, RbacError>;

    fn row_to_watch(
        &self,
        realm_id: &RealmId,
        watched: Watched<'_>,
    ) -> Result<Precondition, RbacError>;

    fn permission_sources(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        permission: &Permission,
    ) -> Result<Vec<PermissionSource>, RbacError>;

    fn resolve_with_scopes(
        &self,
        realm_id: &RealmId,
        request: &ScopeRequest<'_>,
    ) -> Result<ResolvedPermissions, RbacError>;

    fn scope_definitions(
        &self,
        realm_id: &RealmId,
        scopes: &[String],
        resource: Option<&crate::core::Uri>,
    ) -> Result<Vec<String>, RbacError>;

    fn resolve_role_permissions(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
    ) -> Result<Vec<Permission>, RbacError>;

    fn group_conferred_permissions(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<Permission>, RbacError>;
}
