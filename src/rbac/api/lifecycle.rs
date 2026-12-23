use std::collections::BTreeMap;

use crate::core::{OrganizationId, RealmId, UserId};
use crate::rbac::{Group, ProtectedResource, RbacError, RoleId, RoleSpec, ScopeSpec};

pub trait LifecycleEngine: Send + Sync {
    fn purge_org_roles_for_user(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<usize, RbacError>;

    fn org_role_rows(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        users: &[UserId],
    ) -> Result<Vec<Vec<u8>>, RbacError>;

    fn purge_org_roles_for_org(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<usize, RbacError>;

    fn purge_user_from_realm(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), RbacError>;

    fn seed_realm(&self, realm_id: &RealmId) -> Result<(), RbacError>;

    fn reconcile_permissions(
        &self,
        realm_id: &RealmId,
        permission_names: &[String],
    ) -> Result<(), RbacError>;

    fn reconcile_roles(&self, realm_id: &RealmId, specs: &[RoleSpec]) -> Result<(), RbacError>;

    fn holders_over_a_token_limit(
        &self,
        realm_id: &RealmId,
        roles: &[RoleId],
        max_holders: usize,
    ) -> Result<BTreeMap<(String, usize), usize>, RbacError>;

    fn reconcile_scopes(&self, realm_id: &RealmId, specs: &[ScopeSpec]) -> Result<(), RbacError>;

    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        resources: &[ProtectedResource],
    ) -> Result<(), RbacError>;

    fn reconcile_groups(&self, realm_id: &RealmId, groups: &[Group]) -> Result<(), RbacError>;

    fn archive_removed_permissions(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError>;

    fn archive_removed_roles(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError>;
}
