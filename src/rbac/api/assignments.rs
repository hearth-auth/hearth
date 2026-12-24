use crate::core::{OrganizationId, RealmId, UserId};
use crate::rbac::{
    AssignRoleRequest, AssignmentId, GroupId, Page, RbacError, RoleAssignment, RoleId, RoleSubject,
};
use crate::storage::Precondition;

pub trait AssignmentEngine: Send + Sync {
    fn claim_first_administrator(
        &self,
        system_realm: &RealmId,
        user_id: &UserId,
    ) -> Result<UserId, RbacError>;

    fn first_administrator(&self, system_realm: &RealmId) -> Result<Option<UserId>, RbacError>;

    fn assign_role(
        &self,
        realm_id: &RealmId,
        req: &AssignRoleRequest,
    ) -> Result<RoleAssignment, RbacError>;

    fn assign_role_while(
        &self,
        realm_id: &RealmId,
        req: &AssignRoleRequest,
        unchanged: &[Precondition],
    ) -> Result<Option<RoleAssignment>, RbacError>;

    fn unassign_role(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<(), RbacError>;

    fn get_assignment(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<Option<RoleAssignment>, RbacError>;

    fn list_user_org_contexts(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<OrganizationId>, RbacError>;

    fn list_user_assignments(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError>;

    fn list_group_assignments(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError>;

    fn list_role_members(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<RoleSubject>, RbacError>;
}
