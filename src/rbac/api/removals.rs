use crate::core::RealmId;
use crate::rbac::{AccessRemoval, OperatorTurn, RbacError, Role, RoleId, UpdateRoleRequest};

pub trait RemovalEngine: Send + Sync {
    fn operator_turn(&self, realm_id: &RealmId) -> Result<OperatorTurn, RbacError>;

    fn remove_access(
        &self,
        realm_id: &RealmId,
        removal: &AccessRemoval,
        turn: Option<&OperatorTurn>,
    ) -> Result<(), RbacError>;

    fn update_role_in_turn(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        req: &UpdateRoleRequest,
        turn: Option<&OperatorTurn>,
    ) -> Result<Role, RbacError>;
}
