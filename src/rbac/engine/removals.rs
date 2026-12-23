use crate::core::{RealmId, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::operator_turn::OperatorTurn;
use crate::rbac::prelude::*;
use crate::rbac::types::{
    AccessRemoval, AssignmentId, GroupId, GroupMember, Permission, Role, RoleId, Scope,
    UpdateRoleRequest,
};

use super::conditional::Change;
use super::EmbeddedRbacEngine;

impl RemovalEngine for EmbeddedRbacEngine {
    fn operator_turn(&self, realm_id: &RealmId) -> Result<OperatorTurn, RbacError> {
        let row = self.row_as_read(realm_id, keys::OPERATOR_TURN.to_vec())?;
        Ok(OperatorTurn::seen(row))
    }

    fn remove_access(
        &self,
        realm_id: &RealmId,
        removal: &AccessRemoval,
        turn: Option<&OperatorTurn>,
    ) -> Result<(), RbacError> {
        let deletes = match removal {
            AccessRemoval::Assignment(id) => self.assignment_rows(realm_id, id)?,
            AccessRemoval::Permission(user, permission, scope) => {
                Self::user_permission_rows(realm_id, user, permission, scope).to_vec()
            }
            AccessRemoval::Member(group, member) => Self::member_rows(group, member).to_vec(),
            AccessRemoval::Group(id) => return self.remove_group(realm_id, id, turn),
            AccessRemoval::Role(id) => return self.remove_role(realm_id, id, true, turn),
            AccessRemoval::RolePermissions(id, permissions) => {
                let req = UpdateRoleRequest {
                    permissions: Some(permissions.clone()),
                    ..UpdateRoleRequest::default()
                };
                return self
                    .update_role_in_turn(realm_id, id, &req, turn)
                    .map(|_| ());
            }
        };
        loop {
            let change = Change {
                deletes: deletes.clone(),
                ..Change::default()
            };
            if self.commit_in_turn(realm_id, change, turn)? {
                return Ok(());
            }
        }
    }

    fn update_role_in_turn(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        req: &UpdateRoleRequest,
        turn: Option<&OperatorTurn>,
    ) -> Result<Role, RbacError> {
        self.edit_role(realm_id, role_id, req, turn)
    }
}

impl EmbeddedRbacEngine {
    pub(super) fn commit_in_turn(
        &self,
        realm_id: &RealmId,
        mut change: Change,
        turn: Option<&OperatorTurn>,
    ) -> Result<bool, RbacError> {
        let Some(turn) = turn else {
            return self.commit(realm_id, &change);
        };
        change.conditions.push(turn.row().clone());
        change.puts.push(turn.next_row());
        if self.commit(realm_id, &change)? {
            return Ok(true);
        }
        if self.operator_turn(realm_id)? == *turn {
            return Ok(false);
        }
        Err(RbacError::OperatorTurnTaken)
    }

    fn assignment_rows(
        &self,
        realm_id: &RealmId,
        id: &AssignmentId,
    ) -> Result<Vec<Vec<u8>>, RbacError> {
        let Some(a) = self.load_assignment(realm_id, id)? else {
            return Err(RbacError::AssignmentNotFound);
        };
        let mut rows = Self::assignment_keys(&a).to_vec();
        for same in self.subject_assignments(realm_id, &a.subject)? {
            if same.role_id == a.role_id && same.scope == a.scope {
                rows.extend(Self::assignment_keys(&same));
            }
        }
        Ok(rows)
    }

    fn user_permission_rows(
        realm_id: &RealmId,
        user_id: &UserId,
        permission: &Permission,
        scope: &Scope,
    ) -> [Vec<u8>; 2] {
        let name = permission.as_str();
        [
            keys::encode_user_permission(realm_id, user_id, scope, name),
            keys::encode_user_permission_by_perm(realm_id, name, scope, user_id),
        ]
    }

    fn member_rows(group_id: &GroupId, member: &GroupMember) -> [Vec<u8>; 2] {
        [
            keys::encode_gm_forward(group_id, member),
            keys::encode_gm_reverse(member, group_id),
        ]
    }
}
