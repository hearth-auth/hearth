use std::sync::Arc;

use super::WebState;
use crate::core::RealmId;

pub(super) fn check_user_admin(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> bool {
    match state
        .rbac
        .resolve_permissions(user_id, realm_id, None, None)
    {
        Ok(resolved) => resolved
            .permissions
            .iter()
            .any(|p| p.as_str() == "hearth.admin"),
        Err(_) => false,
    }
}
pub(super) fn set_user_admin(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
    grant: bool,
) -> Result<(), crate::rbac::RbacError> {
    state.rbac.seed_realm(realm_id)?;
    let role = state
        .rbac
        .get_role_by_name(realm_id, "realm.admin")?
        .ok_or(crate::rbac::RbacError::RoleNotFound)?;
    if grant {
        state.rbac.assign_role(
            realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(user_id.clone()),
                role_id: role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )?;
    } else {
        let assignments = state.rbac.list_user_assignments(realm_id, user_id)?;
        for a in assignments {
            if a.role_id == role.id {
                state.rbac.unassign_role(realm_id, &a.id)?;
            }
        }
    }
    Ok(())
}
