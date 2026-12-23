use std::sync::Arc;

use super::WebState;
use crate::core::RealmId;
use crate::protocol::operator_turn::NotRemoved;
use crate::rbac::{PermissionSource, RbacError};

pub(super) fn check_user_admin(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> bool {
    crate::protocol::admin_auth::holds_admin(state.rbac.as_ref(), realm_id, user_id)
}

pub(super) fn check_admin_ends_with_the_role(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> Result<(), String> {
    let unread = |e: crate::rbac::RbacError| {
        tracing::warn!(error = %e, "read where the admin rights come from failed");
        "Unable to read where the admin rights come from right now. Nothing was changed."
            .to_string()
    };
    let rbac = state.rbac.as_ref();
    let admin = crate::rbac::Permission::new("hearth.admin").map_err(|_| String::new())?;
    let mut others = Vec::new();
    for source in rbac
        .permission_sources(user_id, realm_id, &admin)
        .map_err(unread)?
    {
        match source {
            PermissionSource::Direct => others.push("the direct permission hearth.admin".into()),
            PermissionSource::Role(id) => {
                let role = rbac.get_role(realm_id, &id).map_err(unread)?;
                let name = role.map(|r| r.name).unwrap_or_default();
                if name != "realm.admin" {
                    others.push(format!("the role {name}"));
                }
            }
            PermissionSource::Group(id) => {
                let group = rbac.get_group(realm_id, &id).map_err(unread)?;
                let name = group.map(|g| g.name).unwrap_or_default();
                others.push(format!("the group {name}"));
            }
        }
    }
    if others.is_empty() {
        return Ok(());
    }
    others.sort_unstable();
    others.dedup();
    Err(format!(
        "Nothing was changed: this user also gets the admin rights from {}. Take that away first.",
        others.join(", ")
    ))
}

pub(super) fn set_user_admin(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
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
                state
                    .operators(&state.identity, realm_id, session)
                    .remove(&crate::rbac::AccessRemoval::Assignment(a.id))
                    .map_err(|refused| match refused {
                        NotRemoved::OwnRights => RbacError::OperatorTurnTaken,
                        NotRemoved::Failed(e) => e,
                    })?;
            }
        }
    }
    Ok(())
}
