use crate::core::{RealmId, UserId};
use crate::rbac::{
    GroupId, GroupMember, Permission, RbacEngine, RbacError, RoleId, UpdateRoleRequest,
};

use super::admin_auth::SUPERUSER_PERMISSION;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Grant<'a> {
    Permission(&'a Permission),
    Role(&'a RoleId),
    Group(&'a GroupId),
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Recipient<'a> {
    Nobody,
    User(&'a UserId),
    Group(&'a GroupId),
    Member(&'a GroupMember),
    HoldersOf(&'a RoleId, &'a UpdateRoleRequest),
}

pub(crate) fn permission_beyond_caller<'g>(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    held: &[String],
    grants: impl IntoIterator<Item = Grant<'g>>,
) -> Result<Option<Permission>, RbacError> {
    if held.iter().any(|p| p == SUPERUSER_PERMISSION) {
        return Ok(None);
    }
    for grant in grants {
        let conferred = match grant {
            Grant::Permission(permission) => vec![permission.clone()],
            Grant::Role(role) => {
                if rbac.get_role(realm_id, role)?.is_none() {
                    return Err(RbacError::RoleNotFound);
                }
                rbac.resolve_role_permissions(realm_id, role)?
            }
            Grant::Group(group) => {
                if rbac.get_group(realm_id, group)?.is_none() {
                    return Err(RbacError::GroupNotFound);
                }
                rbac.group_conferred_permissions(realm_id, group)?
            }
        };
        let missing = conferred
            .into_iter()
            .find(|p| !held.iter().any(|h| h == p.as_str()));
        if missing.is_some() {
            return Ok(missing);
        }
    }
    Ok(None)
}
