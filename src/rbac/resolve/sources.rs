use crate::core::{RealmId, UserId};
use crate::rbac::error::RbacError;
use crate::rbac::types::{Permission, PermissionSource, Subject};

use super::walk::{applicable_assignments, WalkState};
use super::{bfs_groups, expand_role, extra_applies, Resolver};

pub(crate) fn permission_sources<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    user_id: &UserId,
    permission: &Permission,
) -> Result<Vec<PermissionSource>, RbacError> {
    let mut sources = Vec::new();
    for grant in resolver.user_permissions(realm_id, user_id)? {
        if &grant.permission == permission && extra_applies(&grant, None) {
            sources.push(PermissionSource::Direct);
        }
    }
    let groups = bfs_groups(resolver, realm_id, user_id)?;
    for assignment in applicable_assignments(resolver, realm_id, user_id, &groups, None)? {
        let mut state = WalkState::default();
        expand_role(
            resolver,
            realm_id,
            &assignment.role_id,
            &mut state.walk(),
            0,
        )?;
        if state.perms.contains(permission) {
            sources.push(match assignment.subject {
                Subject::User(_) => PermissionSource::Role(assignment.role_id),
                Subject::Group(group) => PermissionSource::Group(group),
            });
        }
    }
    Ok(sources)
}
