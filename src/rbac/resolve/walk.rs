use std::collections::{BTreeSet, HashSet};

use crate::core::{OrganizationId, RealmId, UserId};
use crate::rbac::error::RbacError;
use crate::rbac::types::{GroupId, OrphanKind, OrphanRef, Permission, RoleAssignment, RoleId};

use super::{assignment_applies, expand_role, Resolver, RoleWalk};

#[derive(Default)]
pub(super) struct WalkState {
    pub(super) role_names: BTreeSet<String>,
    pub(super) perms: BTreeSet<Permission>,
    visited: HashSet<RoleId>,
    path: HashSet<RoleId>,
    pub(super) orphans: BTreeSet<OrphanRef>,
}

impl WalkState {
    pub(super) fn walk(&mut self) -> RoleWalk<'_> {
        RoleWalk {
            role_names: &mut self.role_names,
            perms: &mut self.perms,
            visited: &mut self.visited,
            path: &mut self.path,
            orphans: &mut self.orphans,
        }
    }
}

pub(super) fn applicable_assignments<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    user_id: &UserId,
    groups: &[GroupId],
    org_id: Option<&OrganizationId>,
) -> Result<Vec<RoleAssignment>, RbacError> {
    let mut assignments: Vec<RoleAssignment> = Vec::new();
    for ra in resolver.user_assignments(realm_id, user_id)? {
        if assignment_applies(&ra, org_id) {
            assignments.push(ra);
        }
    }
    for gid in groups {
        for ra in resolver.group_assignments(realm_id, gid)? {
            if assignment_applies(&ra, org_id) {
                assignments.push(ra);
            }
        }
    }
    Ok(assignments)
}

pub(super) fn expand_additional_roles<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    oid: &OrganizationId,
    user_id: &UserId,
    state: &mut WalkState,
) -> Result<(), RbacError> {
    for name in resolver.additional_roles(realm_id, oid, user_id)? {
        match resolver.get_role_id_by_name(realm_id, &name)? {
            Some(rid) => {
                expand_role(resolver, realm_id, &rid, &mut state.walk(), 0)?;
            }
            None => {
                state.orphans.insert(OrphanRef {
                    kind: OrphanKind::RoleName,
                    reference: name,
                });
            }
        }
    }
    Ok(())
}

pub(super) fn drop_archived_permissions<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    state: &mut WalkState,
) -> Result<(), RbacError> {
    let mut archived: Vec<Permission> = Vec::new();
    for p in &state.perms {
        if !p.is_tool_deny() && resolver.permission_archived(realm_id, p)? {
            archived.push(p.clone());
        }
    }
    for p in archived {
        state.perms.remove(&p);
        state.orphans.insert(OrphanRef {
            kind: OrphanKind::Permission,
            reference: p.as_str().to_string(),
        });
    }
    Ok(())
}
