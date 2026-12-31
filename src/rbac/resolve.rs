use std::collections::{BTreeSet, HashSet, VecDeque};

use crate::core::ClientTrustLevel;
use crate::core::{OrganizationId, RealmId, Uri, UserId};
use crate::rbac::registry::{classify_scope_string, ScopeKind};
use crate::rbac::tool_permissions::{remove_denied_tools, ToolGroupMap};

use super::error::RbacError;
#[cfg(test)]
use super::types::Subject;
use super::types::{
    CycleKind, GroupId, GroupMember, OrphanKind, OrphanRef, Permission, ResolvedPermissions, Role,
    RoleAssignment, RoleId, RoleStatus, Scope, ScopeMode, ScopeRequest, TraversalKind,
    UserPermissionGrant,
};

mod sources;
mod walk;

pub(crate) use sources::permission_sources;

use walk::{applicable_assignments, drop_archived_permissions, expand_additional_roles, WalkState};

pub(crate) const MAX_GROUP_DEPTH: usize = 10;
pub(crate) const MAX_GROUP_BREADTH: usize = 1000;
pub(crate) const MAX_ROLE_DEPTH: usize = 10;
pub(crate) const MAX_PERMISSIONS_PER_TOKEN: usize = 100;
pub(crate) const MAX_ROLES_PER_TOKEN: usize = 50;
pub(crate) const MAX_GROUPS_PER_TOKEN: usize = 50;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScopeLookup {
    Missing,
    NoNarrowing,
    Bundle(Vec<Permission>),
}

pub(crate) trait Resolver {
    fn resolve_full_cached(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
    ) -> Result<ResolvedPermissions, RbacError> {
        resolve_full(self, user_id, realm_id, org_id)
    }

    fn parent_groups_of(
        &self,
        realm_id: &RealmId,
        member: &GroupMember,
    ) -> Result<Vec<GroupId>, RbacError>;

    fn user_assignments(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError>;

    fn group_assignments(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError>;

    fn get_role(&self, realm_id: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError>;

    fn get_group_slug(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Option<String>, RbacError>;

    fn scope_permissions(
        &self,
        realm_id: &RealmId,
        scope_name: &str,
    ) -> Result<ScopeLookup, RbacError>;

    fn resource_scope_permissions(
        &self,
        realm_id: &RealmId,
        resource_uri: &Uri,
        scope_name: &str,
    ) -> Result<ScopeLookup, RbacError>;

    fn user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError>;

    fn get_role_id_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<RoleId>, RbacError>;

    fn permission_archived(
        &self,
        realm_id: &RealmId,
        permission: &Permission,
    ) -> Result<bool, RbacError>;

    fn first_unknown_permission(
        &self,
        realm_id: &RealmId,
        permissions: BTreeSet<Permission>,
    ) -> Result<Option<Permission>, RbacError>;

    fn additional_roles(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Vec<String>, RbacError>;
}

pub(crate) fn resolve_full<R: Resolver + ?Sized>(
    resolver: &R,
    user_id: &UserId,
    realm_id: &RealmId,
    org_id: Option<&OrganizationId>,
) -> Result<ResolvedPermissions, RbacError> {
    let groups = bfs_groups(resolver, realm_id, user_id)?;
    let assignments = applicable_assignments(resolver, realm_id, user_id, &groups, org_id)?;

    let mut state = WalkState::default();
    for ra in &assignments {
        expand_role(resolver, realm_id, &ra.role_id, &mut state.walk(), 0)?;
    }

    for extra in resolver.user_permissions(realm_id, user_id)? {
        if extra_applies(&extra, org_id) {
            state.perms.insert(extra.permission);
        }
    }

    if let Some(oid) = org_id {
        expand_additional_roles(resolver, realm_id, oid, user_id, &mut state)?;
    }

    drop_archived_permissions(resolver, realm_id, &mut state)?;

    let mut group_slugs: BTreeSet<String> = BTreeSet::new();
    for gid in &groups {
        if let Some(slug) = resolver.get_group_slug(realm_id, gid)? {
            group_slugs.insert(slug);
        }
    }

    Ok(ResolvedPermissions {
        roles: state.role_names.into_iter().collect(),
        groups: group_slugs.into_iter().collect(),
        permissions: state.perms.into_iter().collect(),
        granted_scopes: Vec::new(),
        orphans: state.orphans.into_iter().collect(),
        scope_narrowed: false,
    })
}

pub(crate) fn enforce_token_caps(
    permissions: &[Permission],
    roles: &[String],
    groups: &[String],
) -> Result<(), RbacError> {
    let granted = permissions.iter().filter(|p| !p.is_tool_deny()).count();
    if granted > MAX_PERMISSIONS_PER_TOKEN {
        return Err(RbacError::TokenSizeExceeded {
            limit: "permissions_per_token".to_string(),
            limit_value: MAX_PERMISSIONS_PER_TOKEN,
            actual: granted,
        });
    }
    if roles.len() > MAX_ROLES_PER_TOKEN {
        return Err(RbacError::TokenSizeExceeded {
            limit: "roles_per_token".to_string(),
            limit_value: MAX_ROLES_PER_TOKEN,
            actual: roles.len(),
        });
    }
    if groups.len() > MAX_GROUPS_PER_TOKEN {
        return Err(RbacError::TokenSizeExceeded {
            limit: "groups_per_token".to_string(),
            limit_value: MAX_GROUPS_PER_TOKEN,
            actual: groups.len(),
        });
    }
    Ok(())
}

pub(crate) fn resolve_permissions<R: Resolver + ?Sized>(
    resolver: &R,
    user_id: &UserId,
    realm_id: &RealmId,
    org_id: Option<&OrganizationId>,
    requested_scope: Option<&str>,
) -> Result<ResolvedPermissions, RbacError> {
    let ResolvedPermissions {
        roles,
        groups,
        permissions: full_perms,
        orphans,
        ..
    } = resolver.resolve_full_cached(user_id, realm_id, org_id)?;

    let mut permissions: Vec<Permission> = match requested_scope {
        Some(scope_str) => narrow_by_scope(
            resolver,
            realm_id,
            scope_str,
            full_perms.into_iter().collect(),
        )?,
        None => full_perms,
    };
    remove_denied_tools(&mut permissions, &ToolGroupMap::default());

    enforce_token_caps(&permissions, &roles, &groups)?;

    Ok(ResolvedPermissions {
        roles,
        groups,
        permissions,
        granted_scopes: Vec::new(),
        orphans,
        scope_narrowed: false,
    })
}

enum ScopeEntry {
    Oidc,
    Bearing(Vec<Permission>),
}

fn invalid_scope(reason: String) -> RbacError {
    RbacError::InvalidScope { reason }
}

fn classify_requested_scope<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    scope: &str,
    request: &ScopeRequest<'_>,
) -> Result<ScopeEntry, RbacError> {
    let unknown = || invalid_scope(format!("unknown scope '{scope}'"));
    match classify_scope_string(scope) {
        Some(ScopeKind::OidcStandard) => Ok(ScopeEntry::Oidc),
        Some(ScopeKind::Permission) => {
            if request.resource.is_some() {
                return Err(invalid_scope(format!(
                    "raw permission scope '{scope}' is not legal under a resource"
                )));
            }
            if request.trust_level == ClientTrustLevel::ThirdParty {
                return Err(invalid_scope(format!(
                    "third-party clients cannot request raw permission scope '{scope}'"
                )));
            }
            let permission = Permission::new(scope).map_err(|_| unknown())?;
            Ok(ScopeEntry::Bearing(vec![permission]))
        }
        kind => {
            let lookup = match request.resource {
                Some(uri) if kind == Some(ScopeKind::Bundle) => {
                    resolver.resource_scope_permissions(realm_id, uri, scope)?
                }
                Some(_) => return Err(unknown()),
                None => resolver.scope_permissions(realm_id, scope)?,
            };
            match lookup {
                ScopeLookup::Bundle(list) => Ok(ScopeEntry::Bearing(list)),
                ScopeLookup::Missing | ScopeLookup::NoNarrowing => Err(unknown()),
            }
        }
    }
}

pub(crate) fn scope_definitions<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    scopes: &[String],
    resource: Option<&Uri>,
) -> Result<Vec<String>, RbacError> {
    let mut out = BTreeSet::new();
    for scope in scopes {
        match classify_scope_string(scope) {
            Some(ScopeKind::OidcStandard) => {}
            Some(ScopeKind::Permission) => {
                out.insert(scope.clone());
            }
            kind => {
                let lookup = match resource {
                    Some(uri) if kind == Some(ScopeKind::Bundle) => {
                        resolver.resource_scope_permissions(realm_id, uri, scope)?
                    }
                    Some(_) => continue,
                    None => resolver.scope_permissions(realm_id, scope)?,
                };
                if let ScopeLookup::Bundle(list) = lookup {
                    out.extend(list.iter().map(|p| p.as_str().to_string()));
                }
            }
        }
    }
    Ok(out.into_iter().collect())
}

pub(crate) fn resolve_with_scopes<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    request: &ScopeRequest<'_>,
) -> Result<ResolvedPermissions, RbacError> {
    let first_party = request.trust_level == ClientTrustLevel::FirstParty;
    if request.requested.is_empty() && !first_party && request.mode == ScopeMode::Request {
        return Err(invalid_scope(
            "third-party clients must request at least one scope".to_string(),
        ));
    }

    let full = match request.user_id {
        Some(user_id) => Some(resolver.resolve_full_cached(user_id, realm_id, request.org_id)?),
        None => None,
    };
    let effective: BTreeSet<&Permission> = full
        .as_ref()
        .map(|f| f.permissions.iter().collect())
        .unwrap_or_default();

    let mut granted_scopes: Vec<String> = Vec::new();
    let mut admitted: BTreeSet<Permission> = BTreeSet::new();
    let mut named_bearing = request.narrowed;
    let mut not_held: BTreeSet<Permission> = BTreeSet::new();
    for scope in request.requested {
        let entry = classify_requested_scope(resolver, realm_id, scope, request)?;
        let ScopeEntry::Bearing(perms) = entry else {
            granted_scopes.push(scope.clone());
            continue;
        };
        named_bearing = true;
        if !request.declared.is_empty() && !request.declared.contains(scope) {
            if request.mode == ScopeMode::Request {
                return Err(invalid_scope(format!(
                    "scope '{scope}' is not in the client's declared_scopes"
                )));
            }
            if !first_party {
                continue;
            }
        }
        let grantable = full.is_none() || perms.iter().all(|p| effective.contains(p));
        if grantable {
            granted_scopes.push(scope.clone());
            if full.is_some() {
                admitted.extend(perms);
            } else if request.user_follows
                && classify_scope_string(scope) == Some(ScopeKind::Permission)
            {
                not_held.extend(perms);
            }
        } else if !first_party && request.mode == ScopeMode::Request {
            return Err(invalid_scope(format!(
                "the user does not hold every permission of scope '{scope}'"
            )));
        } else if classify_scope_string(scope) == Some(ScopeKind::Permission) {
            not_held.extend(perms);
        }
    }
    if request.mode == ScopeMode::Request && !not_held.is_empty() {
        if let Some(unknown) = resolver.first_unknown_permission(realm_id, not_held)? {
            return Err(invalid_scope(format!(
                "unknown scope '{}'",
                unknown.as_str()
            )));
        }
    }
    if !request.requested.is_empty() && granted_scopes.is_empty() {
        return Err(invalid_scope(
            "no requested scope could be granted".to_string(),
        ));
    }

    let Some(full) = full else {
        return Ok(ResolvedPermissions {
            granted_scopes,
            scope_narrowed: named_bearing,
            ..ResolvedPermissions::default()
        });
    };
    let mut permissions: Vec<Permission> = if named_bearing {
        full.permissions
            .into_iter()
            .filter(|p| admitted.contains(p) || p.is_tool_deny())
            .collect()
    } else if first_party {
        full.permissions
    } else {
        Vec::new()
    };
    remove_denied_tools(&mut permissions, request.tool_groups);
    Ok(ResolvedPermissions {
        roles: full.roles,
        groups: full.groups,
        permissions,
        granted_scopes,
        orphans: full.orphans,
        scope_narrowed: named_bearing,
    })
}

fn extra_applies(extra: &UserPermissionGrant, org_id: Option<&OrganizationId>) -> bool {
    match &extra.scope {
        Scope::Realm => true,
        Scope::Org { org_id: oid } => org_id.is_some_and(|requested| requested == oid),
    }
}

fn assignment_applies(ra: &RoleAssignment, org_id: Option<&OrganizationId>) -> bool {
    match &ra.scope {
        Scope::Realm => true,
        Scope::Org { org_id: oid } => match org_id {
            Some(requested) => requested == oid,
            None => false,
        },
    }
}

pub(crate) fn org_contexts<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Result<BTreeSet<OrganizationId>, RbacError> {
    let mut orgs = BTreeSet::new();
    let mut note = |scope: &Scope| {
        if let Scope::Org { org_id } = scope {
            orgs.insert(org_id.clone());
        }
    };
    for ra in resolver.user_assignments(realm_id, user_id)? {
        note(&ra.scope);
    }
    for gid in bfs_groups(resolver, realm_id, user_id)? {
        for ra in resolver.group_assignments(realm_id, &gid)? {
            note(&ra.scope);
        }
    }
    for grant in resolver.user_permissions(realm_id, user_id)? {
        note(&grant.scope);
    }
    Ok(orgs)
}

fn bfs_groups<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Result<Vec<GroupId>, RbacError> {
    let mut visited: HashSet<GroupId> = HashSet::new();
    let mut queue: VecDeque<(GroupMember, usize)> = VecDeque::new();
    queue.push_back((GroupMember::User(user_id.clone()), 0));

    while let Some((member, depth)) = queue.pop_front() {
        let parents = resolver.parent_groups_of(realm_id, &member)?;

        let next_depth = depth + 1;

        for parent in parents {
            if !visited.insert(parent.clone()) {
                continue;
            }

            if visited.len() > MAX_GROUP_BREADTH {
                return Err(RbacError::BreadthExceeded {
                    kind: TraversalKind::GroupMembership,
                    limit: MAX_GROUP_BREADTH,
                });
            }

            if next_depth > MAX_GROUP_DEPTH {
                return Err(RbacError::DepthExceeded {
                    kind: TraversalKind::GroupMembership,
                    limit: MAX_GROUP_DEPTH,
                });
            }

            queue.push_back((GroupMember::Group(parent), next_depth));
        }
    }

    Ok(visited.into_iter().collect())
}

struct RoleWalk<'a> {
    role_names: &'a mut BTreeSet<String>,
    perms: &'a mut BTreeSet<Permission>,
    visited: &'a mut HashSet<RoleId>,
    path: &'a mut HashSet<RoleId>,
    orphans: &'a mut BTreeSet<OrphanRef>,
}

fn expand_role<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    role_id: &RoleId,
    walk: &mut RoleWalk<'_>,
    depth: usize,
) -> Result<(), RbacError> {
    if depth > MAX_ROLE_DEPTH {
        return Err(RbacError::DepthExceeded {
            kind: TraversalKind::RoleComposition,
            limit: MAX_ROLE_DEPTH,
        });
    }

    if !walk.path.insert(role_id.clone()) {
        return Err(RbacError::CycleDetected {
            kind: CycleKind::RoleComposition,
            entity: role_id.to_string(),
        });
    }

    if walk.visited.contains(role_id) {
        walk.path.remove(role_id);
        return Ok(());
    }

    let role = match resolver.get_role(realm_id, role_id)? {
        Some(role) if role.status != RoleStatus::Archived => role,
        found => {
            walk.orphans.insert(OrphanRef {
                kind: OrphanKind::Role,
                reference: found.map_or_else(|| role_id.to_string(), |r| r.name),
            });
            walk.path.remove(role_id);
            return Ok(());
        }
    };

    walk.visited.insert(role_id.clone());

    walk.role_names.insert(role.name.clone());
    for p in &role.permissions {
        walk.perms.insert(p.clone());
    }

    for parent in &role.parent_roles {
        expand_role(resolver, realm_id, parent, walk, depth + 1)?;
    }

    walk.path.remove(role_id);
    Ok(())
}

pub(crate) fn permissions_on_record<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    role_id: &RoleId,
) -> Result<BTreeSet<Permission>, RbacError> {
    let mut permissions = BTreeSet::new();
    let mut seen = HashSet::new();
    let mut queue = vec![role_id.clone()];
    while let Some(id) = queue.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        if let Some(role) = resolver.get_role(realm_id, &id)? {
            permissions.extend(role.permissions);
            queue.extend(role.parent_roles);
        }
    }
    Ok(permissions)
}

fn narrow_by_scope<R: Resolver + ?Sized>(
    resolver: &R,
    realm_id: &RealmId,
    scope_str: &str,
    perms: BTreeSet<Permission>,
) -> Result<Vec<Permission>, RbacError> {
    let mut any_nonfilter = false;
    let mut allowed: BTreeSet<Permission> = BTreeSet::new();

    for scope_name in scope_str.split_whitespace() {
        match resolver.scope_permissions(realm_id, scope_name)? {
            ScopeLookup::NoNarrowing => {
                any_nonfilter = true;
            }
            ScopeLookup::Bundle(list) => {
                for p in list {
                    allowed.insert(p);
                }
            }
            ScopeLookup::Missing => {}
        }
    }

    if any_nonfilter {
        return Ok(perms.into_iter().collect());
    }

    Ok(perms
        .into_iter()
        .filter(|p| allowed.contains(p) || p.is_tool_deny())
        .collect())
}

#[cfg(test)]
mod tests;
