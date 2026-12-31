use std::sync::Arc;

use super::WebState;
use crate::core::RealmId;

pub struct UserRoleAssignmentRow {
    pub assignment_id: String,
    pub role_id: String,
    pub role_name: String,
    pub scope_label: String,
    pub scope_raw: String,
    pub permissions: Vec<String>,
}

pub struct RoleInheritedGroup {
    pub role_name: String,
    pub scope_label: String,
    pub permissions: Vec<String>,
}

pub struct AvailableRole {
    pub id: String,
    pub name: String,
    pub description: String,
    pub scope_kind: String,
    pub permissions: Vec<String>,
}

pub struct AvailableOrg {
    pub id: String,
    pub name: String,
}

pub struct UserPermissionGrantRow {
    pub permission: String,
    pub scope_label: String,
    pub scope_raw: String,
}

pub(super) fn permission_names_after_denies(
    realm: &crate::identity::Realm,
    mut permissions: Vec<crate::rbac::Permission>,
) -> Vec<String> {
    crate::rbac::tool_permissions::remove_denied_tools(
        &mut permissions,
        &realm.config().tool_groups,
    );
    permissions
        .into_iter()
        .map(crate::rbac::Permission::into_string)
        .collect()
}

pub(super) async fn build_role_assignment_rows(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> Vec<UserRoleAssignmentRow> {
    let assignments = state
        .rbac
        .list_user_assignments(realm_id, user_id)
        .unwrap_or_default();
    let mut rows = Vec::with_capacity(assignments.len());
    for a in assignments {
        let (role_name, mut permissions) = match state.rbac.get_role(realm_id, &a.role_id) {
            Ok(Some(r)) => {
                let perms: Vec<String> = r
                    .permissions
                    .iter()
                    .map(|p| p.as_str().to_string())
                    .collect();
                (r.name, perms)
            }
            _ => (a.role_id.as_uuid().to_string(), Vec::new()),
        };
        permissions.sort_unstable();
        let (scope_label, scope_raw) = match &a.scope {
            crate::rbac::Scope::Realm => ("Realm-wide".to_string(), "realm".to_string()),
            crate::rbac::Scope::Org { org_id } => {
                let org_name = state
                    .identity
                    .get_organization(realm_id, org_id)
                    .await
                    .ok()
                    .flatten()
                    .map_or_else(|| org_id.as_uuid().to_string(), |o| o.name().to_string());
                (
                    format!("Org: {org_name}"),
                    format!("org:{}", org_id.as_uuid()),
                )
            }
        };
        rows.push(UserRoleAssignmentRow {
            assignment_id: a.id.as_uuid().to_string(),
            role_id: a.role_id.as_uuid().to_string(),
            role_name,
            scope_label,
            scope_raw,
            permissions,
        });
    }
    rows.sort_by(|a, b| {
        a.role_name
            .cmp(&b.role_name)
            .then(a.scope_label.cmp(&b.scope_label))
    });
    rows
}

pub(super) fn build_role_inherited_groups(
    rows: &[UserRoleAssignmentRow],
) -> Vec<RoleInheritedGroup> {
    rows.iter()
        .filter(|r| !r.permissions.is_empty())
        .map(|r| RoleInheritedGroup {
            role_name: r.role_name.clone(),
            scope_label: r.scope_label.clone(),
            permissions: r.permissions.clone(),
        })
        .collect()
}

pub(super) async fn build_permission_grant_rows(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> Vec<UserPermissionGrantRow> {
    let grants = state
        .rbac
        .list_user_permissions(realm_id, user_id)
        .unwrap_or_default();
    let mut rows = Vec::with_capacity(grants.len());
    for g in grants {
        rows.push({
            let (scope_label, scope_raw) = match &g.scope {
                crate::rbac::Scope::Realm => ("Realm-wide".to_string(), "realm".to_string()),
                crate::rbac::Scope::Org { org_id } => {
                    let org_name = state
                        .identity
                        .get_organization(realm_id, org_id)
                        .await
                        .ok()
                        .flatten()
                        .map_or_else(|| org_id.as_uuid().to_string(), |o| o.name().to_string());
                    (
                        format!("Org: {org_name}"),
                        format!("org:{}", org_id.as_uuid()),
                    )
                }
            };
            UserPermissionGrantRow {
                permission: g.permission.into_string(),
                scope_label,
                scope_raw,
            }
        });
    }
    rows
}

pub(super) fn collect_realm_permissions(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<String> {
    use std::collections::BTreeSet;
    let roles = state
        .rbac
        .list_roles(realm_id, None, usize::MAX)
        .map(|p| p.items)
        .unwrap_or_default();
    let mut set = BTreeSet::new();
    for r in roles {
        for p in r.permissions {
            set.insert(p.into_string());
        }
    }
    set.into_iter().collect()
}

pub(super) fn collect_org_permissions(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<String> {
    use std::collections::BTreeSet;
    let roles = state
        .rbac
        .list_roles(realm_id, None, usize::MAX)
        .map(|p| p.items)
        .unwrap_or_default();
    let mut set = BTreeSet::new();
    for r in roles {
        if !matches!(
            r.scope_kind,
            crate::rbac::RoleScopeKind::Organization | crate::rbac::RoleScopeKind::Any
        ) {
            continue;
        }
        for p in r.permissions {
            set.insert(p.into_string());
        }
    }
    set.into_iter().collect()
}

pub(super) enum AssignableIn {
    Either,
    Realm,
    Organization,
}

pub(super) fn assignable_roles(
    state: &WebState,
    realm_id: &RealmId,
    place: &AssignableIn,
) -> Vec<AvailableRole> {
    state
        .rbac
        .list_roles(realm_id, None, usize::MAX)
        .map(|p| p.items)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.status == crate::rbac::RoleStatus::Active)
        .filter(|r| match place {
            AssignableIn::Either => true,
            AssignableIn::Realm => r.scope_kind != crate::rbac::RoleScopeKind::Organization,
            AssignableIn::Organization => r.scope_kind != crate::rbac::RoleScopeKind::Realm,
        })
        .map(|r| {
            let mut perms: Vec<String> = r
                .permissions
                .iter()
                .map(|p| p.as_str().to_string())
                .collect();
            perms.sort_unstable();
            AvailableRole {
                id: r.id.as_uuid().to_string(),
                name: r.name,
                description: r.description.unwrap_or_default(),
                scope_kind: format!("{:?}", r.scope_kind),
                permissions: perms,
            }
        })
        .collect()
}

pub(super) async fn build_available_orgs(
    state: &Arc<WebState>,
    realm_id: &RealmId,
) -> Vec<AvailableOrg> {
    state
        .identity
        .list_organizations(realm_id, &crate::core::PageRequest::new(0, 200))
        .await
        .map(|p| p.items)
        .unwrap_or_default()
        .into_iter()
        .map(|o| AvailableOrg {
            id: o.id().as_uuid().to_string(),
            name: o.name().to_string(),
        })
        .collect()
}
