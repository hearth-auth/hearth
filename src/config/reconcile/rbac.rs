use std::collections::{HashMap, HashSet};

use crate::config::RealmYamlConfig;
use crate::core::{RealmId, Timestamp};
use crate::rbac::{
    Group, GroupId, Permission, ProtectedResource, RbacEngine, RbacError, RoleId, RoleScopeKind,
    RoleSpec, RoleStatus, ScopeBundle, ScopeSpec,
};

const MAX_HOLDERS_CHECKED: usize = 100_000;

pub(super) fn reconcile_rbac_for_realm(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
) -> Result<(), RbacError> {
    let permissions: Vec<String> = yaml_cfg
        .permissions
        .iter()
        .flatten()
        .map(|p| p.name.clone())
        .collect();
    rbac.reconcile_permissions(realm_id, &permissions)?;
    rbac.archive_removed_permissions(realm_id, &permissions.into_iter().collect())?;

    let before = role_definitions(rbac, realm_id);
    let roles = replace_roles(rbac, realm_id, &role_specs(yaml_cfg));
    warn_about_holders_without_tokens(rbac, realm_id, realm_name, &before);
    roles?;

    let scopes: Vec<ScopeSpec> = yaml_cfg
        .scopes
        .iter()
        .flatten()
        .map(|s| ScopeSpec {
            name: s.name.clone(),
            permissions: Some(s.permissions.clone()),
        })
        .collect();
    rbac.reconcile_scopes(realm_id, &scopes)?;
    rbac.reconcile_protected_resources(realm_id, &protected_resources(yaml_cfg))?;
    rbac.reconcile_groups(realm_id, &groups(realm_id, yaml_cfg))
}

fn replace_roles(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    roles: &[RoleSpec],
) -> Result<(), RbacError> {
    apply_roles(rbac, realm_id, roles)?;
    let names: HashSet<String> = roles.iter().map(|r| r.name.clone()).collect();
    rbac.archive_removed_roles(realm_id, &names)
}

type RoleDefinition = (Vec<Permission>, Vec<RoleId>, RoleStatus);

fn role_definitions(rbac: &dyn RbacEngine, realm_id: &RealmId) -> HashMap<RoleId, RoleDefinition> {
    let roles = rbac.list_roles(realm_id, None, usize::MAX);
    roles
        .map(|page| page.items)
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.id, (r.permissions, r.parent_roles, r.status)))
        .collect()
}

fn warn_about_holders_without_tokens(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    before: &HashMap<RoleId, RoleDefinition>,
) {
    let changed: Vec<RoleId> = role_definitions(rbac, realm_id)
        .into_iter()
        .filter(|(id, now)| before.get(id).is_some_and(|old| old != now))
        .map(|(id, _)| id)
        .collect();
    if changed.is_empty() {
        return;
    }
    match rbac.holders_over_a_token_limit(realm_id, &changed, MAX_HOLDERS_CHECKED) {
        Ok(over) => {
            for ((limit, limit_value), users) in over {
                tracing::warn!(
                    realm = realm_name,
                    users,
                    limit = %limit,
                    limit_value,
                    max_holders_checked = MAX_HOLDERS_CHECKED,
                    "holders of a role this file changed are over a token limit and get no tokens"
                );
            }
        }
        Err(e) => tracing::warn!(
            realm = realm_name,
            error = %e,
            "could not check the holders of the changed roles against the token limits"
        ),
    }
}

fn role_specs(yaml_cfg: &RealmYamlConfig) -> Vec<RoleSpec> {
    yaml_cfg
        .roles
        .iter()
        .flatten()
        .map(|r| RoleSpec {
            name: r.name.clone(),
            description: r.description.clone(),
            permissions: r.permissions.clone(),
            parent_names: r.parents.clone(),
            scope_kind: match r.scope_kind.as_deref() {
                Some("organization") => RoleScopeKind::Organization,
                Some("any") => RoleScopeKind::Any,
                _ => RoleScopeKind::Realm,
            },
        })
        .collect()
}

fn apply_roles(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    roles: &[RoleSpec],
) -> Result<(), RbacError> {
    let mut pending: Vec<&RoleSpec> = roles.iter().collect();
    loop {
        let mut refused = Vec::new();
        for role in &pending {
            if let Err(e) = rbac.reconcile_roles(realm_id, std::slice::from_ref(*role)) {
                refused.push((*role, e));
            }
        }
        if refused.len() == pending.len() {
            for (role, e) in &refused {
                tracing::warn!(role = %role.name, error = %e, "failed to reconcile YAML role");
            }
            return refused.pop().map_or(Ok(()), |(_, e)| Err(e));
        }
        pending = refused.into_iter().map(|(role, _)| role).collect();
    }
}

fn protected_resources(yaml_cfg: &RealmYamlConfig) -> Vec<ProtectedResource> {
    yaml_cfg
        .protected_resources
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|r| ProtectedResource {
            resource_uri: r.resource_uri.clone(),
            display_name: r.display_name.clone(),
            scopes: r
                .scopes
                .iter()
                .map(|b| ScopeBundle {
                    name: b.name.clone(),
                    display_name: b.display_name.clone(),
                    description: b.description.clone(),
                    permissions: b
                        .permissions
                        .iter()
                        .filter_map(|p| Permission::new(p.clone()).ok())
                        .collect(),
                })
                .collect(),
        })
        .collect()
}

fn groups(realm_id: &RealmId, yaml_cfg: &RealmYamlConfig) -> Vec<Group> {
    yaml_cfg
        .groups
        .iter()
        .flatten()
        .map(|g| Group {
            id: GroupId::generate(),
            realm_id: realm_id.clone(),
            name: g.name.clone(),
            slug: g.slug.clone().unwrap_or_else(|| {
                let mut slug = g.name.to_lowercase().replace(' ', "-");
                slug.truncate(63);
                slug
            }),
            description: g.description.clone(),
            created_at: Timestamp::from_micros(0),
            updated_at: Timestamp::from_micros(0),
            yaml_managed: true,
        })
        .collect()
}
