use std::collections::HashMap;

use crate::config::RealmYamlConfig;
use crate::core::{RealmId, Timestamp};
use crate::identity::error::IdentityError;
use crate::rbac::{
    Group, GroupId, Permission, ProtectedResource, RbacEngine, RbacError, RoleId, RoleStatus,
    ScopeBundle,
};

use super::failures::Failures;

const MAX_HOLDERS_CHECKED: usize = 100_000;

pub(super) fn reconcile_rbac_for_realm(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
    failures: &mut Failures,
) {
    let perm_count = yaml_cfg.permissions.as_ref().map_or(0, Vec::len);
    let role_count = yaml_cfg.roles.as_ref().map_or(0, Vec::len);
    let scope_count = yaml_cfg.scopes.as_ref().map_or(0, Vec::len);
    tracing::info!(
        realm = realm_name,
        permissions = perm_count,
        roles = role_count,
        scopes = scope_count,
        "reconciling YAML RBAC"
    );

    reconcile_yaml_permissions(rbac, realm_id, realm_name, yaml_cfg);
    reconcile_yaml_roles(rbac, realm_id, realm_name, yaml_cfg, failures);
    reconcile_yaml_scopes(rbac, realm_id, realm_name, yaml_cfg);
    reconcile_yaml_protected_resources(rbac, realm_id, realm_name, yaml_cfg);
    reconcile_yaml_groups(rbac, realm_id, realm_name, yaml_cfg);
}

fn reconcile_yaml_permissions(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
) {
    let yaml_perm_names: std::collections::HashSet<String> = yaml_cfg
        .permissions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|p| p.name.clone())
        .collect();

    if let Some(perms) = yaml_cfg.permissions.as_ref() {
        let names: Vec<String> = perms.iter().map(|p| p.name.clone()).collect();
        if let Err(e) = rbac.reconcile_permissions(realm_id, &names) {
            tracing::warn!(
                realm = realm_name,
                error = %e,
                "failed to reconcile YAML permissions"
            );
        }
    }

    if yaml_cfg.permissions.is_some() {
        if let Err(e) = rbac.archive_removed_permissions(realm_id, &yaml_perm_names) {
            tracing::warn!(
                realm = realm_name,
                error = %e,
                "failed to archive removed permissions"
            );
        }
    }
}

fn reconcile_yaml_roles(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
    failures: &mut Failures,
) {
    let yaml_role_names: std::collections::HashSet<String> = yaml_cfg
        .roles
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|r| r.name.clone())
        .collect();

    let before = role_definitions(rbac, realm_id);
    if let Some(roles) = yaml_cfg.roles.as_ref() {
        let specs: Vec<crate::rbac::RoleSpec> = roles
            .iter()
            .map(|r| crate::rbac::RoleSpec {
                name: r.name.clone(),
                description: r.description.clone(),
                permissions: r.permissions.clone(),
                parent_names: r.parents.clone(),
                scope_kind: match r.scope_kind.as_deref() {
                    Some("organization") => crate::rbac::RoleScopeKind::Organization,
                    Some("any") => crate::rbac::RoleScopeKind::Any,
                    _ => crate::rbac::RoleScopeKind::Realm,
                },
            })
            .collect();
        let mut pending: Vec<&crate::rbac::RoleSpec> = specs.iter().collect();
        loop {
            let mut refused = Vec::new();
            for spec in &pending {
                if let Err(e) = rbac.reconcile_roles(realm_id, std::slice::from_ref(*spec)) {
                    refused.push((*spec, e));
                }
            }
            if refused.len() == pending.len() {
                for (spec, e) in refused {
                    if matches!(e, RbacError::RoleMadeByHand { .. }) {
                        let reason = e.to_string();
                        let what = format!("roles.{}", spec.name);
                        failures.keep::<()>(
                            realm_name,
                            &what,
                            Err(IdentityError::InvalidInput { reason }),
                        );
                        continue;
                    }
                    tracing::warn!(
                        realm = realm_name,
                        role = %spec.name,
                        error = %e,
                        "failed to reconcile YAML role"
                    );
                }
                break;
            }
            pending = refused.into_iter().map(|(spec, _)| spec).collect();
        }
    }

    if yaml_cfg.roles.is_some() {
        if let Err(e) = rbac.archive_removed_roles(realm_id, &yaml_role_names) {
            tracing::warn!(
                realm = realm_name,
                error = %e,
                "failed to archive removed roles"
            );
        }
    }
    warn_about_holders_without_tokens(rbac, realm_id, realm_name, &before);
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

fn reconcile_yaml_scopes(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
) {
    let specs: Vec<crate::rbac::ScopeSpec> = yaml_cfg
        .scopes
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|s| crate::rbac::ScopeSpec {
            name: s.name.clone(),
            permissions: Some(s.permissions.clone()),
        })
        .collect();
    if let Err(e) = rbac.reconcile_scopes(realm_id, &specs) {
        tracing::warn!(
            realm = realm_name,
            error = %e,
            "failed to reconcile YAML scope bundles"
        );
    }
}

fn reconcile_yaml_protected_resources(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
) {
    let domain_resources: Vec<ProtectedResource> = yaml_cfg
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
        .collect();
    if let Err(e) = rbac.reconcile_protected_resources(realm_id, &domain_resources) {
        tracing::warn!(
            realm = realm_name,
            error = %e,
            "failed to reconcile YAML protected resources"
        );
    }
}

fn reconcile_yaml_groups(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
) {
    if let Some(groups) = yaml_cfg.groups.as_ref() {
        let domain_groups: Vec<Group> = groups
            .iter()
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
            .collect();
        if let Err(e) = rbac.reconcile_groups(realm_id, &domain_groups) {
            tracing::warn!(
                realm = realm_name,
                error = %e,
                "failed to reconcile YAML groups"
            );
        }
    }
}
