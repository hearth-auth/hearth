use std::collections::HashMap;

use tracing::{error, info, trace, warn};
use uuid::Uuid;

use crate::config::{
    ApplicationYamlConfig, AuthConfig, Config, ConfigDiff, ConfigSnapshot, DemoConfig,
    FederationProviderYaml, FederationYamlConfig, OrganizationYamlConfig, RealmYamlConfig,
    SeedUserYamlConfig, SeedingYamlConfig,
};
use crate::core::{ClientId, RealmId, Timestamp};
use crate::identity::error::IdentityError;
use crate::identity::keys::{
    config_migration_history_key, config_migration_history_scan_prefix, config_orphan_key,
    config_orphan_scan_prefix, config_snapshot_key, prefix_end,
};
use crate::identity::oidc::{ApplicationStatus, UpdateClientRequest};
use crate::identity::{
    CleartextPassword, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    DemoSeedSpec, IdentityEngine, ImportClientRequest, OrganizationConfig, OrganizationStatus,
    Realm, RealmConfig, RealmStatus, UpdateOrganizationRequest, UpdateRealmRequest,
    UpdateUserRequest, UserStatus,
};
use crate::rbac::{
    AssignRoleRequest, Group, GroupId, Permission, ProtectedResource, RbacEngine, Scope,
    ScopeBundle, Subject,
};
use crate::storage::{StorageEngine, StorageError};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OrphanRecord {
    pub realm_slug: String,
    pub detected_at: String,
    pub user_count: u64,
    pub org_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationHistoryStatus {
    Completed,
    CompletedWithSkips,
    Failed,
}

impl MigrationHistoryStatus {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Completed => "Completed",
            Self::CompletedWithSkips => "Completed (with skips)",
            Self::Failed => "Failed",
        }
    }

    #[must_use]
    pub fn badge_class(&self) -> &'static str {
        match self {
            Self::Completed => "text-success-fg bg-success/20",
            Self::CompletedWithSkips => "text-warning-fg bg-warning/20",
            Self::Failed => "text-error-fg bg-error/20",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MigrationHistoryRecord {
    pub source_slug: String,
    pub destination_slug: String,
    pub move_semantics: bool,
    pub users_migrated: u64,
    pub users_skipped: u64,
    pub role_assignments_translated: u64,
    pub completed_at: String,
    pub status: MigrationHistoryStatus,
    pub conflict_emails: Vec<String>,
}

#[must_use]
#[allow(clippy::many_single_char_names, clippy::similar_names)]
pub fn format_unix_secs_rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let time_of_day = secs % 86_400;
    let hour = time_of_day / 3_600;
    let min = (time_of_day % 3_600) / 60;
    let sec = time_of_day % 60;
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub fn write_migration_history(storage: &dyn StorageEngine, record: &MigrationHistoryRecord) {
    let Ok(json) = serde_json::to_vec(record) else {
        return;
    };
    let sys = crate::identity::keys::system_realm_id();
    let key = config_migration_history_key(&record.source_slug);
    let _ = storage.put(&sys, &key, &json);
}

#[must_use]
pub fn load_migration_records(storage: &dyn StorageEngine) -> Vec<MigrationHistoryRecord> {
    let sys = crate::identity::keys::system_realm_id();
    let prefix = config_migration_history_scan_prefix();
    let end = prefix_end(&prefix);
    let entries = match storage.scan(&sys, &prefix, &end) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut records: Vec<MigrationHistoryRecord> = entries
        .iter()
        .filter_map(|e| serde_json::from_slice(&e.value).ok())
        .collect();
    records.sort_by(|a, b| b.completed_at.cmp(&a.completed_at));
    records
}

#[derive(Debug, Default)]
pub struct ReconcileReport {
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub archived: Vec<String>,
    pub unarchived: Vec<String>,
    pub wedged: Vec<String>,
    pub applications: Vec<AppReconcileEntry>,
    pub organizations: Vec<OrgReconcileEntry>,
}

#[derive(Debug)]
pub struct AppReconcileEntry {
    pub realm: String,
    pub app_key: String,
    pub action: AppReconcileAction,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AppReconcileAction {
    Created,
    Updated,
    Archived,
    Restored,
    Refused { reason: String },
}

#[derive(Debug)]
pub struct OrgReconcileEntry {
    pub realm: String,
    pub slug: String,
    pub action: OrgReconcileAction,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OrgReconcileAction {
    Created,
    Updated,
    Archived,
    Restored,
}

pub fn reconcile_realms(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    config: &Config,
) -> Result<ReconcileReport, IdentityError> {
    let mut report = ReconcileReport::default();

    match &config.realms {
        None => {
            let page = engine.list_realms(&crate::core::PageRequest::new(0, 1))?;
            if page.items.is_empty() {
                let realm_config = default_realm_config(&config.auth, config);
                let realm = engine.create_realm(&CreateRealmRequest {
                    name: "default".to_string(),
                    config: Some(realm_config),
                })?;
                seed_realm_or_log(rbac, realm.id(), "default");
                report.created.push("default".to_string());
            }
        }
        Some(yaml_realms) => {
            reconcile_declared_realms(engine, rbac, yaml_realms, config, &mut report)?;
        }
    }

    Ok(report)
}

pub fn reconcile_rbac_seeds(engine: &dyn IdentityEngine, rbac: &dyn RbacEngine) {
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = match engine.list_realms(&crate::core::PageRequest::new(offset, batch)) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "reconcile_rbac_seeds: failed to list realms");
                return;
            }
        };
        let n = page.items.len() as u64;
        for realm in &page.items {
            seed_realm_or_log(rbac, realm.id(), realm.name());
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }
}

fn seed_realm_or_log(rbac: &dyn RbacEngine, realm_id: &RealmId, realm_name: &str) {
    if let Err(e) = rbac.seed_realm(realm_id) {
        tracing::warn!(
            realm = realm_name,
            error = %e,
            "failed to seed RBAC defaults on new realm"
        );
    }
}

#[allow(clippy::too_many_lines)]
fn reconcile_rbac_for_realm(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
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

    let yaml_role_names: std::collections::HashSet<String> = yaml_cfg
        .roles
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|r| r.name.clone())
        .collect();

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
        for spec in &specs {
            if let Err(e) = rbac.reconcile_roles(realm_id, std::slice::from_ref(spec)) {
                tracing::warn!(
                    realm = realm_name,
                    role = %spec.name,
                    error = %e,
                    "failed to reconcile YAML role"
                );
            }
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

fn reconcile_protected_resources_for_realm(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
) -> Result<(), IdentityError> {
    let declared: Vec<crate::identity::RegisterProtectedResourceRequest> = yaml_cfg
        .protected_resources
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|r| crate::identity::RegisterProtectedResourceRequest {
            resource_uri: r.resource_uri.clone(),
            display_name: r.display_name.clone(),
            scopes: r.scopes.iter().map(|b| b.name.clone()).collect(),
            required_claims: Vec::new(),
            introspection_client_id: r
                .introspection_client
                .as_deref()
                .map(|key| deterministic_client_id(realm_name, key)),
        })
        .collect();
    let report = engine.reconcile_protected_resources(realm_id, &declared)?;
    if !report.is_empty() {
        info!(
            realm = realm_name,
            registered = ?report.registered,
            updated = ?report.updated,
            removed = ?report.removed,
            "reconciled YAML protected resources"
        );
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn reconcile_seed_users(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    seed_users: &[SeedUserYamlConfig],
) {
    for user_cfg in seed_users {
        match engine.get_user_by_email(realm_id, &user_cfg.email) {
            Ok(Some(_)) => {
                tracing::trace!(
                    realm = realm_name,
                    email = %crate::identity::email::mask_email_address(&user_cfg.email),
                    "seed user already exists; skipping"
                );
                continue;
            }
            Err(e) => {
                tracing::warn!(
                    realm = realm_name,
                    email = %crate::identity::email::mask_email_address(&user_cfg.email),
                    error = %e,
                    "seed user: get_user_by_email failed; skipping"
                );
                continue;
            }
            Ok(None) => {}
        }

        let user = match engine.create_user(
            realm_id,
            &CreateUserRequest {
                email: user_cfg.email.clone(),
                display_name: user_cfg.display_name.clone(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: Default::default(),
            },
        ) {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!(
                    realm = realm_name,
                    email = %crate::identity::email::mask_email_address(&user_cfg.email),
                    error = %e,
                    "seed user: create_user failed; skipping"
                );
                continue;
            }
        };

        let required_actions = if user_cfg.email_verified {
            Some(Vec::new())
        } else {
            None
        };
        if let Err(e) = engine.update_user(
            realm_id,
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                required_actions,
                ..Default::default()
            },
        ) {
            tracing::warn!(
                realm = realm_name,
                email = %crate::identity::email::mask_email_address(&user_cfg.email),
                error = %e,
                "seed user: update_user (activate) failed"
            );
        }

        if let Err(e) = engine.set_password(
            realm_id,
            user.id(),
            &CleartextPassword::from_string(user_cfg.password.clone()),
        ) {
            tracing::warn!(
                realm = realm_name,
                email = %crate::identity::email::mask_email_address(&user_cfg.email),
                error = %e,
                "seed user: set_password failed"
            );
        }

        for role_name in &user_cfg.roles {
            match rbac.get_role_by_name(realm_id, role_name) {
                Ok(Some(role)) => {
                    if let Err(e) = rbac.assign_role(
                        realm_id,
                        &AssignRoleRequest {
                            subject: Subject::User(user.id().clone()),
                            role_id: role.id.clone(),
                            scope: Scope::Realm,
                            assigned_by: None,
                        },
                    ) {
                        tracing::warn!(
                            realm = realm_name,
                            email = %crate::identity::email::mask_email_address(&user_cfg.email),
                            role = role_name,
                            error = %e,
                            "seed user: assign_role failed"
                        );
                    }
                }
                Ok(None) => {
                    tracing::warn!(
                        realm = realm_name,
                        email = %crate::identity::email::mask_email_address(&user_cfg.email),
                        role = role_name,
                        "seed user: role not found; skipping assignment"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        realm = realm_name,
                        email = %crate::identity::email::mask_email_address(&user_cfg.email),
                        role = role_name,
                        error = %e,
                        "seed user: get_role_by_name failed; skipping assignment"
                    );
                }
            }
        }

        tracing::info!(
            realm = realm_name,
            email = %crate::identity::email::mask_email_address(&user_cfg.email),
            "created seed user"
        );
    }
}

pub fn seed_demo_realms(engine: &dyn IdentityEngine, config: &Config) {
    let demo = &config.demo;
    if !demo.enabled {
        return;
    }
    let Some(realms) = config.realms.as_ref() else {
        return;
    };
    let to_seed: Vec<(&String, &SeedingYamlConfig)> = realms
        .iter()
        .filter_map(|(name, cfg)| cfg.seeding.as_ref().map(|s| (name, s)))
        .collect();
    if to_seed.is_empty() {
        return;
    }

    let total: u64 = to_seed.iter().map(|(_, s)| s.users).sum();
    info!(
        realms = to_seed.len(),
        users = total,
        "demo seeding started (background) — server is already accepting requests"
    );

    for (name, seeding) in to_seed {
        let realm_id = match engine.get_realm_by_name(name) {
            Ok(Some(realm)) => realm.id().clone(),
            Ok(None) => {
                warn!(realm = name, "demo seeding: realm not found; skipping");
                continue;
            }
            Err(e) => {
                warn!(realm = name, error = %e, "demo seeding: get_realm_by_name failed; skipping");
                continue;
            }
        };
        reconcile_demo_seeding(engine, &realm_id, name, demo, seeding);
    }

    info!("demo seeding finished (all realms)");
}

fn reconcile_demo_seeding(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    demo: &DemoConfig,
    seeding: &SeedingYamlConfig,
) {
    let email_domain = seeding
        .email_domain
        .clone()
        .unwrap_or_else(|| format!("{realm_name}.demo"))
        .to_lowercase();
    let display_name_prefix = seeding
        .display_name_prefix
        .clone()
        .unwrap_or_else(|| "Demo User".to_string());
    let spec = DemoSeedSpec {
        target_count: seeding.users,
        email_domain,
        display_name_prefix,
        email_verified: seeding.email_verified.unwrap_or(true),
    };
    let password = CleartextPassword::from_string(demo.password_or_default().to_string());

    match engine.seed_demo_users(realm_id, &password, &spec) {
        Ok(outcome) => {
            tracing::info!(
                realm = realm_name,
                created = outcome.created,
                total = outcome.total,
                skipped = outcome.skipped,
                "demo seeding complete"
            );
        }
        Err(e) => {
            tracing::warn!(
                realm = realm_name,
                target = seeding.users,
                error = %e,
                "demo seeding failed"
            );
        }
    }
}

fn report_wedged_realm(
    status: RealmStatus,
    name: &str,
    realm_id: &RealmId,
    report: &mut ReconcileReport,
) -> bool {
    if status != RealmStatus::DeletingInProgress {
        return false;
    }
    error!(
        realm = name,
        realm_id = %realm_id.as_uuid(),
        "reconcile_realms: realm is wedged mid-delete and was skipped; finish the \
         delete with DELETE /admin/realms/{} as a system-realm admin, then restart \
         to recreate it from hearth.yaml",
        realm_id.as_uuid()
    );
    report.wedged.push(name.to_string());
    true
}

fn update_existing_realm(
    engine: &dyn IdentityEngine,
    existing: &Realm,
    name: &str,
    realm_config: RealmConfig,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    let needs_config_update = existing.config() != &realm_config;
    let needs_unarchive = existing.status() == RealmStatus::Archived;
    if !needs_config_update && !needs_unarchive {
        return Ok(());
    }

    let mut update = UpdateRealmRequest::default();
    if needs_config_update {
        update.config = Some(realm_config);
    }
    if needs_unarchive {
        update.status = Some(RealmStatus::Active);
        report.unarchived.push(name.to_string());
    }
    engine.update_realm(existing.id(), &update)?;
    if needs_config_update && !needs_unarchive {
        report.updated.push(name.to_string());
    }
    Ok(())
}

fn reconcile_declared_realms(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    yaml_realms: &HashMap<String, RealmYamlConfig>,
    config: &Config,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    if yaml_realms.contains_key("system") {
        return Err(IdentityError::SystemRealmProtected {
            operation: "reconcile_realms",
        });
    }

    let yaml_names: std::collections::HashSet<&str> =
        yaml_realms.keys().map(String::as_str).collect();

    for (name, yaml_cfg) in yaml_realms {
        if yaml_cfg.archive_drop.unwrap_or(false) {
            trace!(
                realm = name,
                "reconcile_realms: skipping archive_drop entry"
            );
            continue;
        }

        let realm_config = yaml_cfg
            .to_realm_config(name, &config.auth, config.email.branding.as_ref())
            .map_err(|errors| IdentityError::ConfigInvalid {
                realm_name: name.clone(),
                errors,
            })?;

        let realm_id = match engine.get_realm_by_name(name)? {
            None => {
                let realm = engine.create_realm(&CreateRealmRequest {
                    name: name.clone(),
                    config: Some(realm_config),
                })?;
                seed_realm_or_log(rbac, realm.id(), name);
                report.created.push(name.clone());
                realm.id().clone()
            }
            Some(existing) => {
                if report_wedged_realm(existing.status(), name, existing.id(), report) {
                    continue;
                }

                update_existing_realm(engine, &existing, name, realm_config, report)?;
                seed_realm_or_log(rbac, existing.id(), name);
                existing.id().clone()
            }
        };

        reconcile_rbac_for_realm(rbac, &realm_id, name, yaml_cfg);

        reconcile_protected_resources_for_realm(engine, &realm_id, name, yaml_cfg)?;

        if let Some(seed_users) = yaml_cfg.seed_users.as_deref() {
            reconcile_seed_users(engine, rbac, &realm_id, name, seed_users);
        }

        if let Some(apps) = yaml_cfg
            .oauth_clients
            .as_ref()
            .or(yaml_cfg.applications.as_ref())
        {
            reconcile_applications(engine, &realm_id, name, apps, report)?;
        }

        if let Some(orgs) = &yaml_cfg.organizations {
            reconcile_organizations(engine, &realm_id, name, orgs, report)?;
        }

        if let Some(fed) = &yaml_cfg.federation {
            reconcile_federation_for_realm(engine, &realm_id, name, fed, report)?;
        }
    }

    {
        let batch = crate::core::MAX_PAGE_LIMIT;
        let mut offset = 0u64;
        loop {
            let page = engine.list_realms(&crate::core::PageRequest::new(offset, batch))?;
            let n = page.items.len() as u64;
            for realm in &page.items {
                if !yaml_names.contains(realm.name()) && realm.status() != RealmStatus::Archived {
                    engine.update_realm(
                        realm.id(),
                        &UpdateRealmRequest {
                            status: Some(RealmStatus::Archived),
                            ..Default::default()
                        },
                    )?;
                    report.archived.push(realm.name().to_string());
                }
            }
            if n == 0 || offset + n >= page.total {
                break;
            }
            offset += n;
        }
    }

    Ok(())
}

fn default_realm_config(auth: &AuthConfig, config: &Config) -> RealmConfig {
    let yaml = RealmYamlConfig::default();
    yaml.to_realm_config("default", auth, config.email.branding.as_ref())
        .expect("default RealmYamlConfig must always pass validation")
}

const APP_NAMESPACE: Uuid = Uuid::from_bytes([
    0x8b, 0x07, 0x4e, 0x8c, 0x3e, 0x6a, 0x5a, 0x8e, 0x96, 0x1d, 0x8f, 0x2b, 0xaa, 0xe7, 0x1b, 0xf4,
]);

#[must_use]
pub fn deterministic_client_id(realm_name: &str, app_key: &str) -> ClientId {
    let input = format!("{realm_name}/{app_key}");
    let id = Uuid::new_v5(&APP_NAMESPACE, input.as_bytes());
    ClientId::new(id)
}

fn is_deterministic_id(_realm_name: &str, client_id: &ClientId) -> bool {
    client_id.as_uuid().get_version_num() == 5
}

#[allow(clippy::too_many_lines)]
pub(crate) fn reconcile_applications(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    apps: &HashMap<String, ApplicationYamlConfig>,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    for (app_key, app_cfg) in apps {
        let client_id = deterministic_client_id(realm_name, app_key);
        let grant_types = app_cfg
            .grant_types
            .clone()
            .unwrap_or_else(crate::identity::oidc::default_grant_types);
        let redirect_uris = app_cfg.redirect_uris.clone().unwrap_or_default();

        let cfg_require_consent = app_cfg.require_consent.unwrap_or(true);
        let cfg_logo = app_cfg.client_logo_url.clone();
        let cfg_post_logout = app_cfg
            .post_logout_redirect_uris
            .clone()
            .unwrap_or_default();
        let cfg_id_token_alg = app_cfg
            .id_token_signed_response_alg
            .clone()
            .unwrap_or_else(|| {
                crate::identity::IdTokenSigningAlg::EdDsa
                    .as_str()
                    .to_string()
            });
        let cfg_jwks = app_cfg.jwks_json();
        let cfg_dpop = app_cfg.dpop_bound_access_tokens.unwrap_or(false);
        let cfg_require_pkce = app_cfg.require_pkce.unwrap_or(true);
        let cfg_mode = app_cfg.access_token_authorization.unwrap_or_default();

        match engine.get_client(realm_id, &client_id) {
            Ok(Some(existing)) => {
                let was_archived = existing.status() == ApplicationStatus::Archived;
                let name_changed = existing.client_name() != app_cfg.name;
                let uris_changed = existing.redirect_uris() != redirect_uris;
                let grants_changed = existing.grant_types() != grant_types;
                let consent_changed = existing.require_consent() != cfg_require_consent;
                let logo_changed = existing.client_logo_url() != cfg_logo.as_deref();
                let dpop_changed = existing.dpop_bound_access_tokens() != cfg_dpop;
                let pkce_changed = existing.require_pkce() != cfg_require_pkce;
                let mode_changed = existing.access_token_authorization() != cfg_mode;
                let jwks_changed = existing.jwks() != cfg_jwks.as_deref();
                let post_logout_changed = existing.post_logout_redirect_uris() != cfg_post_logout;
                let id_token_alg_changed =
                    existing.id_token_signed_response_alg().as_str() != cfg_id_token_alg;

                let jwks_after = if jwks_changed {
                    cfg_jwks.as_deref()
                } else {
                    existing.jwks()
                };
                let public_after = existing.client_secret_hash().is_none()
                    && existing.assertion_public_key().is_none()
                    && existing.jwks_uri().is_none()
                    && jwks_after.is_none();
                if !existing.is_public() && public_after {
                    let reason = "the change would remove the client's last credential \
                                  (its jwks) and make it a public client; \
                                  declare the jwks again, or give it a secret"
                        .to_string();
                    warn!(
                        realm = realm_name,
                        app = app_key,
                        "refusing hearth.yaml change to application: {reason}"
                    );
                    report.applications.push(AppReconcileEntry {
                        realm: realm_name.to_string(),
                        app_key: app_key.clone(),
                        action: AppReconcileAction::Refused { reason },
                    });
                    continue;
                }

                if was_archived
                    || name_changed
                    || uris_changed
                    || grants_changed
                    || consent_changed
                    || logo_changed
                    || dpop_changed
                    || pkce_changed
                    || mode_changed
                    || jwks_changed
                    || post_logout_changed
                    || id_token_alg_changed
                {
                    engine.update_client_from_config(
                        realm_id,
                        &client_id,
                        &UpdateClientRequest {
                            client_name: if name_changed {
                                Some(app_cfg.name.clone())
                            } else {
                                None
                            },
                            redirect_uris: if uris_changed {
                                Some(redirect_uris)
                            } else {
                                None
                            },
                            grant_types: if grants_changed {
                                Some(grant_types)
                            } else {
                                None
                            },
                            require_consent: if consent_changed {
                                Some(cfg_require_consent)
                            } else {
                                None
                            },
                            client_logo_url: if logo_changed {
                                Some(cfg_logo.clone())
                            } else {
                                None
                            },
                            dpop_bound_access_tokens: dpop_changed.then_some(cfg_dpop),
                            require_pkce: pkce_changed.then_some(cfg_require_pkce),
                            access_token_authorization: mode_changed.then_some(cfg_mode),
                            jwks: jwks_changed.then(|| cfg_jwks.clone()),
                            post_logout_redirect_uris: if post_logout_changed {
                                Some(cfg_post_logout.clone())
                            } else {
                                None
                            },
                            id_token_signed_response_alg: id_token_alg_changed
                                .then(|| cfg_id_token_alg.clone()),
                            slug: Some(app_cfg.slug.clone().unwrap_or_else(|| app_key.clone())),
                            trust_level: app_cfg.trust_level,
                            declared_scopes: app_cfg.declared_scopes.clone(),
                            consent_spans_orgs: app_cfg.consent_spans_orgs,
                            status: if was_archived {
                                Some(ApplicationStatus::Active)
                            } else {
                                None
                            },
                            ..Default::default()
                        },
                    )?;
                    if was_archived {
                        info!(
                            realm = realm_name,
                            app = app_key,
                            "restored archived application from YAML"
                        );
                        report.applications.push(AppReconcileEntry {
                            realm: realm_name.to_string(),
                            app_key: app_key.clone(),
                            action: AppReconcileAction::Restored,
                        });
                    } else {
                        info!(
                            realm = realm_name,
                            app = app_key,
                            "updated application from YAML"
                        );
                        report.applications.push(AppReconcileEntry {
                            realm: realm_name.to_string(),
                            app_key: app_key.clone(),
                            action: AppReconcileAction::Updated,
                        });
                    }
                }
            }
            Ok(None) => {
                let secret = if app_cfg.confidential.unwrap_or(false) {
                    app_cfg.client_secret.clone()
                } else {
                    None
                };

                let needs_consent_override = !cfg_require_consent
                    || cfg_logo.is_some()
                    || cfg_dpop
                    || cfg_jwks.is_some()
                    || !cfg_post_logout.is_empty();
                engine.import_client(
                    realm_id,
                    &ImportClientRequest {
                        id: Some(client_id.clone()),
                        client_name: app_cfg.name.clone(),
                        redirect_uris,
                        client_secret: secret,
                        grant_types,
                        slug: Some(app_cfg.slug.clone().unwrap_or_else(|| app_key.clone())),
                        trust_level: app_cfg
                            .trust_level
                            .unwrap_or(crate::identity::ClientTrustLevel::FirstParty),
                        declared_scopes: app_cfg.declared_scopes.clone().unwrap_or_default(),
                        consent_spans_orgs: app_cfg.consent_spans_orgs.unwrap_or(false),
                        id_token_signed_response_alg: Some(cfg_id_token_alg.clone()),
                        require_consent: (needs_consent_override && app_cfg.trust_level.is_none())
                            .then_some(cfg_require_consent),
                        client_logo_url: cfg_logo.clone(),
                        dpop_bound_access_tokens: cfg_dpop,
                        access_token_authorization: cfg_mode,
                        jwks: cfg_jwks.clone(),
                        post_logout_redirect_uris: cfg_post_logout.clone(),
                        require_pkce: Some(cfg_require_pkce),
                        ..Default::default()
                    },
                )?;
                info!(
                    realm = realm_name,
                    app = app_key,
                    "created application from YAML"
                );
                report.applications.push(AppReconcileEntry {
                    realm: realm_name.to_string(),
                    app_key: app_key.clone(),
                    action: AppReconcileAction::Created,
                });
            }
            Err(e) => return Err(e),
        }
    }

    let yaml_client_ids: std::collections::HashSet<ClientId> = apps
        .keys()
        .map(|k| deterministic_client_id(realm_name, k))
        .collect();

    {
        let batch = crate::core::MAX_PAGE_LIMIT;
        let mut offset = 0u64;
        loop {
            let page =
                engine.list_clients(realm_id, &crate::core::PageRequest::new(offset, batch))?;
            let n = page.items.len() as u64;
            for client in &page.items {
                let cid = client.client_id().clone();
                if yaml_client_ids.contains(&cid)
                    || !is_deterministic_id(realm_name, &cid)
                    || client.status() == ApplicationStatus::Archived
                {
                    continue;
                }
                engine.update_client_from_config(
                    realm_id,
                    &cid,
                    &UpdateClientRequest {
                        status: Some(ApplicationStatus::Archived),
                        ..Default::default()
                    },
                )?;
                info!(
                    realm = realm_name,
                    client_id = %cid.as_uuid(),
                    name = client.client_name(),
                    "archived application removed from YAML"
                );
                report.applications.push(AppReconcileEntry {
                    realm: realm_name.to_string(),
                    app_key: client.client_name().to_string(),
                    action: AppReconcileAction::Archived,
                });
            }
            if n == 0 || offset + n >= page.total {
                break;
            }
            offset += n;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_lines)]
pub(crate) fn reconcile_organizations(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    orgs: &HashMap<String, OrganizationYamlConfig>,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    for (slug, org_cfg) in orgs {
        let yaml_config = OrganizationConfig {
            max_members: org_cfg.config.as_ref().and_then(|c| c.max_members),
            mfa_required: org_cfg
                .config
                .as_ref()
                .and_then(|c| c.mfa_required)
                .unwrap_or(false)
                .into(),
        };
        let description = org_cfg.description.clone().unwrap_or_default();

        if let Some(existing) = engine.get_organization_by_slug(realm_id, slug)? {
            let was_archived = existing.status() == OrganizationStatus::Archived;
            let name_changed = existing.name() != org_cfg.name;
            let desc_changed = existing.description() != description;
            let config_changed = existing.config() != &yaml_config;

            if was_archived || name_changed || desc_changed || config_changed {
                engine.update_organization(
                    realm_id,
                    existing.id(),
                    &UpdateOrganizationRequest {
                        name: if name_changed {
                            Some(org_cfg.name.clone())
                        } else {
                            None
                        },
                        description: if desc_changed {
                            Some(description)
                        } else {
                            None
                        },
                        config: if config_changed {
                            Some(yaml_config)
                        } else {
                            None
                        },
                        status: if was_archived {
                            Some(OrganizationStatus::Active)
                        } else {
                            None
                        },
                        attributes: None,
                    },
                )?;
                if was_archived {
                    info!(
                        realm = realm_name,
                        org = slug,
                        "restored archived organization from YAML"
                    );
                    report.organizations.push(OrgReconcileEntry {
                        realm: realm_name.to_string(),
                        slug: slug.clone(),
                        action: OrgReconcileAction::Restored,
                    });
                } else {
                    info!(
                        realm = realm_name,
                        org = slug,
                        "updated organization from YAML"
                    );
                    report.organizations.push(OrgReconcileEntry {
                        realm: realm_name.to_string(),
                        slug: slug.clone(),
                        action: OrgReconcileAction::Updated,
                    });
                }
            }
        } else {
            engine.create_organization(
                realm_id,
                &CreateOrganizationRequest {
                    name: org_cfg.name.clone(),
                    slug: slug.clone(),
                    description: Some(description),
                    config: Some(yaml_config),
                    attributes: std::collections::BTreeMap::new(),
                },
            )?;
            info!(
                realm = realm_name,
                org = slug,
                "created organization from YAML"
            );
            report.organizations.push(OrgReconcileEntry {
                realm: realm_name.to_string(),
                slug: slug.clone(),
                action: OrgReconcileAction::Created,
            });
        }
    }

    let yaml_slugs: std::collections::HashSet<&str> = orgs.keys().map(String::as_str).collect();
    {
        let batch = crate::core::MAX_PAGE_LIMIT;
        let mut offset = 0u64;
        loop {
            let page = engine
                .list_organizations(realm_id, &crate::core::PageRequest::new(offset, batch))?;
            let n = page.items.len() as u64;
            for org in &page.items {
                if org.status() == OrganizationStatus::Archived {
                    continue;
                }
                if !yaml_slugs.contains(org.slug()) {
                    engine.update_organization(
                        realm_id,
                        org.id(),
                        &UpdateOrganizationRequest {
                            status: Some(OrganizationStatus::Archived),
                            ..UpdateOrganizationRequest::default()
                        },
                    )?;
                    info!(
                        realm = realm_name,
                        org = org.slug(),
                        "archived organization removed from YAML"
                    );
                    report.organizations.push(OrgReconcileEntry {
                        realm: realm_name.to_string(),
                        slug: org.slug().to_string(),
                        action: OrgReconcileAction::Archived,
                    });
                }
            }
            if n == 0 || offset + n >= page.total {
                break;
            }
            offset += n;
        }
    }

    Ok(())
}

pub(crate) fn reconcile_federation_for_realm(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    fed: &FederationYamlConfig,
    _report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    use crate::core::IdpId;

    let ns = Uuid::new_v5(&Uuid::NAMESPACE_OID, b"hearth.federation.connector.id");
    let mut yaml_ids: std::collections::HashSet<IdpId> = std::collections::HashSet::new();

    for (idp_name, provider) in &fed.providers {
        let seed = format!("{realm_name}:{idp_name}");
        let idp_id = IdpId::new(Uuid::new_v5(&ns, seed.as_bytes()));
        yaml_ids.insert(idp_id.clone());

        let cfg = build_idp_config(realm_id, &idp_id, idp_name, provider)?;
        engine.register_idp(&cfg)?;
        info!(realm = %realm_name, idp = %idp_name, "reconciled federation connector");
    }

    let storage_idps = engine.list_idps(realm_id)?;
    for cfg in &storage_idps {
        if !yaml_ids.contains(&cfg.id) {
            engine.delete_idp(realm_id, &cfg.id)?;
            info!(realm = %realm_name, idp = %cfg.name, "removed federation connector no longer in YAML");
        }
    }

    Ok(())
}

#[must_use]
pub fn cap_federation_leeway(requested: Option<u32>) -> u32 {
    requested
        .map(|s| s.min(300))
        .unwrap_or_else(crate::identity::federation::IdpConfig::default_leeway_seconds)
}

fn build_idp_config(
    realm_id: &RealmId,
    idp_id: &crate::core::IdpId,
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<crate::identity::federation::IdpConfig, IdentityError> {
    use crate::core::Timestamp;
    use crate::identity::federation::{preset_lookup, FederationSecret, IdpConfig, IdpKind};

    if provider.kind == "saml" {
        return build_saml_idp_config(realm_id, idp_id, idp_name, provider);
    }

    let preset = preset_lookup(&provider.kind);
    let kind = match (preset, provider.kind.as_str()) {
        (Some(p), _) => p.kind,
        (None, "oidc") => IdpKind::Oidc,
        (None, other) => {
            return Err(IdentityError::InvalidInput {
                reason: format!(
                    "unknown federation provider type '{other}' \
                     (expected: oidc|google|microsoft|apple|github|saml)"
                ),
            });
        }
    };

    let display_name = provider
        .display_name
        .clone()
        .or_else(|| preset.map(|p| p.display_name.to_string()))
        .unwrap_or_else(|| idp_name.to_string());

    let issuer = provider
        .issuer
        .clone()
        .or_else(|| preset.map(|p| p.issuer.to_string()))
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("federation connector '{idp_name}' is missing `issuer`"),
        })?;
    let authorization_endpoint = provider
        .authorization_endpoint
        .clone()
        .or_else(|| preset.map(|p| p.authorization_endpoint.to_string()))
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!(
                "federation connector '{idp_name}' is missing `authorization_endpoint`"
            ),
        })?;
    let token_endpoint = provider
        .token_endpoint
        .clone()
        .or_else(|| preset.map(|p| p.token_endpoint.to_string()))
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("federation connector '{idp_name}' is missing `token_endpoint`"),
        })?;
    let userinfo_endpoint = provider
        .userinfo_endpoint
        .clone()
        .or_else(|| preset.and_then(|p| p.userinfo_endpoint.map(str::to_string)));
    let jwks_uri = provider
        .jwks_uri
        .clone()
        .or_else(|| preset.and_then(|p| p.jwks_uri.map(str::to_string)));

    let scopes = provider
        .scopes
        .clone()
        .or_else(|| preset.map(|p| p.default_scopes.iter().map(|s| (*s).to_string()).collect()))
        .unwrap_or_else(|| {
            vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ]
        });

    let apple_cfg = if kind == IdpKind::Apple {
        build_apple_config(idp_name, provider)?
    } else {
        None
    };

    let now = Timestamp::from_micros(0);

    Ok(IdpConfig {
        id: idp_id.clone(),
        realm_id: realm_id.clone(),
        name: idp_name.to_string(),
        kind,
        display_name,
        issuer,
        authorization_endpoint,
        token_endpoint,
        userinfo_endpoint,
        jwks_uri,
        scopes,
        client_id: provider.client_id.clone().unwrap_or_default(),
        client_secret: FederationSecret::new(provider.client_secret.clone().unwrap_or_default()),
        claim_mappings: provider.claim_mappings.clone().unwrap_or_default(),
        leeway_seconds: cap_federation_leeway(provider.leeway_seconds),
        want_assertions_signed: false,
        trust_asserted_email: false,
        apple: apple_cfg,
        created_at: now,
        updated_at: now,
    })
}

fn build_apple_config(
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<Option<crate::identity::federation::AppleConfig>, IdentityError> {
    use crate::identity::federation::{AppleConfig, FederationSecret};

    let missing = |field: &str| IdentityError::InvalidInput {
        reason: format!(
            "federation connector '{idp_name}' has `type: apple` but is missing `{field}` \
             (Sign In with Apple authenticates with an ES256 private_key_jwt assertion, \
             not a static client_secret)"
        ),
    };
    let team_id = provider
        .apple_team_id
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| missing("apple_team_id"))?;
    let key_id = provider
        .apple_key_id
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| missing("apple_key_id"))?;
    let private_key_pem = provider
        .apple_private_key_pem
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| missing("apple_private_key_pem"))?;
    if !private_key_pem.contains("-----BEGIN") {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "federation connector '{idp_name}': `apple_private_key_pem` is not PEM \
                 (expected a `-----BEGIN PRIVATE KEY-----` block)"
            ),
        });
    }
    Ok(Some(AppleConfig {
        team_id,
        key_id,
        private_key_pem: FederationSecret::new(private_key_pem),
    }))
}

fn build_saml_idp_config(
    realm_id: &RealmId,
    idp_id: &crate::core::IdpId,
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<crate::identity::federation::IdpConfig, IdentityError> {
    use crate::core::Timestamp;
    use crate::identity::federation::{FederationSecret, IdpConfig, IdpKind};

    let entity_id = provider
        .entity_id
        .clone()
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("SAML federation connector '{idp_name}' missing `entity_id`"),
        })?;
    let sso_url = provider
        .sso_url
        .clone()
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("SAML federation connector '{idp_name}' missing `sso_url`"),
        })?;
    let cert = provider
        .idp_certificate_pem
        .clone()
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("SAML federation connector '{idp_name}' missing `idp_certificate_pem`"),
        })?;

    let display_name = provider
        .display_name
        .clone()
        .unwrap_or_else(|| idp_name.to_string());
    let attribute_map = provider.attribute_map.clone().unwrap_or_default();

    let now = Timestamp::from_micros(0);
    Ok(IdpConfig {
        id: idp_id.clone(),
        realm_id: realm_id.clone(),
        name: idp_name.to_string(),
        kind: IdpKind::Saml,
        display_name,
        issuer: entity_id,
        authorization_endpoint: sso_url,
        token_endpoint: String::new(),
        userinfo_endpoint: provider.slo_url.clone(),
        jwks_uri: None,
        scopes: Vec::new(),
        client_id: String::new(),
        client_secret: FederationSecret::new(cert),
        claim_mappings: attribute_map,
        leeway_seconds: crate::identity::federation::IdpConfig::default_leeway_seconds(),
        want_assertions_signed: provider.want_assertions_signed.unwrap_or(false),
        trust_asserted_email: provider.trust_asserted_email.unwrap_or(false),
        apple: None,
        created_at: now,
        updated_at: now,
    })
}

pub fn load_snapshot(storage: &dyn StorageEngine) -> Result<Option<ConfigSnapshot>, StorageError> {
    let sys = crate::identity::keys::system_realm_id();
    let key = config_snapshot_key();
    match storage.get(&sys, &key)? {
        None => Ok(None),
        Some(bytes) => match ConfigSnapshot::from_json(&bytes) {
            Ok(snap) => Ok(Some(snap)),
            Err(e) => {
                warn!(error = %e, "config snapshot is unreadable; treating as first startup");
                Ok(None)
            }
        },
    }
}

pub fn save_snapshot(
    storage: &dyn StorageEngine,
    snapshot: &ConfigSnapshot,
) -> Result<(), StorageError> {
    let sys = crate::identity::keys::system_realm_id();
    let key = config_snapshot_key();
    let bytes = snapshot
        .to_canonical_json()
        .map_err(|e| StorageError::DeserializationFailed {
            reason: format!("config snapshot serialisation: {e}"),
        })?;
    storage.put_batch(&sys, &[(key, bytes)])
}

#[allow(clippy::too_many_lines)]
pub fn apply_diff(
    diffs: &[ConfigDiff],
    config: &Config,
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    audit: &dyn crate::audit::AuditEngine,
) -> Result<Vec<String>, IdentityError> {
    let mut consumed_rotations: Vec<String> = Vec::new();
    for diff in diffs {
        match diff {
            ConfigDiff::RealmAdded(name) => {
                info!(realm = %name, "config diff: realm added; reconcile_realms will create it");
            }
            ConfigDiff::RealmRemoved(name) => {
                info!(realm = %name, "config diff: realm removed; reconcile_realms will archive it");
            }

            ConfigDiff::EmailTransportChanged { old, new } => {
                info!(
                    old,
                    new, "config diff: email transport changed; no data migration needed"
                );
            }
            ConfigDiff::SmtpPasswordRotated => {
                info!("config diff: SMTP credentials rotated; no data migration needed");
            }
            ConfigDiff::TokenIssuerChanged { old, new } => {
                info!(
                    old = ?old,
                    new = ?new,
                    "config diff: token.issuer changed; existing tokens will fail iss validation"
                );
            }
            ConfigDiff::TokenAudienceChanged { old, new } => {
                info!(
                    old = ?old,
                    new = ?new,
                    "config diff: token.audience changed; no data migration needed"
                );
            }
            ConfigDiff::OidcIssuerChanged { old, new } => {
                info!(
                    old = ?old,
                    new = ?new,
                    "config diff: oidc.issuer changed; OIDC discovery metadata updated on next request"
                );
            }
            ConfigDiff::StorageDataDirChanged { old, new } => {
                warn!(
                    old,
                    new,
                    "config diff: storage data_dir changed between startups — \
                     this is likely a misconfiguration"
                );
            }

            ConfigDiff::RealmSettingsChanged { realm } => {
                info!(
                    realm,
                    "config diff: realm settings changed (session TTL / MFA / theme / token TTLs); \
                     reconcile_realms will call update_realm"
                );
            }

            ConfigDiff::OrgAdded { realm, slug } => {
                info!(
                    realm,
                    slug, "config diff: org added; reconciling organizations"
                );
                apply_org_changes(config, engine, realm);
            }
            ConfigDiff::OrgRemoved { realm, slug } => {
                info!(
                    realm,
                    slug, "config diff: org removed; archiving via org reconciliation"
                );
                apply_org_changes(config, engine, realm);
            }

            ConfigDiff::ApplicationAdded { realm, key } => {
                info!(
                    realm,
                    key, "config diff: application added; reconciling applications"
                );
                apply_app_changes(config, engine, realm)?;
            }
            ConfigDiff::ApplicationRemoved { realm, key } => {
                info!(
                    realm,
                    key, "config diff: application removed; archiving via app reconciliation"
                );
                apply_app_changes(config, engine, realm)?;
            }

            ConfigDiff::RoleAdded { realm, name } => {
                info!(realm, name, "config diff: role added; reconciling RBAC");
                apply_rbac_changes(config, engine, rbac, realm);
            }
            ConfigDiff::RoleRemoved { realm, name } => {
                info!(
                    realm,
                    name, "config diff: role removed; archiving via RBAC reconciliation"
                );
                apply_rbac_changes(config, engine, rbac, realm);
            }

            ConfigDiff::GroupAdded { realm, name } => {
                info!(realm, name, "config diff: group added; reconciling groups");
                apply_rbac_changes(config, engine, rbac, realm);
            }
            ConfigDiff::GroupRemoved { realm, name } => {
                info!(
                    realm,
                    name, "config diff: group removed; archiving via group reconciliation"
                );
                apply_rbac_changes(config, engine, rbac, realm);
            }

            ConfigDiff::RealmSigningKeyRotationRequested { realm } => {
                info!(realm, "config diff: signing key rotation requested");
                match apply_signing_key_rotation(config, engine, audit, realm) {
                    Ok(()) => {
                        consumed_rotations.push(realm.clone());
                    }
                    Err(e) => {
                        warn!(realm, error = %e, "config diff: signing key rotation failed");
                    }
                }
            }
        }
    }
    Ok(consumed_rotations)
}

const DEFAULT_REFRESH_TOKEN_TTL_SECS: u64 = 7 * 86_400;

fn duration_secs(raw: Option<&str>) -> Option<u64> {
    let micros = crate::config::parse_duration_to_micros(raw?).ok()?;
    u64::try_from(micros / 1_000_000).ok()
}

#[must_use]
pub fn config_refresh_ttl_secs(config: &Config) -> u64 {
    let global = duration_secs(config.token.refresh_token_ttl.as_deref())
        .unwrap_or(DEFAULT_REFRESH_TOKEN_TTL_SECS);
    config
        .realms
        .as_ref()
        .map(|realms| {
            realms
                .values()
                .filter_map(|r| {
                    duration_secs(
                        r.auth
                            .as_ref()
                            .and_then(|a| a.token.as_ref())
                            .and_then(|t| t.refresh_token_ttl.as_deref()),
                    )
                })
                .fold(global, u64::max)
        })
        .unwrap_or(global)
}

#[must_use]
#[derive(serde::Serialize)]
struct ConfigKeyRotation {
    action: &'static str,
    grace_period_secs: u64,
    source: &'static str,
}

pub fn config_rotation_grace_secs(config: &Config) -> u64 {
    let refresh_ttl = config_refresh_ttl_secs(config);
    match duration_secs(config.token.signing_key_rotation_grace_period.as_deref()) {
        Some(explicit) => {
            if explicit < refresh_ttl {
                warn!(
                    grace_period_secs = explicit,
                    refresh_token_ttl_secs = refresh_ttl,
                    "token.signing_key_rotation_grace_period is shorter than the longest \
                     refresh-token lifetime; a config-driven rotation will invalidate \
                     refresh tokens that have not yet reached their own exp"
                );
            }
            explicit
        }
        None => refresh_ttl,
    }
}

fn apply_signing_key_rotation(
    config: &Config,
    engine: &dyn IdentityEngine,
    audit: &dyn crate::audit::AuditEngine,
    realm_name: &str,
) -> Result<(), IdentityError> {
    let realm = match engine.get_realm_by_name(realm_name) {
        Ok(Some(r)) => r,
        Ok(None) => {
            trace!(
                realm = realm_name,
                "apply_diff: realm not yet in storage; key rotation skipped"
            );
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let grace_period_secs = config_rotation_grace_secs(config);
    engine.rotate_realm_signing_key(realm.id(), grace_period_secs)?;

    if let Err(e) = audit.append(&crate::audit::CreateAuditEvent {
        realm_id: realm.id().clone(),
        actor: "system".to_string(),
        action: crate::audit::AuditAction::RealmUpdated,
        resource_type: "realm".to_string(),
        resource_id: realm.id().as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&ConfigKeyRotation {
            action: "rotate_signing_key",
            grace_period_secs,
            source: "config",
        })),
    }) {
        warn!(realm = realm_name, error = %e, "config-driven signing key rotation: audit append failed");
    }
    Ok(())
}

fn apply_org_changes(config: &Config, engine: &dyn IdentityEngine, realm_name: &str) {
    let realm_yaml = match config.realms.as_ref().and_then(|r| r.get(realm_name)) {
        Some(y) => y,
        None => {
            trace!(
                realm = realm_name,
                "apply_diff: org change for realm not in config; skipping"
            );
            return;
        }
    };
    let realm = match engine.get_realm_by_name(realm_name) {
        Ok(Some(r)) => r,
        Ok(None) => {
            trace!(
                realm = realm_name,
                "apply_diff: realm not yet in storage; reconcile_realms will handle"
            );
            return;
        }
        Err(e) => {
            warn!(realm = realm_name, error = %e, "apply_diff: realm lookup failed during org reconciliation");
            return;
        }
    };
    let empty = HashMap::new();
    let orgs = realm_yaml.organizations.as_ref().unwrap_or(&empty);
    let mut report = ReconcileReport::default();
    if let Err(e) = reconcile_organizations(engine, realm.id(), realm_name, orgs, &mut report) {
        warn!(realm = realm_name, error = %e, "apply_diff: org reconciliation failed");
    }
}

fn apply_app_changes(
    config: &Config,
    engine: &dyn IdentityEngine,
    realm_name: &str,
) -> Result<(), IdentityError> {
    let realm_yaml = match config.realms.as_ref().and_then(|r| r.get(realm_name)) {
        Some(y) => y,
        None => {
            trace!(
                realm = realm_name,
                "apply_diff: app change for realm not in config; skipping"
            );
            return Ok(());
        }
    };
    let realm = match engine.get_realm_by_name(realm_name)? {
        Some(r) => r,
        None => {
            trace!(
                realm = realm_name,
                "apply_diff: realm not yet in storage; reconcile_realms will handle"
            );
            return Ok(());
        }
    };
    let apps = realm_yaml
        .applications
        .as_ref()
        .or(realm_yaml.oauth_clients.as_ref());
    if let Some(apps) = apps {
        let mut report = ReconcileReport::default();
        reconcile_applications(engine, realm.id(), realm_name, apps, &mut report)?;
    }
    Ok(())
}

fn apply_rbac_changes(
    config: &Config,
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    realm_name: &str,
) {
    let realm_yaml = match config.realms.as_ref().and_then(|r| r.get(realm_name)) {
        Some(y) => y,
        None => {
            trace!(
                realm = realm_name,
                "apply_diff: RBAC change for realm not in config; skipping"
            );
            return;
        }
    };
    let realm = match engine.get_realm_by_name(realm_name) {
        Ok(Some(r)) => r,
        Ok(None) => {
            trace!(
                realm = realm_name,
                "apply_diff: realm not yet in storage; reconcile_realms will handle"
            );
            return;
        }
        Err(e) => {
            warn!(realm = realm_name, error = %e, "apply_diff: realm lookup failed during RBAC reconciliation");
            return;
        }
    };
    reconcile_rbac_for_realm(rbac, realm.id(), realm_name, realm_yaml);
}

#[allow(clippy::too_many_lines)]
pub fn detect_orphaned_realms(
    engine: &dyn IdentityEngine,
    config: &Config,
    storage: &dyn StorageEngine,
    now: Timestamp,
) -> Vec<OrphanRecord> {
    use std::collections::{HashMap, HashSet};

    let mut resolved_slugs: HashSet<String> = HashSet::new();
    if let Some(yaml_realms) = config.realms.as_ref() {
        for (slug, yaml_cfg) in yaml_realms {
            if let Some(src) = yaml_cfg.migrate_from.as_deref() {
                resolved_slugs.insert(src.to_string());
            }
            if yaml_cfg.archive_drop.unwrap_or(false) {
                resolved_slugs.insert(slug.clone());
            }
        }
    }

    let sys = crate::identity::keys::system_realm_id();

    let orphan_prefix = config_orphan_scan_prefix();
    let orphan_end = prefix_end(&orphan_prefix);
    let existing: HashMap<String, OrphanRecord> = storage
        .scan(&sys, &orphan_prefix, &orphan_end)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|entry| {
            let slug = std::str::from_utf8(&entry.key[orphan_prefix.len()..])
                .ok()?
                .to_string();
            let record: OrphanRecord = serde_json::from_slice(&entry.value).ok()?;
            Some((slug, record))
        })
        .collect();

    let mut current: HashMap<String, OrphanRecord> = HashMap::new();
    {
        let batch = crate::core::MAX_PAGE_LIMIT;
        let mut offset = 0u64;
        loop {
            let page = match engine.list_realms(&crate::core::PageRequest::new(offset, batch)) {
                Ok(p) => p,
                Err(e) => {
                    warn!(error = %e, "orphan detection: failed to list realms; skipping");
                    break;
                }
            };
            let n = page.items.len() as u64;
            for realm in &page.items {
                if realm.status() != RealmStatus::Archived {
                    continue;
                }
                let slug = realm.name().to_string();
                if resolved_slugs.contains(&slug) {
                    continue;
                }

                let user_count: u64 = engine
                    .list_users(realm.id(), &crate::core::PageRequest::new(0, 1))
                    .map(|p| p.total)
                    .unwrap_or(0);
                if user_count == 0 {
                    continue;
                }

                let org_count: u64 = engine
                    .list_organizations(realm.id(), &crate::core::PageRequest::new(0, 1))
                    .map(|p| p.total)
                    .unwrap_or(0);

                let detected_at = existing
                    .get(&slug)
                    .map(|r| r.detected_at.clone())
                    .unwrap_or_else(|| {
                        crate::config::diff::format_unix_secs_as_rfc3339(
                            u64::try_from(now.as_secs()).unwrap_or_default(),
                        )
                    });

                current.insert(
                    slug.clone(),
                    OrphanRecord {
                        realm_slug: slug,
                        detected_at,
                        user_count,
                        org_count,
                    },
                );
            }
            if n == 0 || offset + n >= page.total {
                break;
            }
            offset += n;
        }
    }

    for (slug, record) in &current {
        if !existing.contains_key(slug) {
            warn!(
                realm = slug,
                user_count = record.user_count,
                org_count = record.org_count,
                "orphaned realm detected: archived realm still contains users \
                 with no migration destination. \
                 Add `migrate_from: {slug}` to a destination realm in hearth.yaml, \
                 or add `archive_drop: true` to suppress this warning.",
            );
        }
        match serde_json::to_vec(record) {
            Ok(bytes) => {
                if let Err(e) = storage.put(&sys, &config_orphan_key(slug), &bytes) {
                    warn!(realm = slug, error = %e, "orphan detection: failed to write orphan record");
                }
            }
            Err(e) => {
                warn!(realm = slug, error = %e, "orphan detection: failed to serialise orphan record");
            }
        }
    }

    for slug in existing.keys() {
        if !current.contains_key(slug) {
            if let Err(e) = storage.delete(&sys, &config_orphan_key(slug)) {
                warn!(realm = slug, error = %e, "orphan detection: failed to delete resolved orphan record");
            } else {
                info!(
                    realm = slug,
                    "orphaned realm resolved: config:orphan key cleared"
                );
            }
        }
    }

    current.into_values().collect()
}

pub fn load_orphaned_realms(storage: &dyn StorageEngine) -> Vec<OrphanRecord> {
    let sys = crate::identity::keys::system_realm_id();
    let prefix = config_orphan_scan_prefix();
    let end = prefix_end(&prefix);
    storage
        .scan(&sys, &prefix, &end)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|entry| serde_json::from_slice(&entry.value).ok())
        .collect()
}

#[cfg(test)]
mod apple_connector_tests {
    use super::build_idp_config;
    use crate::config::FederationProviderYaml;
    use crate::core::{IdpId, RealmId};
    use crate::identity::federation::IdpKind;
    use crate::identity::IdentityError;

    fn apple_yaml() -> FederationProviderYaml {
        FederationProviderYaml {
            kind: "apple".to_string(),
            client_id: Some("com.example.service".to_string()),
            apple_team_id: Some("A1B2C3D4E5".to_string()),
            apple_key_id: Some("ABCDE12345".to_string()),
            apple_private_key_pem: Some(
                "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----".to_string(),
            ),
            ..FederationProviderYaml::default_oidc()
        }
    }

    fn build(
        provider: &FederationProviderYaml,
    ) -> Result<crate::identity::federation::IdpConfig, IdentityError> {
        build_idp_config(
            &RealmId::new(uuid::Uuid::nil()),
            &IdpId::new(uuid::Uuid::nil()),
            "apple",
            provider,
        )
    }

    #[test]
    fn apple_type_yields_the_apple_kind() {
        let cfg = build(&apple_yaml()).expect("apple config");
        assert_eq!(
            cfg.kind,
            IdpKind::Apple,
            "apple must not become generic OIDC"
        );
    }

    #[test]
    fn apple_signing_key_reaches_the_config() {
        let cfg = build(&apple_yaml()).expect("apple config");
        let apple = cfg.apple.as_ref().expect("apple block must be populated");
        assert_eq!(apple.team_id, "A1B2C3D4E5");
        assert_eq!(apple.key_id, "ABCDE12345");
        assert!(apple
            .private_key_pem
            .expose_secret()
            .contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn apple_config_constructs_an_apple_connector() {
        use crate::identity::federation::{AppleConnector, StubFederationTransport};
        use std::sync::Arc;

        let cfg = build(&apple_yaml()).expect("apple config");
        AppleConnector::new(
            cfg,
            Arc::new(StubFederationTransport::new()),
            "https://auth.example.com/ui/realms/demo/federation/callback".to_string(),
        )
        .expect("AppleConnector must accept a reconciled apple IdpConfig");
    }

    #[test]
    fn missing_apple_credentials_are_named() {
        for (field, mutate) in [
            ("apple_team_id", 0usize),
            ("apple_key_id", 1),
            ("apple_private_key_pem", 2),
        ] {
            let mut y = apple_yaml();
            match mutate {
                0 => y.apple_team_id = None,
                1 => y.apple_key_id = None,
                _ => y.apple_private_key_pem = None,
            }
            let err = build(&y).expect_err("missing credential must be refused");
            let msg = err.to_string();
            assert!(msg.contains(field), "error must name `{field}`, got: {msg}");
        }
    }

    #[test]
    fn non_pem_apple_key_is_refused() {
        let mut y = apple_yaml();
        y.apple_private_key_pem = Some("not-a-pem-blob".to_string());
        let err = build(&y).expect_err("non-PEM key must be refused");
        assert!(err.to_string().contains("PEM"), "got: {err}");
    }

    #[test]
    fn other_presets_keep_their_kinds() {
        for (kind, expected) in [
            ("google", IdpKind::Oidc),
            ("microsoft", IdpKind::Oidc),
            ("github", IdpKind::GitHub),
        ] {
            let y = FederationProviderYaml {
                kind: kind.to_string(),
                client_id: Some("cid".to_string()),
                ..FederationProviderYaml::default_oidc()
            };
            let cfg = build(&y).unwrap_or_else(|e| panic!("{kind} config: {e}"));
            assert_eq!(cfg.kind, expected, "{kind}");
            assert!(cfg.apple.is_none(), "{kind} must carry no apple block");
        }
    }

    #[test]
    fn unknown_type_is_still_refused() {
        let y = FederationProviderYaml {
            kind: "facebook".to_string(),
            ..FederationProviderYaml::default_oidc()
        };
        let err = build(&y).expect_err("unknown type must be refused");
        assert!(err.to_string().contains("unknown federation provider type"));
    }
}
