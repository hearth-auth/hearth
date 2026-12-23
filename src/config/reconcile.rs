use std::collections::{BTreeMap, HashMap};

use tracing::{error, info, trace, warn};
use uuid::Uuid;

use crate::config::{
    ApplicationYamlConfig, AuthConfig, Config, ConfigDiff, ConfigSnapshot, DemoConfig,
    OrganizationYamlConfig, RealmYamlConfig, SeedUserYamlConfig, SeedingYamlConfig,
    ValidationIssue,
};
use crate::core::{ClientId, RealmId, Timestamp};
use crate::identity::error::IdentityError;
use crate::identity::keys::{
    config_migration_history_key, config_migration_history_scan_prefix, config_orphan_key,
    config_orphan_scan_prefix, config_snapshot_key, prefix_end,
};
use crate::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, DemoSeedSpec, EmbeddedIdentityEngine,
    IdentityEngine, Realm, RealmConfig, RealmStatus, UpdateRealmRequest, UpdateUserRequest, User,
    UserStatus,
};
use crate::rbac::{AssignRoleRequest, RbacEngine, Scope, Subject};
use crate::storage::{StorageEngine, StorageError};

mod applications;
mod federation;
mod organizations;
mod rbac;

use applications::DesiredApp;
pub use federation::cap_federation_leeway;
use federation::{check_provider, reconcile_federation_for_realm};
use organizations::DesiredOrg;
use rbac::reconcile_rbac_for_realm;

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
pub fn format_unix_secs_rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let time_of_day = secs % 86_400;
    let hour = time_of_day / 3_600;
    let min = (time_of_day % 3_600) / 60;
    let sec = time_of_day % 60;
    let z = i64::try_from(days + 719_468).unwrap_or(i64::MAX);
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
    let Ok(entries) = storage.scan(&sys, &prefix, &end) else {
        return Vec::new();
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

fn declared_protected_resources(
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
) -> Vec<crate::identity::RegisterProtectedResourceRequest> {
    yaml_cfg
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
        .collect()
}

pub(super) fn check_realm(name: &str, realm: &RealmYamlConfig) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    let mut check = |field: String, result: Result<(), IdentityError>| {
        if let Err(e) = result {
            issues.push(ValidationIssue {
                field,
                reason: e.to_string(),
            });
        }
    };
    check(
        format!("realms.{name}.protected_resources"),
        EmbeddedIdentityEngine::declared_resource_uris(&declared_protected_resources(name, realm))
            .map(|_| ()),
    );
    for (key, app) in realm
        .oauth_clients
        .as_ref()
        .or(realm.applications.as_ref())
        .into_iter()
        .flatten()
    {
        check(
            format!("realms.{name}.applications.{key}"),
            EmbeddedIdentityEngine::check_declared_client(
                &DesiredApp::new(name, key, app).import_request(),
            ),
        );
    }
    let organizations = realm.organizations.as_ref();
    for (slug, org) in organizations.into_iter().flatten() {
        check(
            format!("realms.{name}.organizations.{slug}"),
            crate::identity::validate_organization(slug, &org.name).map(|_| ()),
        );
    }
    let declared = organizations.map_or(0, |orgs| orgs.len() as u64);
    if let Some(max) = realm.quotas.as_ref().and_then(|q| q.orgs) {
        if declared > max {
            check(
                format!("realms.{name}.organizations"),
                Err(IdentityError::InvalidInput {
                    reason: format!(
                        "{declared} organizations are more than quotas.max_orgs ({max})"
                    ),
                }),
            );
        }
    }
    for (idp, provider) in realm.federation.iter().flat_map(|f| &f.providers) {
        check(
            format!("realms.{name}.federation.providers.{idp}"),
            check_provider(idp, provider),
        );
    }
    issues
}

fn reconcile_protected_resources_for_realm(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_cfg: &RealmYamlConfig,
) -> Result<(), IdentityError> {
    let declared = declared_protected_resources(realm_name, yaml_cfg);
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

fn reconcile_seed_users(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    seed_users: &[SeedUserYamlConfig],
) {
    for user_cfg in seed_users {
        let Some(user) = create_seed_user(engine, realm_id, realm_name, user_cfg) else {
            continue;
        };
        activate_seed_user(engine, realm_id, realm_name, user_cfg, &user);
        assign_seed_user_roles(rbac, realm_id, realm_name, user_cfg, &user);

        tracing::info!(
            realm = realm_name,
            email = %crate::identity::email::mask_email_address(&user_cfg.email),
            "created seed user"
        );
    }
}

fn create_seed_user(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    user_cfg: &SeedUserYamlConfig,
) -> Option<User> {
    match engine.get_user_by_email(realm_id, &user_cfg.email) {
        Ok(Some(_)) => {
            tracing::trace!(
                realm = realm_name,
                email = %crate::identity::email::mask_email_address(&user_cfg.email),
                "seed user already exists; skipping"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(
                realm = realm_name,
                email = %crate::identity::email::mask_email_address(&user_cfg.email),
                error = %e,
                "seed user: get_user_by_email failed; skipping"
            );
            return None;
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
            attributes: BTreeMap::new(),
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
            return None;
        }
    };
    Some(user)
}

fn activate_seed_user(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    user_cfg: &SeedUserYamlConfig,
    user: &User,
) {
    let remove_required_actions = if user_cfg.email_verified {
        user.required_actions().to_vec()
    } else {
        Vec::new()
    };
    if let Err(e) = engine.update_user(
        realm_id,
        user.id(),
        &UpdateUserRequest {
            status: Some(UserStatus::Active),
            remove_required_actions,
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
}

fn assign_seed_user_roles(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    realm_name: &str,
    user_cfg: &SeedUserYamlConfig,
    user: &User,
) {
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

pub fn warn_about_unfinished_realms(engine: &dyn IdentityEngine) -> Result<(), IdentityError> {
    let mut offset = 0u64;
    loop {
        let page = engine.list_realms(&crate::core::PageRequest::new(
            offset,
            crate::core::MAX_PAGE_LIMIT,
        ))?;
        for realm in &page.items {
            let realm_id = realm.id().as_uuid();
            if realm.status() == RealmStatus::DeletingInProgress {
                warn!(
                    realm = realm.name(),
                    %realm_id,
                    "a delete of this realm did not finish and part of its data is still stored; \
                     finish it with DELETE /admin/realms/{realm_id} as a system-realm admin"
                );
            } else if realm.unfinished_restore().is_some() {
                warn!(
                    realm = realm.name(),
                    %realm_id,
                    "a restore of this realm did not finish, so the realm is closed and part of \
                     its data can be missing; run the restore again, or unsuspend the realm to \
                     open it as it is"
                );
            }
        }
        let n = page.items.len() as u64;
        if n == 0 || offset + n >= page.total {
            return Ok(());
        }
        offset += n;
    }
}

fn existing_or_created<T>(
    find: impl Fn() -> Result<Option<T>, IdentityError>,
    create: impl FnOnce() -> Result<T, IdentityError>,
) -> Result<(T, bool), IdentityError> {
    if let Some(existing) = find()? {
        return Ok((existing, false));
    }
    match create() {
        Ok(created) => Ok((created, true)),
        Err(refused) => find()?.map(|existing| (existing, false)).ok_or(refused),
    }
}

fn update_existing_realm(
    engine: &dyn IdentityEngine,
    existing: &Realm,
    name: &str,
    realm_config: RealmConfig,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    let needs_config_update = existing.config() != &realm_config;
    let needs_unarchive =
        existing.status() == RealmStatus::Archived && existing.unfinished_restore().is_none();
    if !needs_config_update && !needs_unarchive {
        return Ok(());
    }

    let mut update = UpdateRealmRequest::default();
    if needs_config_update {
        update.config = Some(realm_config);
    }
    if needs_unarchive {
        update.status = Some(RealmStatus::Active);
        update.only_from_status = Some(RealmStatus::Archived);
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

        let (realm, created) = existing_or_created(
            || engine.get_realm_by_name(name),
            || {
                engine.create_realm(&CreateRealmRequest {
                    name: name.clone(),
                    config: Some(realm_config.clone()),
                })
            },
        )?;
        if created {
            report.created.push(name.clone());
        } else {
            if report_wedged_realm(realm.status(), name, realm.id(), report) {
                continue;
            }
            update_existing_realm(engine, &realm, name, realm_config, report)?;
        }
        seed_realm_or_log(rbac, realm.id(), name);
        let realm_id = realm.id().clone();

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
                if !yaml_names.contains(realm.name())
                    && !matches!(
                        realm.status(),
                        RealmStatus::Archived | RealmStatus::DeletingInProgress
                    )
                {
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

pub(crate) fn reconcile_applications(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    apps: &HashMap<String, ApplicationYamlConfig>,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    for (app_key, app_cfg) in apps {
        let (client, created) = existing_or_created(
            || engine.get_client(realm_id, &deterministic_client_id(realm_name, app_key)),
            || {
                let desired = DesiredApp::new(realm_name, app_key, app_cfg);
                applications::create_application(engine, realm_id, realm_name, desired, report)
            },
        )?;
        if !created {
            let desired = DesiredApp::new(realm_name, app_key, app_cfg);
            applications::update_existing_application(
                engine, realm_id, realm_name, desired, &client, report,
            )?;
        }
    }

    applications::archive_removed_applications(engine, realm_id, realm_name, apps, report)
}

pub(crate) fn reconcile_organizations(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    orgs: &HashMap<String, OrganizationYamlConfig>,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    for (slug, org_cfg) in orgs {
        let (organization, created) = existing_or_created(
            || engine.get_organization_by_slug(realm_id, slug),
            || {
                let desired = DesiredOrg::new(slug, org_cfg);
                organizations::create_organization(engine, realm_id, realm_name, desired, report)
            },
        )?;
        if !created {
            let desired = DesiredOrg::new(slug, org_cfg);
            organizations::update_existing_organization(
                engine,
                realm_id,
                realm_name,
                desired,
                &organization,
                report,
            )?;
        }
    }

    organizations::archive_removed_organizations(engine, realm_id, realm_name, orgs, report)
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
            ConfigDiff::RealmAdded(_)
            | ConfigDiff::RealmRemoved(_)
            | ConfigDiff::EmailTransportChanged { .. }
            | ConfigDiff::SmtpPasswordRotated
            | ConfigDiff::TokenIssuerChanged { .. }
            | ConfigDiff::TokenAudienceChanged { .. }
            | ConfigDiff::OidcIssuerChanged { .. }
            | ConfigDiff::StorageDataDirChanged { .. }
            | ConfigDiff::RealmSettingsChanged { .. } => log_informational_diff(diff),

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

fn log_informational_diff(diff: &ConfigDiff) {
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

        ConfigDiff::OrgAdded { .. }
        | ConfigDiff::OrgRemoved { .. }
        | ConfigDiff::ApplicationAdded { .. }
        | ConfigDiff::ApplicationRemoved { .. }
        | ConfigDiff::RoleAdded { .. }
        | ConfigDiff::RoleRemoved { .. }
        | ConfigDiff::GroupAdded { .. }
        | ConfigDiff::GroupRemoved { .. }
        | ConfigDiff::RealmSigningKeyRotationRequested { .. } => {}
    }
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
    config.realms.as_ref().map_or(global, |realms| {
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
    let Some(realm_yaml) = config.realms.as_ref().and_then(|r| r.get(realm_name)) else {
        trace!(
            realm = realm_name,
            "apply_diff: org change for realm not in config; skipping"
        );
        return;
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
    let Some(realm_yaml) = config.realms.as_ref().and_then(|r| r.get(realm_name)) else {
        trace!(
            realm = realm_name,
            "apply_diff: app change for realm not in config; skipping"
        );
        return Ok(());
    };
    let Some(realm) = engine.get_realm_by_name(realm_name)? else {
        trace!(
            realm = realm_name,
            "apply_diff: realm not yet in storage; reconcile_realms will handle"
        );
        return Ok(());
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
    let Some(realm_yaml) = config.realms.as_ref().and_then(|r| r.get(realm_name)) else {
        trace!(
            realm = realm_name,
            "apply_diff: RBAC change for realm not in config; skipping"
        );
        return;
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

pub fn detect_orphaned_realms(
    engine: &dyn IdentityEngine,
    config: &Config,
    storage: &dyn StorageEngine,
    now: Timestamp,
) -> Vec<OrphanRecord> {
    use std::collections::HashMap;

    let resolved_slugs = resolved_orphan_slugs(config);

    let sys = crate::identity::keys::system_realm_id();

    let existing = stored_orphan_records(storage, &sys);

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
                if let Some(record) = orphan_record(engine, realm, slug.clone(), &existing, now) {
                    current.insert(slug, record);
                }
            }
            if n == 0 || offset + n >= page.total {
                break;
            }
            offset += n;
        }
    }

    persist_orphan_records(storage, &sys, &existing, &current);

    current.into_values().collect()
}

fn resolved_orphan_slugs(config: &Config) -> std::collections::HashSet<String> {
    use std::collections::HashSet;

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
    resolved_slugs
}

fn stored_orphan_records(
    storage: &dyn StorageEngine,
    sys: &RealmId,
) -> HashMap<String, OrphanRecord> {
    let orphan_prefix = config_orphan_scan_prefix();
    let orphan_end = prefix_end(&orphan_prefix);
    storage
        .scan(sys, &orphan_prefix, &orphan_end)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|entry| {
            let slug = std::str::from_utf8(&entry.key[orphan_prefix.len()..])
                .ok()?
                .to_string();
            let record: OrphanRecord = serde_json::from_slice(&entry.value).ok()?;
            Some((slug, record))
        })
        .collect()
}

fn orphan_record(
    engine: &dyn IdentityEngine,
    realm: &Realm,
    slug: String,
    existing: &HashMap<String, OrphanRecord>,
    now: Timestamp,
) -> Option<OrphanRecord> {
    let user_count: u64 = engine
        .list_users(realm.id(), &crate::core::PageRequest::new(0, 1))
        .map_or(0, |p| p.total);
    if user_count == 0 {
        return None;
    }

    let org_count: u64 = engine
        .list_organizations(realm.id(), &crate::core::PageRequest::new(0, 1))
        .map_or(0, |p| p.total);

    let detected_at = existing.get(&slug).map_or_else(
        || {
            crate::config::diff::format_unix_secs_as_rfc3339(
                u64::try_from(now.as_secs()).unwrap_or_default(),
            )
        },
        |r| r.detected_at.clone(),
    );

    Some(OrphanRecord {
        realm_slug: slug,
        detected_at,
        user_count,
        org_count,
    })
}

fn persist_orphan_records(
    storage: &dyn StorageEngine,
    sys: &RealmId,
    existing: &HashMap<String, OrphanRecord>,
    current: &HashMap<String, OrphanRecord>,
) {
    for (slug, record) in current {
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
                if let Err(e) = storage.put(sys, &config_orphan_key(slug), &bytes) {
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
            if let Err(e) = storage.delete(sys, &config_orphan_key(slug)) {
                warn!(realm = slug, error = %e, "orphan detection: failed to delete resolved orphan record");
            } else {
                info!(
                    realm = slug,
                    "orphaned realm resolved: config:orphan key cleared"
                );
            }
        }
    }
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
