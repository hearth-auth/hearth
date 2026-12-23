use serde::Deserialize;
use tracing::{info, warn};

use crate::core::{RealmId, UserId};
use crate::identity::keys;
use crate::identity::search::UserWalk;
use crate::identity::{IdentityEngine, IdentityError};
use crate::rbac::{AssignRoleRequest, RbacEngine, Scope, Subject};
use crate::storage::StorageEngine;

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MigrateConflictPolicy {
    #[default]
    Error,
    Skip,
}

#[derive(Debug, Clone)]
pub struct CrossRealmMigrateOptions {
    pub move_semantics: bool,
    pub users: bool,
    pub orgs: bool,
    pub on_conflict: MigrateConflictPolicy,
}

impl Default for CrossRealmMigrateOptions {
    fn default() -> Self {
        Self {
            move_semantics: true,
            users: true,
            orgs: true,
            on_conflict: MigrateConflictPolicy::default(),
        }
    }
}

#[derive(Debug, Default)]
pub struct CrossRealmMigrationReport {
    pub migrated: u64,
    pub skipped: u64,
    pub failed: u64,
    pub conflicts: Vec<String>,
    pub role_assignments_translated: u64,
    pub role_assignments_skipped: u64,
}

impl CrossRealmMigrationReport {
    pub fn left_in_source(&self) -> u64 {
        self.skipped + self.failed
    }
}

#[derive(Debug)]
pub struct MigrationConflictError {
    pub emails: Vec<String>,
}

impl std::fmt::Display for MigrationConflictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cross-realm migration aborted: {} user(s) already exist in destination realm: {}",
            self.emails.len(),
            self.emails.join(", ")
        )
    }
}

impl From<MigrationConflictError> for IdentityError {
    fn from(e: MigrationConflictError) -> Self {
        IdentityError::ConfigInvalid {
            realm_name: "<cross-realm-migration>".to_string(),
            errors: e
                .emails
                .iter()
                .map(|email| crate::rbac::RegistryError::InvalidPermissionName {
                    name: email.clone(),
                    reason: "email already exists in destination realm".to_string(),
                })
                .collect(),
        }
    }
}

pub fn execute_cross_realm_migration(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    storage: &dyn StorageEngine,
    src_realm_id: &RealmId,
    dst_realm_id: &RealmId,
    src_slug: &str,
    opts: &CrossRealmMigrateOptions,
) -> Result<CrossRealmMigrationReport, MigrationConflictError> {
    let sys = keys::system_realm_id();
    let mut report = CrossRealmMigrationReport::default();

    let completed_key = keys::config_migration_completed_key(src_slug);
    if storage.get(&sys, &completed_key).unwrap_or(None).is_some() {
        info!(
            src_slug,
            "cross-realm migration already completed; skipping"
        );
        return Ok(report);
    }

    info!(
        src_slug,
        dst_realm = %dst_realm_id.as_uuid(),
        move_semantics = opts.move_semantics,
        "starting cross-realm user migration"
    );

    let Some(user_ids) = list_source_users(engine, src_realm_id, src_slug) else {
        return Ok(report);
    };

    if user_ids.is_empty() {
        if let Err(e) = storage.put(&sys, &completed_key, b"done") {
            warn!(
                error = %e,
                src_slug,
                "migration: failed to write completion marker for empty source; \
                 re-run may re-scan source realm unnecessarily"
            );
        }
        return Ok(report);
    }

    if opts.on_conflict == MigrateConflictPolicy::Error {
        check_destination_conflicts(
            engine,
            storage,
            src_realm_id,
            dst_realm_id,
            src_slug,
            &user_ids,
            &mut report,
        )?;
    }

    for user_id in &user_ids {
        migrate_user(
            engine,
            rbac,
            storage,
            (src_realm_id, dst_realm_id),
            src_slug,
            opts,
            user_id,
            &mut report,
        );
    }

    if report.failed > 0 {
        warn!(
            src_slug,
            failed = report.failed,
            "migration: some users were not migrated and stay in the source realm; \
             the next start tries them again"
        );
    } else if let Err(e) = storage.put(&sys, &completed_key, b"done") {
        warn!(
            error = %e,
            src_slug,
            "migration: failed to write completion marker; \
             re-run will re-migrate all users — check storage health"
        );
    }

    info!(
        src_slug,
        migrated = report.migrated,
        skipped = report.skipped,
        role_assignments_translated = report.role_assignments_translated,
        "cross-realm migration finished"
    );

    Ok(report)
}

fn list_source_users(
    engine: &dyn IdentityEngine,
    src_realm_id: &RealmId,
    src_slug: &str,
) -> Option<Vec<UserId>> {
    let mut user_ids: Vec<UserId> = Vec::new();
    let mut after: Option<UserId> = None;
    loop {
        let step = match engine.walk_users(
            src_realm_id,
            UserWalk::All,
            after.as_ref(),
            crate::core::MAX_PAGE_LIMIT,
        ) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, src_slug, "failed to list source users; aborting migration");
                return None;
            }
        };
        user_ids.extend(step.users.iter().map(|u| u.id().clone()));
        if !step.more || step.last.is_none() {
            break;
        }
        after = step.last;
    }
    Some(user_ids)
}

fn check_destination_conflicts(
    engine: &dyn IdentityEngine,
    storage: &dyn StorageEngine,
    src_realm_id: &RealmId,
    dst_realm_id: &RealmId,
    src_slug: &str,
    user_ids: &[UserId],
    report: &mut CrossRealmMigrationReport,
) -> Result<(), MigrationConflictError> {
    let sys = keys::system_realm_id();
    for user_id in user_ids {
        let progress_key = keys::config_migration_progress_key(src_slug, user_id);
        if storage.get(&sys, &progress_key).unwrap_or(None).is_some() {
            continue;
        }

        let Ok(Some(user)) = engine.get_user(src_realm_id, user_id) else {
            continue;
        };
        let email_key = keys::encode_user_email(user.email());
        if storage
            .get(dst_realm_id, &email_key)
            .unwrap_or(None)
            .is_some()
        {
            report.conflicts.push(user.email().to_string());
        }
    }
    if !report.conflicts.is_empty() {
        return Err(MigrationConflictError {
            emails: report.conflicts.clone(),
        });
    }
    Ok(())
}

fn migrate_user(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    storage: &dyn StorageEngine,
    (src_realm_id, dst_realm_id): (&RealmId, &RealmId),
    src_slug: &str,
    opts: &CrossRealmMigrateOptions,
    user_id: &UserId,
    report: &mut CrossRealmMigrationReport,
) {
    let sys = keys::system_realm_id();
    let progress_key = keys::config_migration_progress_key(src_slug, user_id);

    if storage.get(&sys, &progress_key).unwrap_or(None).is_some() {
        report.migrated += 1;
        return;
    }

    let user = match engine.get_user(src_realm_id, user_id) {
        Ok(Some(u)) => u,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, user_uuid = %user_id.as_uuid(), "failed to load user; skipping");
            report.failed += 1;
            return;
        }
    };

    if opts.on_conflict == MigrateConflictPolicy::Skip {
        let email_key = keys::encode_user_email(user.email());
        if storage
            .get(dst_realm_id, &email_key)
            .unwrap_or(None)
            .is_some()
        {
            warn!(
                email = %crate::identity::email::mask_email_address(user.email()),
                src_slug, "skipping user: already exists in destination realm"
            );
            report.skipped += 1;
            return;
        }
    }

    let batch = match build_user_batch(user_id, user.email(), src_realm_id, storage) {
        Ok(b) => b,
        Err(e) => {
            warn!(error = %e, user_uuid = %user_id.as_uuid(), "failed to build migration batch; skipping");
            report.failed += 1;
            return;
        }
    };

    if batch.is_empty() {
        if let Err(e) = storage.put(&sys, &progress_key, b"done") {
            warn!(
                error = %e,
                user_uuid = %user_id.as_uuid(),
                "migration: failed to write per-user progress marker; \
                 user may be re-processed on re-run"
            );
        }
        report.migrated += 1;
        return;
    }

    if let Err(e) = copy_totp_factor(engine, src_realm_id, dst_realm_id, user_id) {
        warn!(error = %e, user_uuid = %user_id.as_uuid(), "failed to carry the authenticator app to the destination; skipping");
        report.failed += 1;
        return;
    }

    if let Err(e) = storage.put_batch(dst_realm_id, &batch) {
        warn!(error = %e, user_uuid = %user_id.as_uuid(), "failed to write user batch to destination; skipping");
        report.failed += 1;
        return;
    }

    let (translated, rbac_skipped) =
        migrate_rbac_assignments(rbac, src_realm_id, dst_realm_id, user_id, opts);
    report.role_assignments_translated += translated;
    report.role_assignments_skipped += rbac_skipped;

    if opts.orgs {
        migrate_org_memberships(engine, src_realm_id, dst_realm_id, user_id);
    }

    if opts.move_semantics {
        delete_source_user(user_id, user.email(), src_realm_id, storage);
    }

    if let Err(e) = storage.put(&sys, &progress_key, b"done") {
        warn!(
            error = %e,
            user_uuid = %user_id.as_uuid(),
            "migration: failed to write per-user progress marker; \
             user may be re-migrated on re-run"
        );
    }
    report.migrated += 1;

    info!(
        user_uuid = %user_id.as_uuid(),
        email = %crate::identity::email::mask_email_address(user.email()),
        src_slug,
        "user migrated"
    );
}

fn copy_totp_factor(
    engine: &dyn IdentityEngine,
    src_realm_id: &RealmId,
    dst_realm_id: &RealmId,
    user_id: &UserId,
) -> Result<(), IdentityError> {
    if let Some(factor) = engine.export_totp_factor(src_realm_id, user_id)? {
        engine.import_mfa_factor(dst_realm_id, &factor, true)?;
    }
    Ok(())
}

type KvPair = (Vec<u8>, Vec<u8>);

fn build_user_batch(
    user_id: &UserId,
    email: &str,
    src_realm_id: &RealmId,
    storage: &dyn StorageEngine,
) -> Result<Vec<KvPair>, String> {
    let mut batch: Vec<KvPair> = Vec::new();

    let scalar_keys: Vec<Vec<u8>> = vec![
        keys::encode_user_id(user_id),
        keys::encode_user_email(email),
        keys::encode_credential_key(user_id),
        keys::encode_credential_history_key(user_id),
    ];

    for key in scalar_keys {
        if let Some(bytes) = storage.get(src_realm_id, &key).map_err(|e| e.to_string())? {
            batch.push((key, bytes));
        }
    }

    let record_key = keys::encode_user_id(user_id);
    if let Some((_, bytes)) = batch.iter().find(|(key, _)| *key == record_key) {
        let user = crate::identity::user_index::decode_record(bytes)
            .ok_or_else(|| "undecodable user record".to_string())?;
        batch.extend(crate::identity::user_index::index_writes(None, Some(&user)).0);
    }

    let webauthn_prefix = keys::encode_webauthn_credentials_prefix(user_id);
    let webauthn_end = keys::prefix_end(&webauthn_prefix);
    let webauthn_entries = storage
        .scan(src_realm_id, &webauthn_prefix, &webauthn_end)
        .map_err(|e| e.to_string())?;

    for entry in &webauthn_entries {
        batch.push((entry.key.clone(), entry.value.clone()));

        if let Some(cred_id_b64) = discoverable_credential_id(&entry.value) {
            let disc_key = keys::encode_webauthn_discoverable(&cred_id_b64);
            if let Some(disc_bytes) = storage.get(src_realm_id, &disc_key).unwrap_or(None) {
                batch.push((disc_key, disc_bytes));
            }
        }
    }

    Ok(batch)
}

fn migrate_rbac_assignments(
    rbac: &dyn RbacEngine,
    src_realm_id: &RealmId,
    dst_realm_id: &RealmId,
    user_id: &UserId,
    opts: &CrossRealmMigrateOptions,
) -> (u64, u64) {
    let assignments = match rbac.list_user_assignments(src_realm_id, user_id) {
        Ok(a) => a,
        Err(e) => {
            warn!(error = %e, user_uuid = %user_id.as_uuid(), "failed to list user RBAC assignments; skipping RBAC migration");
            return (0, 0);
        }
    };

    let mut translated: u64 = 0;
    let mut skipped: u64 = 0;

    for assignment in &assignments {
        if !opts.orgs {
            if let Scope::Org { .. } = &assignment.scope {
                skipped += 1;
                continue;
            }
        }

        let src_role = match rbac.get_role(src_realm_id, &assignment.role_id) {
            Ok(Some(r)) => r,
            Ok(None) => {
                warn!(role_id = %assignment.role_id.as_uuid(), "source role not found; skipping assignment");
                skipped += 1;
                continue;
            }
            Err(e) => {
                warn!(error = %e, "failed to load source role; skipping assignment");
                skipped += 1;
                continue;
            }
        };

        let dst_role = match rbac.get_role_by_name(dst_realm_id, &src_role.name) {
            Ok(Some(r)) => r,
            Ok(None) => {
                warn!(
                    role_name = src_role.name,
                    "no matching role in destination; skipping assignment"
                );
                skipped += 1;
                continue;
            }
            Err(e) => {
                warn!(error = %e, "failed to look up destination role; skipping assignment");
                skipped += 1;
                continue;
            }
        };

        let req = AssignRoleRequest {
            role_id: dst_role.id,
            subject: Subject::User(user_id.clone()),
            scope: assignment.scope.clone(),
            assigned_by: None,
        };
        match rbac.assign_role(dst_realm_id, &req) {
            Ok(_) => translated += 1,
            Err(e) => {
                warn!(error = %e, "failed to assign role in destination; skipping");
                skipped += 1;
            }
        }
    }

    (translated, skipped)
}

fn migrate_org_memberships(
    engine: &dyn IdentityEngine,
    src_realm_id: &RealmId,
    dst_realm_id: &RealmId,
    user_id: &UserId,
) {
    let mut cursor: Option<String> = None;
    loop {
        let page = match engine.list_user_organizations(
            src_realm_id,
            user_id,
            cursor.as_deref(),
            100,
        ) {
            Ok(p) => p,
            Err(e) => {
                warn!(error = %e, user_uuid = %user_id.as_uuid(), "failed to list user org memberships");
                break;
            }
        };

        for membership in &page.items {
            let Ok(Some(src_org)) = engine.get_organization(src_realm_id, membership.org_id())
            else {
                continue;
            };

            let dst_org = match engine.get_organization_by_slug(dst_realm_id, src_org.slug()) {
                Ok(Some(o)) => o,
                Ok(None) => continue,
                Err(e) => {
                    warn!(error = %e, org_slug = src_org.slug(), "destination org lookup failed; skipping membership");
                    continue;
                }
            };

            if let Err(e) =
                engine.add_member(dst_realm_id, dst_org.id(), user_id, membership.role())
            {
                warn!(
                    error = %e,
                    org_slug = src_org.slug(),
                    user_uuid = %user_id.as_uuid(),
                    "failed to add user to destination org"
                );
            }
        }

        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
}

fn delete_source_user(
    user_id: &UserId,
    email: &str,
    src_realm_id: &RealmId,
    storage: &dyn StorageEngine,
) {
    let mut scalar_keys: Vec<Vec<u8>> = vec![
        keys::encode_user_id(user_id),
        keys::encode_user_email(email),
        keys::encode_credential_key(user_id),
        keys::encode_credential_history_key(user_id),
        keys::encode_mfa_totp_key(user_id),
    ];
    let mut search_outbox: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    match storage.get(src_realm_id, &keys::encode_user_id(user_id)) {
        Ok(Some(bytes)) => {
            if let Some(user) = crate::identity::user_index::decode_record(&bytes) {
                let (puts, deletes) = crate::identity::user_index::index_writes(Some(&user), None);
                scalar_keys.extend(deletes);
                search_outbox = puts;
            }
        }
        Ok(None) => {}
        Err(e) => warn!(error = %e, "failed to read source user record during move"),
    }

    for key in &scalar_keys {
        if let Err(e) = storage.delete(src_realm_id, key) {
            warn!(error = %e, "failed to delete source user key during move");
        }
    }
    for (key, value) in &search_outbox {
        if let Err(e) = storage.put(src_realm_id, key, value) {
            warn!(error = %e, "failed to write the search outbox entry during move");
        }
    }

    let webauthn_prefix = keys::encode_webauthn_credentials_prefix(user_id);
    let webauthn_end = keys::prefix_end(&webauthn_prefix);
    if let Ok(entries) = storage.scan(src_realm_id, &webauthn_prefix, &webauthn_end) {
        for entry in &entries {
            if let Some(cred_id_b64) = discoverable_credential_id(&entry.value) {
                let disc_key = keys::encode_webauthn_discoverable(&cred_id_b64);
                if let Err(e) = storage.delete(src_realm_id, &disc_key) {
                    warn!(
                        error = %e,
                        "failed to delete WebAuthn discoverable index entry during move"
                    );
                }
            }
            if let Err(e) = storage.delete(src_realm_id, &entry.key) {
                warn!(error = %e, "failed to delete WebAuthn credential during move");
            }
        }
    }
}
#[derive(serde::Deserialize)]
struct StoredCredentialDiscovery {
    #[serde(default)]
    discoverable: bool,
    #[serde(default)]
    credential_id_b64: Option<String>,
}

fn discoverable_credential_id(stored: &[u8]) -> Option<String> {
    let stored: StoredCredentialDiscovery = serde_json::from_slice(stored).ok()?;
    if stored.discoverable {
        stored.credential_id_b64
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::MigrateConflictPolicy;

    #[test]
    fn conflict_policy_names_are_lowercase_and_default_to_error() {
        assert_eq!(
            MigrateConflictPolicy::default(),
            MigrateConflictPolicy::Error
        );
        for (name, policy) in [
            ("error", MigrateConflictPolicy::Error),
            ("skip", MigrateConflictPolicy::Skip),
        ] {
            assert_eq!(
                serde_norway::from_str::<MigrateConflictPolicy>(name).expect("policy parses"),
                policy
            );
        }
        assert!(serde_norway::from_str::<MigrateConflictPolicy>("Skip").is_err());
        assert!(serde_norway::from_str::<MigrateConflictPolicy>("overwrite").is_err());
    }
}
