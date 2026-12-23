use serde::Deserialize;
use tracing::{error, info, warn};

use crate::core::{RealmId, UserId};
use crate::identity::keys;
use crate::identity::search::UserWalk;
use crate::identity::{AgentOwner, IdentityEngine, IdentityError, ListAgentsQuery, User};
use crate::rbac::{AssignRoleRequest, RbacEngine, RbacError, RoleStatus, Scope, Subject};
use crate::storage::{StorageEngine, StorageError};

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
    pub failed_users: Vec<String>,
    pub not_copied: Vec<String>,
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

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CrossRealmMigrationError {
    #[error("{0}")]
    Conflict(MigrationConflictError),
    #[error(
        "the migration of realm '{source_realm}' to realm '{started}' is not finished, and the \
         configuration now names '{configured}' as its destination. Nothing was changed. Either \
         put the destination '{started}' back into hearth.yaml and start again, or remove \
         `migrate_from`/`copy_from` for '{source_realm}' and move the remaining users by hand"
    )]
    OtherDestination {
        source_realm: String,
        started: String,
        configured: String,
    },
    #[error("the start of the migration of realm '{source_realm}' was not recorded: {reason}")]
    NotRecorded {
        source_realm: String,
        reason: String,
    },
}

pub fn execute_cross_realm_migration(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    storage: &dyn StorageEngine,
    src_realm_id: &RealmId,
    dst_realm_id: &RealmId,
    src_slug: &str,
    opts: &CrossRealmMigrateOptions,
) -> Result<CrossRealmMigrationReport, CrossRealmMigrationError> {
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

    let started = refuse_other_destination(engine, storage, dst_realm_id, src_slug)?;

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
        )
        .map_err(CrossRealmMigrationError::Conflict)?;
    }

    if !started {
        let destination = dst_realm_id.as_uuid().to_string();
        storage
            .put(
                &sys,
                &keys::config_migration_destination_key(src_slug),
                destination.as_bytes(),
            )
            .map_err(|e| not_recorded(src_slug, &e))?;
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
        error!(
            src_slug,
            failed = report.failed,
            users = ?report.failed_users,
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

fn not_recorded(src_slug: &str, reason: &dyn std::fmt::Display) -> CrossRealmMigrationError {
    CrossRealmMigrationError::NotRecorded {
        source_realm: src_slug.to_string(),
        reason: reason.to_string(),
    }
}

fn refuse_other_destination(
    engine: &dyn IdentityEngine,
    storage: &dyn StorageEngine,
    dst_realm_id: &RealmId,
    src_slug: &str,
) -> Result<bool, CrossRealmMigrationError> {
    let key = keys::config_migration_destination_key(src_slug);
    let Some(row) = storage
        .get(&keys::system_realm_id(), &key)
        .map_err(|e| not_recorded(src_slug, &e))?
    else {
        return Ok(false);
    };
    let started = String::from_utf8_lossy(&row).into_owned();
    if started == dst_realm_id.as_uuid().to_string() {
        return Ok(true);
    }
    let name = |id: &str| {
        let realm = uuid::Uuid::parse_str(id)
            .ok()
            .and_then(|id| engine.get_realm(&RealmId::new(id)).ok().flatten());
        realm.map_or_else(
            || format!("{id} (deleted)"),
            |realm| format!("{} ({id})", realm.name()),
        )
    };
    Err(CrossRealmMigrationError::OtherDestination {
        source_realm: src_slug.to_string(),
        configured: name(&dst_realm_id.as_uuid().to_string()),
        started: name(&started),
    })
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
    for user_id in user_ids {
        let progress = Progress::read(storage, src_slug, dst_realm_id, user_id);
        if !matches!(progress, Ok(Progress::NotCopied)) {
            continue;
        }
        let Ok(Some(user)) = engine.get_user(src_realm_id, user_id) else {
            continue;
        };
        if taken_in_destination(storage, dst_realm_id, &user).unwrap_or(false) {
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

fn taken_in_destination(
    storage: &dyn StorageEngine,
    dst_realm_id: &RealmId,
    user: &User,
) -> Result<bool, StorageError> {
    for key in [
        keys::encode_user_email(user.email()),
        keys::encode_user_id(user.id()),
    ] {
        if storage.get(dst_realm_id, &key)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    NotCopied,
    RowsCopied,
    Copied,
    Done,
}

impl Progress {
    fn read(
        storage: &dyn StorageEngine,
        src_slug: &str,
        dst_realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Self, StorageError> {
        let key = keys::config_migration_progress_key(src_slug, user_id);
        let Some(marker) = storage.get(&keys::system_realm_id(), &key)? else {
            return Ok(Self::NotCopied);
        };
        if marker == COPYING_MARKER {
            let copied = storage.get(dst_realm_id, &keys::encode_user_id(user_id))?;
            return Ok(if copied.is_some() {
                Self::RowsCopied
            } else {
                Self::NotCopied
            });
        }
        Ok(if marker == COPIED_MARKER {
            Self::Copied
        } else {
            Self::Done
        })
    }
}

const COPYING_MARKER: &[u8] = b"copying";
const COPIED_MARKER: &[u8] = b"copied";
const DONE_MARKER: &[u8] = b"done";

fn migrate_user(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    storage: &dyn StorageEngine,
    realms: (&RealmId, &RealmId),
    src_slug: &str,
    opts: &CrossRealmMigrateOptions,
    user_id: &UserId,
    report: &mut CrossRealmMigrationReport,
) {
    match try_migrate_user(
        engine, rbac, storage, realms, src_slug, opts, user_id, report,
    ) {
        Ok(UserOutcome::Migrated) => report.migrated += 1,
        Ok(UserOutcome::Skipped) => report.skipped += 1,
        Ok(UserOutcome::NotInSource) => {}
        Err(reason) => {
            report.failed += 1;
            report
                .failed_users
                .push(format!("{}: {reason}", user_id.as_uuid()));
        }
    }
}

enum UserOutcome {
    Migrated,
    Skipped,
    NotInSource,
}

fn try_migrate_user(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    storage: &dyn StorageEngine,
    (src_realm_id, dst_realm_id): (&RealmId, &RealmId),
    src_slug: &str,
    opts: &CrossRealmMigrateOptions,
    user_id: &UserId,
    report: &mut CrossRealmMigrationReport,
) -> Result<UserOutcome, String> {
    let sys = keys::system_realm_id();
    let progress_key = keys::config_migration_progress_key(src_slug, user_id);
    let mark = |marker: &[u8]| {
        storage
            .put(&sys, &progress_key, marker)
            .map_err(|e| format!("the progress was not stored: {e}"))
    };

    let progress = Progress::read(storage, src_slug, dst_realm_id, user_id)
        .map_err(|e| format!("the progress cannot be read: {e}"))?;
    if progress == Progress::Done {
        return Ok(UserOutcome::Migrated);
    }
    let Some(user) = engine
        .get_user(src_realm_id, user_id)
        .map_err(|e| format!("the source user cannot be read: {e}"))?
    else {
        return Ok(UserOutcome::NotInSource);
    };

    if progress == Progress::NotCopied {
        if taken_in_destination(storage, dst_realm_id, &user)
            .map_err(|e| format!("the destination cannot be read: {e}"))?
        {
            warn!(
                email = %crate::identity::email::mask_email_address(user.email()),
                src_slug, "skipping user: already exists in destination realm"
            );
            return Ok(UserOutcome::Skipped);
        }
        let batch = build_user_batch(user_id, user.email(), src_realm_id, storage)?;
        mark(COPYING_MARKER)?;
        copy_totp_factor(engine, src_realm_id, dst_realm_id, user_id)
            .map_err(|e| format!("the authenticator app was not copied: {e}"))?;
        storage
            .put_batch(dst_realm_id, &batch)
            .map_err(|e| format!("the user was not written to the destination: {e}"))?;
    }

    if progress != Progress::Copied {
        let (translated, rbac_skipped) =
            migrate_rbac_assignments(rbac, src_realm_id, dst_realm_id, user_id, opts)
                .map_err(|e| format!("a role was not copied: {e}"))?;
        report.role_assignments_translated += translated;
        report.role_assignments_skipped += rbac_skipped;
        if opts.orgs {
            migrate_org_memberships(engine, src_realm_id, dst_realm_id, user_id)
                .map_err(|e| format!("an organization membership was not copied: {e}"))?;
        }
        mark(COPIED_MARKER)?;
    }

    let not_copied = records_not_copied(engine, storage, src_realm_id, &user)
        .map_err(|e| format!("the agents and provider links cannot be read: {e}"))?;
    for note in &not_copied {
        warn!(src_slug, "migration: {note}");
    }
    report.not_copied.extend(not_copied);

    if opts.move_semantics {
        engine
            .remove_moved_user(src_realm_id, user_id)
            .map_err(|e| {
                format!("the user is in the destination but was not removed from the source: {e}")
            })?;
    }
    if let Err(e) = mark(DONE_MARKER) {
        warn!(reason = e, user_uuid = %user_id.as_uuid(), "migration: the user is migrated");
    }

    info!(
        user_uuid = %user_id.as_uuid(),
        email = %crate::identity::email::mask_email_address(user.email()),
        src_slug,
        "user migrated"
    );
    Ok(UserOutcome::Migrated)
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

fn records_not_copied(
    engine: &dyn IdentityEngine,
    storage: &dyn StorageEngine,
    src_realm_id: &RealmId,
    user: &User,
) -> Result<Vec<String>, IdentityError> {
    let who = format!(
        "user {} ({})",
        user.id().as_uuid(),
        crate::identity::email::mask_email_address(user.email())
    );
    let mut notes = Vec::new();
    let mut providers = Vec::new();
    for (idp_id, _) in engine.list_external_identities_for_user(src_realm_id, user.id())? {
        let provider = engine
            .get_idp(src_realm_id, &idp_id)?
            .map_or_else(|| idp_id.as_uuid().to_string(), |idp| idp.name);
        notes.push(format!(
            "{who}: the link to the sign-in provider '{provider}' is not copied; \
             link the account again after the first sign-in"
        ));
        providers.push(provider);
    }
    if !providers.is_empty()
        && !has_own_credential(storage, src_realm_id, user.id())
            .map_err(|e| IdentityError::Storage(Box::new(e)))?
    {
        notes.push(format!(
            "{who}: has no password and no passkey, and signs in only through '{}'; \
             the destination realm needs the same provider",
            providers.join("', '")
        ));
    }

    let owned = ListAgentsQuery {
        owner_id: Some(AgentOwner::User(user.id().clone())),
        ..ListAgentsQuery::default()
    };
    let mut cursor: Option<String> = None;
    loop {
        let page = engine.list_agents(src_realm_id, &owned, cursor.as_deref(), 100)?;
        notes.extend(page.items.iter().map(|agent| {
            format!(
                "{who}: the agent '{}' is not copied; create it again in the destination realm",
                agent.display_name()
            )
        }));
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(notes);
        }
    }
}

fn has_own_credential(
    storage: &dyn StorageEngine,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Result<bool, StorageError> {
    let passkeys = keys::encode_webauthn_credentials_prefix(user_id);
    Ok(storage
        .get(realm_id, &keys::encode_credential_key(user_id))?
        .is_some()
        || !storage
            .scan(realm_id, &passkeys, &keys::prefix_end(&passkeys))?
            .is_empty())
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
            if let Some(disc_bytes) = storage
                .get(src_realm_id, &disc_key)
                .map_err(|e| e.to_string())?
            {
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
) -> Result<(u64, u64), RbacError> {
    let mut translated: u64 = 0;
    let mut skipped: u64 = 0;

    for assignment in rbac.list_user_assignments(src_realm_id, user_id)? {
        if !opts.orgs && matches!(assignment.scope, Scope::Org { .. }) {
            skipped += 1;
            continue;
        }

        let Some(src_role) = rbac.get_role(src_realm_id, &assignment.role_id)? else {
            warn!(role_id = %assignment.role_id.as_uuid(), "source role not found; skipping assignment");
            skipped += 1;
            continue;
        };
        let dst_role = rbac
            .get_role_by_name(dst_realm_id, &src_role.name)?
            .filter(|role| role.status == RoleStatus::Active);
        let Some(dst_role) = dst_role else {
            warn!(
                role_name = src_role.name,
                "no matching role in destination; skipping assignment"
            );
            skipped += 1;
            continue;
        };

        rbac.assign_role(
            dst_realm_id,
            &AssignRoleRequest {
                role_id: dst_role.id,
                subject: Subject::User(user_id.clone()),
                scope: assignment.scope,
                assigned_by: None,
            },
        )?;
        translated += 1;
    }

    Ok((translated, skipped))
}

fn migrate_org_memberships(
    engine: &dyn IdentityEngine,
    src_realm_id: &RealmId,
    dst_realm_id: &RealmId,
    user_id: &UserId,
) -> Result<(), IdentityError> {
    let mut cursor: Option<String> = None;
    loop {
        let page = engine.list_user_organizations(src_realm_id, user_id, cursor.as_deref(), 100)?;

        for membership in &page.items {
            let Some(src_org) = engine.get_organization(src_realm_id, membership.org_id())? else {
                continue;
            };
            let Some(dst_org) = engine.get_organization_by_slug(dst_realm_id, src_org.slug())?
            else {
                continue;
            };
            match engine.add_member(dst_realm_id, dst_org.id(), user_id, membership.role()) {
                Ok(_) | Err(IdentityError::AlreadyMember) => {}
                Err(e) => return Err(e),
            }
        }

        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(());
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
