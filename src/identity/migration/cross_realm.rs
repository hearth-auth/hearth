use std::collections::BTreeSet;

use serde::Deserialize;
use tracing::{error, info, warn};

use crate::core::{RealmId, UserId};
use crate::identity::keys;
use crate::identity::search::UserWalk;
use crate::identity::{
    AgentOwner, IdentityEngine, IdentityError, ListAgentsQuery, UpdateUserRequest, User, UserStatus,
};
use crate::rbac::RbacEngine;
use crate::storage::{StorageEngine, StorageError};

use super::realm_access::{AccessCopy, AccessResult, FoundAccess};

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
    pub orgs: bool,
    pub on_conflict: MigrateConflictPolicy,
}

impl Default for CrossRealmMigrateOptions {
    fn default() -> Self {
        Self {
            move_semantics: true,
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
    pub organizations_matched: BTreeSet<String>,
}

impl CrossRealmMigrationReport {
    pub fn left_in_source(&self) -> u64 {
        self.skipped + self.failed
    }

    fn add_notes(&mut self, user: &User, notes: Vec<String>) {
        for note in notes {
            let note = format!("user {}: {note}", user.id().as_uuid());
            warn!("migration: {note}");
            self.not_copied.push(note);
        }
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
    #[error("the migration of realm '{source_realm}' cannot start: {reason}")]
    NotStarted {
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

    if migration_completed(storage, src_slug)? {
        info!(
            src_slug,
            "cross-realm migration already completed; skipping"
        );
        return Ok(report);
    }

    if let Some(failed) = unfinished_restore(engine, [src_realm_id, dst_realm_id])
        .map_err(|e| not_started(src_slug, &e))?
    {
        error!("migration: nobody was migrated; the next start tries again: {failed}");
        report.failed += 1;
        report.failed_users.push(failed);
        return Ok(report);
    }

    let started = refuse_other_destination(engine, storage, dst_realm_id, src_slug)?;

    info!(
        src_slug,
        dst_realm = %dst_realm_id.as_uuid(),
        move_semantics = opts.move_semantics,
        "starting cross-realm user migration"
    );

    let Some(mut user_ids) = list_source_users(engine, src_realm_id, src_slug) else {
        return Ok(report);
    };
    let mut unfinished =
        unfinished_copies(storage, src_slug).map_err(|e| not_started(src_slug, &e))?;
    unfinished.retain(|user_id| !user_ids.contains(user_id));
    user_ids.append(&mut unfinished);

    if user_ids.is_empty() {
        mark_completed(storage, src_slug);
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
            .map_err(|e| not_started(src_slug, &e))?;
    }

    let realms = (src_realm_id, dst_realm_id);
    let access = AccessCopy::new(engine, rbac, realms, opts.orgs)
        .map_err(|e| not_started(src_slug, e.as_ref()))?;
    for user_id in &user_ids {
        migrate_user(
            engine,
            &access,
            storage,
            realms,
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
            "migration: some users were not migrated and stay in the source realm; \
             the next start tries them again"
        );
    } else {
        mark_completed(storage, src_slug);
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

fn mark_completed(storage: &dyn StorageEngine, src_slug: &str) {
    let key = keys::config_migration_completed_key(src_slug);
    if let Err(e) = storage.put(&keys::system_realm_id(), &key, DONE_MARKER) {
        warn!(
            error = %e,
            src_slug,
            "migration: the completion was not stored; the next start checks every user again"
        );
    }
}

pub fn migration_completed(
    storage: &dyn StorageEngine,
    src_slug: &str,
) -> Result<bool, CrossRealmMigrationError> {
    let key = keys::config_migration_completed_key(src_slug);
    storage
        .get(&keys::system_realm_id(), &key)
        .map(|row| row.is_some())
        .map_err(|e| not_started(src_slug, &e))
}

fn not_started(src_slug: &str, reason: &dyn std::fmt::Display) -> CrossRealmMigrationError {
    CrossRealmMigrationError::NotStarted {
        source_realm: src_slug.to_string(),
        reason: reason.to_string(),
    }
}

fn unfinished_restore(
    engine: &dyn IdentityEngine,
    realms: [&RealmId; 2],
) -> Result<Option<String>, IdentityError> {
    for realm_id in realms {
        let realm = engine.get_realm(realm_id)?;
        if let Some(realm) = realm.filter(|realm| realm.unfinished_restore().is_some()) {
            return Ok(Some(format!(
                "a restore of the realm '{}' did not finish; run the restore again, or unsuspend \
                 the realm to open it as it is",
                realm.name()
            )));
        }
    }
    Ok(None)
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
        .map_err(|e| not_started(src_slug, &e))?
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

fn unfinished_copies(
    storage: &dyn StorageEngine,
    src_slug: &str,
) -> Result<Vec<UserId>, StorageError> {
    let prefix = keys::config_migration_progress_prefix(src_slug);
    let rows = storage.scan(
        &keys::system_realm_id(),
        &prefix,
        &keys::prefix_end(&prefix),
    )?;
    let copying = rows.iter().filter(|row| row.value == COPYING_MARKER);
    Ok(copying
        .filter_map(|row| std::str::from_utf8(&row.key[prefix.len()..]).ok())
        .filter_map(|id| uuid::Uuid::parse_str(id).ok())
        .map(UserId::new)
        .collect())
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
        let progress = Progress::read(storage, src_slug, user_id);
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

#[derive(Debug, PartialEq, Eq)]
enum Progress {
    NotCopied,
    Copying,
    Copied,
    Done,
}

impl Progress {
    fn read(
        storage: &dyn StorageEngine,
        src_slug: &str,
        user_id: &UserId,
    ) -> Result<Self, StorageError> {
        let key = keys::config_migration_progress_key(src_slug, user_id);
        let marker = storage.get(&keys::system_realm_id(), &key)?;
        Ok(match marker.as_deref() {
            None => Self::NotCopied,
            Some(COPYING_MARKER) => Self::Copying,
            Some(COPIED_MARKER) => Self::Copied,
            Some(_) => Self::Done,
        })
    }
}

const COPYING_MARKER: &[u8] = b"copying";
const COPIED_MARKER: &[u8] = b"copied";
const DONE_MARKER: &[u8] = b"done";

fn migrate_user(
    engine: &dyn IdentityEngine,
    access: &AccessCopy<'_>,
    storage: &dyn StorageEngine,
    realms: (&RealmId, &RealmId),
    src_slug: &str,
    opts: &CrossRealmMigrateOptions,
    user_id: &UserId,
    report: &mut CrossRealmMigrationReport,
) {
    match try_migrate_user(
        engine, access, storage, realms, src_slug, opts, user_id, report,
    ) {
        Ok(UserOutcome::Migrated) => report.migrated += 1,
        Ok(UserOutcome::Skipped) => report.skipped += 1,
        Ok(UserOutcome::NotInSource) => {}
        Err(reason) => {
            report.failed += 1;
            let failed = format!("{}: {reason}", user_id.as_uuid());
            warn!("migration: the source keeps the user {failed}");
            report.failed_users.push(failed);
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
    access: &AccessCopy<'_>,
    storage: &dyn StorageEngine,
    (src_realm_id, dst_realm_id): (&RealmId, &RealmId),
    src_slug: &str,
    opts: &CrossRealmMigrateOptions,
    user_id: &UserId,
    report: &mut CrossRealmMigrationReport,
) -> Result<UserOutcome, String> {
    let progress_key = keys::config_migration_progress_key(src_slug, user_id);
    let mark = |marker: &[u8]| {
        storage
            .put(&keys::system_realm_id(), &progress_key, marker)
            .map_err(|e| format!("the progress was not stored: {e}"))
    };
    let remove_copy = || -> Result<(), String> {
        mark(COPYING_MARKER)?;
        engine
            .remove_unfinished_copy(dst_realm_id, user_id)
            .map_err(|e| format!("the unfinished copy was not removed: {e}"))?;
        storage
            .delete(&keys::system_realm_id(), &progress_key)
            .map_err(|e| format!("the progress was not stored: {e}"))
    };

    let progress = Progress::read(storage, src_slug, user_id)
        .map_err(|e| format!("the progress cannot be read: {e}"))?;
    if progress == Progress::Done {
        return Ok(UserOutcome::Migrated);
    }
    if progress == Progress::Copying {
        remove_copy()?;
    }
    let Some(user) = engine
        .get_user(src_realm_id, user_id)
        .map_err(|e| format!("the source user cannot be read: {e}"))?
    else {
        return Ok(UserOutcome::NotInSource);
    };

    if progress == Progress::Copied {
        if opts.move_semantics {
            follow_the_source(engine, access, dst_realm_id, &user, report)?;
        }
    } else {
        if taken_in_destination(storage, dst_realm_id, &user)
            .map_err(|e| format!("the destination cannot be read: {e}"))?
        {
            warn!(
                email = %crate::identity::email::mask_email_address(user.email()),
                src_slug, "skipping user: already exists in destination realm"
            );
            return Ok(UserOutcome::Skipped);
        }
        let found = access.find(user_id).map_err(|e| {
            format!("the roles, groups, permissions and memberships cannot be read: {e}")
        })?;
        let notes = access_notes(&found, opts)?;
        let batch = build_user_batch(user_id, user.email(), src_realm_id, storage)?;
        mark(COPYING_MARKER)?;
        let copied = copy_user(
            engine,
            access,
            storage,
            (src_realm_id, dst_realm_id),
            user_id,
            &batch,
            &found,
        )
        .and_then(|()| mark(COPIED_MARKER));
        if let Err(reason) = copied {
            return Err(match remove_copy() {
                Ok(()) => reason,
                Err(left) => format!("{reason}; {left}"),
            });
        }
        report_access(found, report);
        report.add_notes(&user, notes);
    }

    let notes = records_not_copied(engine, storage, (src_realm_id, dst_realm_id), &user)
        .map_err(|e| format!("the agents and provider links cannot be read: {e}"))?;
    report.add_notes(&user, notes);

    if opts.move_semantics {
        engine
            .get_user(dst_realm_id, user_id)
            .map_err(|e| format!("the user in the destination cannot be read: {e}"))?
            .ok_or("the destination does not have the user any more")?;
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

fn copy_user(
    engine: &dyn IdentityEngine,
    access: &AccessCopy<'_>,
    storage: &dyn StorageEngine,
    (src_realm_id, dst_realm_id): (&RealmId, &RealmId),
    user_id: &UserId,
    batch: &[KvPair],
    found: &FoundAccess,
) -> Result<(), String> {
    engine
        .export_totp_factor(src_realm_id, user_id)
        .and_then(|factor| match factor {
            Some(factor) => engine
                .import_mfa_factor(dst_realm_id, &factor, true)
                .map(|_| ()),
            None => Ok(()),
        })
        .map_err(|e| format!("the authenticator app was not copied: {e}"))?;
    storage
        .put_batch(dst_realm_id, batch)
        .map_err(|e| format!("the user was not written to the destination: {e}"))?;
    access
        .write(user_id, found)
        .map_err(|e| format!("a role, a group, a permission or a membership was not copied: {e}"))
}

fn follow_the_source(
    engine: &dyn IdentityEngine,
    access: &AccessCopy<'_>,
    dst_realm_id: &RealmId,
    user: &User,
    report: &mut CrossRealmMigrationReport,
) -> Result<(), String> {
    if user.status() == UserStatus::Disabled {
        let disable = UpdateUserRequest {
            status: Some(UserStatus::Disabled),
            ..UpdateUserRequest::default()
        };
        match engine.update_user(dst_realm_id, user.id(), &disable) {
            Ok(_) | Err(IdentityError::UserNotFound) => {}
            Err(e) => return Err(format!("the user was not disabled in the destination: {e}")),
        }
    }
    let left = access.only_in_source(user.id()).map_err(|e| {
        format!("the roles, groups, permissions and memberships cannot be read: {e}")
    })?;
    if !left.is_empty() {
        let left = left.join(", ");
        report.add_notes(
            user,
            vec![format!("only the source realm gave the {left}; not copied")],
        );
    }
    Ok(())
}

fn access_notes(
    found: &FoundAccess,
    opts: &CrossRealmMigrateOptions,
) -> Result<Vec<String>, String> {
    let missing: Vec<String> = found
        .missing
        .iter()
        .map(|missing| format!("the {} is not copied: {}", missing.access, missing.reason))
        .collect();
    if opts.move_semantics && !missing.is_empty() {
        return Err(missing.join("; "));
    }
    let administrator = found.administrator.iter().map(|name| {
        format!("the {name} gives administrator rights, which a migration does not carry over")
    });
    Ok(administrator.chain(missing).collect())
}

fn report_access(found: FoundAccess, report: &mut CrossRealmMigrationReport) {
    report.role_assignments_translated += found.roles_found();
    report.role_assignments_skipped += found.roles_left;
    for organization in found.organizations {
        if !report.organizations_matched.contains(&organization) {
            info!(
                "migration: organizations with the same slug are one organization: {organization}"
            );
            report.organizations_matched.insert(organization);
        }
    }
}

fn records_not_copied(
    engine: &dyn IdentityEngine,
    storage: &dyn StorageEngine,
    (src_realm_id, dst_realm_id): (&RealmId, &RealmId),
    user: &User,
) -> AccessResult<Vec<String>> {
    let mut notes = Vec::new();
    let mut providers = Vec::new();
    for (idp_id, _) in engine.list_external_identities_for_user(src_realm_id, user.id())? {
        let provider = engine
            .get_idp(src_realm_id, &idp_id)?
            .map_or_else(|| idp_id.as_uuid().to_string(), |idp| idp.name);
        notes.push(format!(
            "the link to the sign-in provider '{provider}' is not copied; \
             link the account again after the first sign-in"
        ));
        providers.push(provider);
    }
    if !providers.is_empty() && !has_own_credential(storage, src_realm_id, user.id())? {
        let methods = engine
            .get_realm(dst_realm_id)?
            .and_then(|realm| realm.config().allowed_auth_methods.clone());
        let email_link = methods.is_none_or(|methods| methods.iter().any(|m| m == "magic_link"));
        let providers = providers.join("', '");
        notes.push(if email_link {
            format!(
                "has no password and no passkey; signs in to the destination realm with a link \
                 by e-mail, or after '{providers}' is set up there"
            )
        } else {
            format!(
                "has no password and no passkey, and cannot sign in to the destination realm \
                 before '{providers}' is set up there"
            )
        });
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
                "the agent '{}' is not copied; create it again in the destination realm",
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
        keys::encode_left_waiting(user_id),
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
