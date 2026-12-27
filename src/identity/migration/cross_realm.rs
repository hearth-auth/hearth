use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tracing::{info, warn};

use crate::core::{RealmId, UserId};
use crate::identity::keys;
use crate::identity::search::UserWalk;
use crate::identity::{
    AgentOwner, IdentityEngine, IdentityError, ListAgentsQuery, RealmStatus, UpdateUserRequest,
    User, UserStatus,
};
use crate::rbac::RbacEngine;
use crate::storage::{Precondition, StorageEngine, StorageError};

use super::realm_access::{AccessCopy, AccessResult, FoundAccess};

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MigrateConflictPolicy {
    #[default]
    Error,
    Skip,
}

pub const USERS_PER_ROUND: u32 = 100;
const ROUND_ENDS_AFTER: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct CrossRealmMigrateOptions {
    pub move_semantics: bool,
    pub orgs: bool,
    pub on_conflict: MigrateConflictPolicy,
    pub after: Option<UserId>,
    pub limit: u32,
}

impl Default for CrossRealmMigrateOptions {
    fn default() -> Self {
        Self {
            move_semantics: true,
            orgs: true,
            on_conflict: MigrateConflictPolicy::default(),
            after: None,
            limit: USERS_PER_ROUND,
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
    pub skipped_users: Vec<String>,
    pub not_copied: Vec<String>,
    pub organizations_matched: BTreeSet<String>,
    pub next: Option<UserId>,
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
            "nobody was moved or copied: {} user(s) exist in the destination realm already: {}",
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
        "nobody was moved or copied: users of realm '{source_realm}' are half way to realm \
         '{started}'. Run the command with that destination first, then with '{wanted}'"
    )]
    OtherDestination {
        source_realm: String,
        started: String,
        wanted: String,
    },
    #[error("the users of realm '{source_realm}' cannot be moved or copied: {reason}")]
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
    let mut report = CrossRealmMigrationReport::default();

    realms_are_ready(engine, src_realm_id, dst_realm_id, opts)
        .map_err(|reason| not_started(src_slug, &reason))?;
    refuse_other_destination(engine, storage, dst_realm_id, src_slug)?;
    let run = Run::new(src_slug, dst_realm_id, opts.move_semantics);

    let mut user_ids = Vec::new();
    if opts.after.is_none() {
        if opts.on_conflict == MigrateConflictPolicy::Error {
            check_destination_conflicts(engine, storage, (src_realm_id, dst_realm_id), &run)?;
        }
        user_ids = run
            .half_copies_without_a_source(engine, storage, src_realm_id)
            .map_err(|e| not_started(src_slug, &e))?;
    }
    let page = engine
        .walk_users(
            src_realm_id,
            UserWalk::All,
            opts.after.as_ref(),
            opts.limit.clamp(1, USERS_PER_ROUND),
        )
        .map_err(|e| not_started(src_slug, &e))?;
    let leftovers = user_ids.len();
    user_ids.extend(page.users.iter().map(|user| user.id().clone()));
    report.next = page.last.filter(|_| page.more);
    if user_ids.is_empty() {
        return Ok(report);
    }

    if opts.move_semantics {
        storage
            .put(
                &keys::system_realm_id(),
                &keys::config_migration_destination_key(src_slug),
                dst_realm_id.as_uuid().to_string().as_bytes(),
            )
            .map_err(|e| not_started(src_slug, &e))?;
    }

    let access = AccessCopy::new(engine, rbac, (src_realm_id, dst_realm_id), opts.orgs)
        .map_err(|e| not_started(src_slug, e.as_ref()))?;
    let user_move = UserMove {
        engine,
        access: &access,
        storage,
        src: src_realm_id,
        dst: dst_realm_id,
        run: &run,
        opts,
    };
    let started = Instant::now();
    for (done, user_id) in user_ids.iter().enumerate() {
        if done > leftovers && started.elapsed() >= ROUND_ENDS_AFTER {
            report.next = Some(user_ids[done - 1].clone());
            break;
        }
        user_move.migrate(user_id, &mut report);
    }

    info!(
        src_slug,
        dst_realm = %dst_realm_id.as_uuid(),
        move_semantics = opts.move_semantics,
        migrated = report.migrated,
        skipped = report.skipped,
        failed = report.failed,
        more = report.next.is_some(),
        "users of a realm moved or copied"
    );

    Ok(report)
}

const COPY: &str = "copy";

struct Run {
    name: String,
    source: String,
    destination: RealmId,
    move_semantics: bool,
}

impl Run {
    fn new(source: &str, destination: &RealmId, move_semantics: bool) -> Self {
        let kind = if move_semantics { "move" } else { COPY };
        Self {
            name: format!("{source}:{}:{kind}", destination.as_uuid()),
            source: source.to_string(),
            destination: destination.clone(),
            move_semantics,
        }
    }

    fn progress(
        &self,
        storage: &dyn StorageEngine,
        user_id: &UserId,
    ) -> Result<Progress, StorageError> {
        let marker = |run: &str| {
            let key = keys::config_migration_progress_key(run, user_id);
            storage.get(&keys::system_realm_id(), &key)
        };
        if let Some(marker) = marker(&self.name)? {
            return Ok(Progress::of(&marker));
        }
        match marker(&self.source)? {
            Some(earlier) if self.has_user(storage, user_id)? => Ok(Progress::of(&earlier)),
            _ => Ok(Progress::NotCopied),
        }
    }

    fn half_copies_without_a_source(
        &self,
        engine: &dyn IdentityEngine,
        storage: &dyn StorageEngine,
        src_realm_id: &RealmId,
    ) -> Result<Vec<UserId>, Box<dyn std::error::Error>> {
        let mut users = BTreeSet::new();
        for run in [&self.name, &self.source] {
            for user_id in progress_rows(storage, run)? {
                if self.progress(storage, &user_id)?.is_half_way()
                    && engine.get_user(src_realm_id, &user_id)?.is_none()
                {
                    users.insert(user_id);
                }
            }
        }
        Ok(users.into_iter().collect())
    }

    fn has_user(
        &self,
        storage: &dyn StorageEngine,
        user_id: &UserId,
    ) -> Result<bool, StorageError> {
        let user = storage.get(&self.destination, &keys::encode_user_id(user_id))?;
        Ok(user.is_some())
    }
}

fn progress_rows(storage: &dyn StorageEngine, run: &str) -> Result<Vec<UserId>, StorageError> {
    let prefix = keys::config_migration_progress_prefix(run);
    let end = keys::prefix_end(&prefix);
    let rows = storage.scan(&keys::system_realm_id(), &prefix, &end)?;
    Ok(rows
        .iter()
        .filter_map(|row| std::str::from_utf8(&row.key[prefix.len()..]).ok())
        .filter_map(|id| uuid::Uuid::parse_str(id).ok())
        .map(UserId::new)
        .collect())
}

fn realms_are_ready(
    engine: &dyn IdentityEngine,
    src_realm_id: &RealmId,
    dst_realm_id: &RealmId,
    opts: &CrossRealmMigrateOptions,
) -> Result<(), String> {
    if src_realm_id == dst_realm_id {
        return Err("the source and the destination are the same realm".to_string());
    }
    if [src_realm_id, dst_realm_id].contains(&&keys::system_realm_id()) {
        return Err("operator accounts are not moved or copied".to_string());
    }
    if let Some(unfinished) =
        unfinished_restore(engine, [src_realm_id, dst_realm_id]).map_err(|e| e.to_string())?
    {
        return Err(unfinished);
    }
    let status = |id: &RealmId| {
        let realm = engine.get_realm(id).map_err(|e| e.to_string())?;
        realm
            .map(|realm| realm.status())
            .ok_or_else(|| "one of the realms does not exist".to_string())
    };
    if status(dst_realm_id)? != RealmStatus::Active {
        return Err("the destination realm is not active".to_string());
    }
    if status(src_realm_id)? == RealmStatus::DeletingInProgress {
        return Err("the source realm is being deleted".to_string());
    }
    if opts.move_semantics {
        source_stands_still(engine, src_realm_id)?;
    }
    Ok(())
}

fn source_stands_still(engine: &dyn IdentityEngine, src_realm_id: &RealmId) -> Result<(), String> {
    let realm = engine.get_realm(src_realm_id).map_err(|e| e.to_string())?;
    let status = realm.map(|realm| realm.status());
    if matches!(status, Some(RealmStatus::Suspended | RealmStatus::Archived)) {
        return Ok(());
    }
    Err(
        "the source realm is in use, and a change to a user during the move could get lost. \
         Take the realm out of hearth.yaml and run `hearth config reload`, or suspend it with \
         `POST /admin/realms/{id}/suspend`, then run the command again"
            .to_string(),
    )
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
            if realm.is_unfinished_import() {
                let reason = IdentityError::RealmImportUnfinished;
                return Ok(Some(format!("realm '{}': {reason}", realm.name())));
            }
            return Ok(Some(format!(
                "a restore of the realm '{}' did not finish; run it again, or unsuspend the \
                 realm to open it as it is",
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
) -> Result<(), CrossRealmMigrationError> {
    let key = keys::config_migration_destination_key(src_slug);
    let Some(row) = storage
        .get(&keys::system_realm_id(), &key)
        .map_err(|e| not_started(src_slug, &e))?
    else {
        return Ok(());
    };
    let started = String::from_utf8_lossy(&row).into_owned();
    let half_way = a_move_is_half_way(storage, src_slug).map_err(|e| not_started(src_slug, &e))?;
    if started == dst_realm_id.as_uuid().to_string() || !half_way {
        return Ok(());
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
        wanted: name(&dst_realm_id.as_uuid().to_string()),
        started: name(&started),
    })
}

fn a_move_is_half_way(storage: &dyn StorageEngine, src_slug: &str) -> Result<bool, StorageError> {
    let prefix = keys::config_migration_progress_prefix(src_slug);
    let end = keys::prefix_end(&prefix);
    let rows = storage.scan(&keys::system_realm_id(), &prefix, &end)?;
    Ok(rows.iter().any(|row| {
        let run = String::from_utf8_lossy(&row.key[prefix.len()..]);
        let is_a_copy = run.split(':').nth(1) == Some(COPY);
        !is_a_copy && Progress::of(&row.value).is_half_way()
    }))
}

fn check_destination_conflicts(
    engine: &dyn IdentityEngine,
    storage: &dyn StorageEngine,
    (src_realm_id, dst_realm_id): (&RealmId, &RealmId),
    run: &Run,
) -> Result<(), CrossRealmMigrationError> {
    let mut emails = Vec::new();
    let mut after: Option<UserId> = None;
    loop {
        let page = engine
            .walk_users(
                src_realm_id,
                UserWalk::All,
                after.as_ref(),
                crate::core::MAX_PAGE_LIMIT,
            )
            .map_err(|e| not_started(&run.source, &e))?;
        for user in &page.users {
            let conflict = match run.progress(storage, user.id()) {
                Ok(Progress::NotCopied) => true,
                Ok(Progress::Done) => run.move_semantics,
                Ok(Progress::Copying | Progress::Copied) | Err(_) => false,
            };
            if conflict && taken_in_destination(storage, dst_realm_id, user).unwrap_or(false) {
                emails.push(user.email().to_string());
            }
        }
        after = page.last;
        if !page.more || after.is_none() {
            break;
        }
    }
    if emails.is_empty() {
        return Ok(());
    }
    Err(CrossRealmMigrationError::Conflict(MigrationConflictError {
        emails,
    }))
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
    fn of(marker: &[u8]) -> Self {
        match marker {
            COPYING_MARKER => Self::Copying,
            COPIED_MARKER => Self::Copied,
            _ => Self::Done,
        }
    }

    fn is_half_way(&self) -> bool {
        matches!(self, Self::Copying | Self::Copied)
    }
}

const COPYING_MARKER: &[u8] = b"copying";
const COPIED_MARKER: &[u8] = b"copied";
const WAS_IN_BOTH_REALMS: &str = "the user was in both realms since an earlier run stopped; the \
     password and second factors of the destination realm count, and a later change of them in \
     the source realm is lost";
const COPY_IS_GONE: &str =
    "an earlier run copied the user, and the destination realm does not have \
     the user any more; run the command again to copy the user again";
const DONE_MARKER: &[u8] = b"done";
const TAKEN: &str = "a user with this address or ID was created in the destination realm just now";

enum UserOutcome {
    Migrated,
    Skipped,
    NotInSource,
}

struct UserMove<'a> {
    engine: &'a dyn IdentityEngine,
    access: &'a AccessCopy<'a>,
    storage: &'a dyn StorageEngine,
    src: &'a RealmId,
    dst: &'a RealmId,
    run: &'a Run,
    opts: &'a CrossRealmMigrateOptions,
}

impl UserMove<'_> {
    fn migrate(&self, user_id: &UserId, report: &mut CrossRealmMigrationReport) {
        match self.try_migrate(user_id, report) {
            Ok(UserOutcome::Migrated) => report.migrated += 1,
            Ok(UserOutcome::Skipped) => {
                report.skipped += 1;
                report.skipped_users.push(format!(
                    "{}: a user with this address or ID exists in the destination realm",
                    user_id.as_uuid()
                ));
            }
            Ok(UserOutcome::NotInSource) => {}
            Err(reason) => {
                report.failed += 1;
                let failed = format!("{}: {reason}", user_id.as_uuid());
                warn!("migration: the source keeps the user {failed}");
                report.failed_users.push(failed);
            }
        }
    }

    fn try_migrate(
        &self,
        user_id: &UserId,
        report: &mut CrossRealmMigrationReport,
    ) -> Result<UserOutcome, String> {
        let mut progress = self
            .run
            .progress(self.storage, user_id)
            .map_err(|e| format!("the progress cannot be read: {e}"))?;
        if progress == Progress::Done
            && !self.opts.move_semantics
            && self.is_in_destination(user_id)?
        {
            return Ok(UserOutcome::Migrated);
        }
        if self.opts.move_semantics {
            source_stands_still(self.engine, self.src)?;
        }
        if progress == Progress::Copying {
            self.remove_copy(user_id)?;
        }
        let Some(user) = self
            .engine
            .get_user(self.src, user_id)
            .map_err(|e| format!("the source user cannot be read: {e}"))?
        else {
            if progress == Progress::Copied {
                self.forget_finished_move(user_id)?;
            }
            return Ok(UserOutcome::NotInSource);
        };
        if progress == Progress::Copied && !self.is_copy_of_this_run(user_id)? {
            self.forget_progress(user_id)?;
            if !self.is_in_destination(user_id)? {
                return Err(COPY_IS_GONE.to_string());
            }
            progress = Progress::NotCopied;
        }

        let mut copied_now = None;
        if progress == Progress::Copied {
            if self.opts.move_semantics {
                follow_the_source(self.engine, self.access, self.dst, &user, report)?;
                report.add_notes(&user, vec![WAS_IN_BOTH_REALMS.to_string()]);
            }
        } else {
            if taken_in_destination(self.storage, self.dst, &user)
                .map_err(|e| format!("the destination cannot be read: {e}"))?
            {
                warn!(
                    email = %crate::identity::email::mask_email_address(user.email()),
                    src_slug = self.run.source,
                    "skipping user: already exists in destination realm"
                );
                return Ok(UserOutcome::Skipped);
            }
            self.engine
                .check_room_for_user(self.dst)
                .map_err(|e| format!("the destination realm takes no more users: {e}"))?;
            copied_now = Some(self.copy(&user, report)?);
        }

        let notes = records_not_copied(self.engine, self.storage, (self.src, self.dst), &user)
            .map_err(|e| {
                format!(
                    "the agents, provider links, directory identifier and consents cannot be \
                         read: {e}"
                )
            })?;
        report.add_notes(&user, notes);

        let finished = if self.opts.move_semantics {
            self.remove_from_source(&user, copied_now.as_ref())?;
            self.forget_finished_move(user_id)
        } else {
            self.mark(user_id, DONE_MARKER)
                .and_then(|()| self.forget_copy_row(user_id))
        };
        if let Err(e) = finished {
            warn!(reason = e, user_uuid = %user_id.as_uuid(), "migration: the user is migrated");
        }
        info!(
            user_uuid = %user_id.as_uuid(),
            email = %crate::identity::email::mask_email_address(user.email()),
            src_slug = self.run.source,
            "user migrated"
        );
        Ok(UserOutcome::Migrated)
    }

    fn copy(&self, user: &User, report: &mut CrossRealmMigrationReport) -> Result<Copied, String> {
        let user_id = user.id();
        let found = self.access.find(user_id).map_err(|e| {
            format!("the roles, groups, permissions and memberships cannot be read: {e}")
        })?;
        let notes = access_notes(&found, self.opts)?;
        let rows = user_rows(user_id, user.email(), self.src, self.storage)?;
        let batch = with_index_rows(user_id, rows.clone())?;
        self.mark(user_id, COPYING_MARKER)?;
        let copied = self
            .write_copy(user, &batch, &found)
            .and_then(|()| self.mark(user_id, COPIED_MARKER));
        if let Err(reason) = copied {
            return Err(match self.remove_copy(user_id) {
                Ok(()) => reason,
                Err(left) => format!("{reason}; {left}"),
            });
        }
        report_access(&found, report);
        report.add_notes(user, notes);
        Ok((rows, found))
    }

    fn write_copy(&self, user: &User, batch: &[KvPair], found: &FoundAccess) -> Result<(), String> {
        let user_id = user.id();
        self.engine
            .export_totp_factor(self.src, user_id)
            .and_then(|factor| match factor {
                Some(factor) => self
                    .engine
                    .import_mfa_factor(self.dst, &factor, true)
                    .map(|_| ()),
                None => Ok(()),
            })
            .map_err(|e| format!("the authenticator app was not copied: {e}"))?;
        let free = [
            Precondition::absent(keys::encode_user_email(user.email())),
            Precondition::absent(keys::encode_user_id(user_id)),
        ];
        let mut batch = batch.to_vec();
        batch.push((
            keys::realm_move_copy_key(user_id),
            self.run.name.clone().into_bytes(),
        ));
        let written = self
            .storage
            .write_batch_if(self.dst, &free, &batch, &[])
            .map_err(|e| format!("the user was not written to the destination: {e}"))?;
        if !written {
            return Err(TAKEN.to_string());
        }
        self.access.write(user_id, found).map_err(|e| {
            format!("a role, a group, a permission or a membership was not copied: {e}")
        })
    }

    fn remove_from_source(&self, user: &User, copied_now: Option<&Copied>) -> Result<(), String> {
        let user_id = user.id();
        if !self.is_in_destination(user_id)? {
            return Err("the destination does not have the user any more".to_string());
        }
        let stands_still = source_stands_still(self.engine, self.src);
        if let Some(copied) = copied_now {
            if let Err(reason) = stands_still.and_then(|()| self.is_unchanged(user, copied)) {
                self.remove_copy(user_id)?;
                return Err(reason);
            }
        } else {
            stands_still.map_err(|reason| format!("the user is in both realms now: {reason}"))?;
        }
        IdentityError::unless_done(self.engine.remove_moved_user(self.src, user_id)).map_err(|e| {
            format!(
                "the user is in both realms now, and the account in the destination realm \
                 counts, because the one in the source was not removed: {e}"
            )
        })
    }

    fn is_unchanged(&self, user: &User, (rows, found): &Copied) -> Result<(), String> {
        let now = user_rows(user.id(), user.email(), self.src, self.storage)?;
        let access_now = self.access.find(user.id()).map_err(|e| e.to_string())?;
        if now == *rows && access_now == *found {
            return Ok(());
        }
        Err("the user was changed in the source realm during the move".to_string())
    }

    fn is_in_destination(&self, user_id: &UserId) -> Result<bool, String> {
        let user = self.engine.get_user(self.dst, user_id);
        user.map(|user| user.is_some())
            .map_err(|e| format!("the user in the destination cannot be read: {e}"))
    }

    fn mark(&self, user_id: &UserId, marker: &[u8]) -> Result<(), String> {
        let key = keys::config_migration_progress_key(&self.run.name, user_id);
        self.storage
            .put(&keys::system_realm_id(), &key, marker)
            .map_err(|e| format!("the progress was not stored: {e}"))
    }

    fn forget_progress(&self, user_id: &UserId) -> Result<(), String> {
        let of_an_earlier_version = &self.run.source;
        let rows = [&self.run.name, of_an_earlier_version]
            .map(|run| keys::config_migration_progress_key(run, user_id));
        self.storage
            .write_batch(&keys::system_realm_id(), &[], &rows)
            .map_err(|e| format!("the progress was not stored: {e}"))
    }

    fn forget_finished_move(&self, user_id: &UserId) -> Result<(), String> {
        self.forget_copy_row(user_id)?;
        self.forget_progress(user_id)
    }

    fn is_copy_of_this_run(&self, user_id: &UserId) -> Result<bool, String> {
        let copied_by = self
            .storage
            .get(self.dst, &keys::realm_move_copy_key(user_id))
            .map_err(|e| format!("the destination cannot be read: {e}"))?;
        Ok(copied_by.as_deref() == Some(self.run.name.as_bytes()))
    }

    fn forget_copy_row(&self, user_id: &UserId) -> Result<(), String> {
        self.storage
            .delete(self.dst, &keys::realm_move_copy_key(user_id))
            .map_err(|e| format!("the progress was not stored: {e}"))
    }

    fn remove_copy(&self, user_id: &UserId) -> Result<(), String> {
        if !self.is_copy_of_this_run(user_id)? && self.is_in_destination(user_id)? {
            return self.forget_progress(user_id);
        }
        self.mark(user_id, COPYING_MARKER)?;
        IdentityError::unless_done(self.engine.remove_unfinished_copy(self.dst, user_id))
            .map_err(|e| format!("the unfinished copy was not removed: {e}"))?;
        self.forget_copy_row(user_id)?;
        self.forget_progress(user_id)
    }
}

type Copied = (Vec<KvPair>, FoundAccess);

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
        let disabled = engine.update_user(dst_realm_id, user.id(), &disable);
        match disabled {
            Ok(_) | Err(IdentityError::UserNotFound) => {}
            Err(e) => {
                return Err(format!(
                    "the disabling in the destination was not finished: {e}"
                ))
            }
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

fn report_access(found: &FoundAccess, report: &mut CrossRealmMigrationReport) {
    report.role_assignments_translated += found.roles_found();
    report.role_assignments_skipped += found.roles_left;
    for organization in &found.organizations {
        if !report.organizations_matched.contains(organization) {
            info!(
                "migration: organizations with the same slug are one organization: {organization}"
            );
            report.organizations_matched.insert(organization.clone());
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

    if engine
        .get_scim_external_id(src_realm_id, user.id())?
        .is_some()
    {
        notes.push(
            "the identifier of the user directory (SCIM) is not copied; let the directory send \
             the user again to the destination realm"
                .to_string(),
        );
    }
    let applications: BTreeSet<_> = engine
        .list_consents_by_user(src_realm_id, user.id())?
        .into_iter()
        .map(|consent| consent.record.client_id)
        .collect();
    if !applications.is_empty() {
        notes.push(format!(
            "the consent for {} application(s) is not copied; each one asks for the consent again",
            applications.len()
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

fn with_index_rows(user_id: &UserId, mut batch: Vec<KvPair>) -> Result<Vec<KvPair>, String> {
    let record_key = keys::encode_user_id(user_id);
    if let Some((_, bytes)) = batch.iter().find(|(key, _)| *key == record_key) {
        let user = crate::identity::user_index::decode_record(bytes)
            .ok_or_else(|| "undecodable user record".to_string())?;
        batch.extend(crate::identity::user_index::index_writes(None, Some(&user)).0);
    }
    Ok(batch)
}

fn user_rows(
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
