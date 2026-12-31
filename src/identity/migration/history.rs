use crate::core::Timestamp;
use crate::identity::keys;
use crate::storage::{StorageEngine, StorageError};

use super::cross_realm::{
    CrossRealmMigrateOptions, CrossRealmMigrationError, CrossRealmMigrationReport,
};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationHistoryStatus {
    Completed,
    CompletedWithSkips,
    Failed,
    Unfinished,
}

impl MigrationHistoryStatus {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Completed => "Completed",
            Self::CompletedWithSkips => "Completed (with skips)",
            Self::Failed => "Failed",
            Self::Unfinished => "Not finished",
        }
    }

    #[must_use]
    pub fn badge_class(&self) -> &'static str {
        match self {
            Self::Completed => "text-success-fg bg-success/20",
            Self::CompletedWithSkips | Self::Unfinished => "text-warning-fg bg-warning/20",
            Self::Failed => "text-error-fg bg-error/20",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

impl MigrationHistoryRecord {
    fn add(&mut self, report: &CrossRealmMigrationReport, now: Timestamp) {
        self.users_migrated += report.migrated;
        self.users_skipped += report.left_in_source();
        self.role_assignments_translated += report.role_assignments_translated;
        self.completed_at = format_unix_secs_rfc3339(u64::try_from(now.as_secs()).unwrap_or(0));
        self.status = if report.failed > 0 || self.status == MigrationHistoryStatus::Failed {
            MigrationHistoryStatus::Failed
        } else if report.next.is_some() {
            MigrationHistoryStatus::Unfinished
        } else if self.users_skipped > 0 {
            MigrationHistoryStatus::CompletedWithSkips
        } else {
            MigrationHistoryStatus::Completed
        };
    }
}

const KEPT_RUNS: usize = 20;

pub(crate) fn record_round(
    storage: &dyn StorageEngine,
    (source, destination): (&str, &str),
    opts: &CrossRealmMigrateOptions,
    round: &Result<CrossRealmMigrationReport, CrossRealmMigrationError>,
    now: Timestamp,
) -> Result<(), StorageError> {
    let kind = if opts.move_semantics { "move" } else { "copy" };
    let runs = format!("{source}:{destination}:{kind}:");
    let prefix = keys::config_migration_history_key(&runs);
    let mut stored = storage.scan(
        &keys::system_realm_id(),
        &prefix,
        &keys::prefix_end(&prefix),
    )?;
    let earlier = opts.after.as_ref().and_then(|_| stored.pop());
    let too_old: Vec<Vec<u8>> = stored
        .iter()
        .rev()
        .skip(KEPT_RUNS - 1)
        .map(|row| row.key.clone())
        .collect();
    let key = earlier.as_ref().map_or_else(
        || keys::config_migration_history_key(&format!("{runs}{:020}", now.as_micros())),
        |row| row.key.clone(),
    );
    let mut record = earlier
        .and_then(|row| serde_json::from_slice(&row.value).ok())
        .unwrap_or_else(|| MigrationHistoryRecord {
            source_slug: source.to_string(),
            destination_slug: destination.to_string(),
            move_semantics: opts.move_semantics,
            users_migrated: 0,
            users_skipped: 0,
            role_assignments_translated: 0,
            completed_at: String::new(),
            status: MigrationHistoryStatus::Unfinished,
            conflict_emails: Vec::new(),
        });
    match round {
        Ok(report) => record.add(report, now),
        Err(CrossRealmMigrationError::Conflict(conflict)) => {
            let failed = CrossRealmMigrationReport {
                failed: 1,
                ..CrossRealmMigrationReport::default()
            };
            record.add(&failed, now);
            record.users_skipped = 0;
            record.conflict_emails.clone_from(&conflict.emails);
        }
        Err(_) => return Ok(()),
    }
    let Ok(row) = serde_json::to_vec(&record) else {
        return Ok(());
    };
    storage.write_batch(&keys::system_realm_id(), &[(key, row)], &too_old)
}

pub(crate) fn load(
    storage: &dyn StorageEngine,
) -> Result<Vec<MigrationHistoryRecord>, StorageError> {
    let prefix = keys::config_migration_history_scan_prefix();
    let rows = storage.scan(
        &keys::system_realm_id(),
        &prefix,
        &keys::prefix_end(&prefix),
    )?;
    let mut records: Vec<MigrationHistoryRecord> = rows
        .iter()
        .rev()
        .filter_map(|row| serde_json::from_slice(&row.value).ok())
        .collect();
    records.sort_by(|a, b| b.completed_at.cmp(&a.completed_at));
    Ok(records)
}

fn format_unix_secs_rfc3339(secs: u64) -> String {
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
