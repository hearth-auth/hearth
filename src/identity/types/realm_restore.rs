use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::core::Timestamp;

use super::realm::RealmStatus;

pub const RESTORE_LEASE_MICROS: i64 = 120_000_000;

const HEX_DIGEST_LEN: usize = 64;

pub(crate) const IMPORT_MARK: &str = "hearth migrate";

const _: () = assert!(
    IMPORT_MARK.len() != HEX_DIGEST_LEN,
    "the `archive` of a backup is a hex digest, so no backup looks like an import"
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RestoreRunId(Uuid);

impl RestoreRunId {
    #[must_use]
    pub fn generate() -> Self {
        Self(Uuid::new_v4())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningRestore {
    pub run: RestoreRunId,
    pub node: Option<u64>,
    pub renewed_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnfinishedRestore {
    pub status: RealmStatus,
    pub archive: Option<String>,
    pub running: Option<RunningRestore>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suspended_before_archive: bool,
}

impl UnfinishedRestore {
    pub(crate) fn was_suspended(&self) -> bool {
        self.suspended_before_archive || self.status == RealmStatus::Suspended
    }
}

#[derive(Clone, Debug)]
pub struct RealmRestoreStart {
    pub run: RestoreRunId,
    pub archive: String,
    pub status: RealmStatus,
    pub suspended_before_archive: bool,
    pub created_at: Option<Timestamp>,
}
