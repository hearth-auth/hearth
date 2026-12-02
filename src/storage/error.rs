//! Storage engine error types.

use std::fmt;
use std::path::PathBuf;

/// Errors originating from the storage engine.
#[derive(Debug)]
#[non_exhaustive]
pub enum StorageError {
    /// An I/O error occurred during a storage operation.
    Io(std::io::Error),
    /// A CRC checksum did not match the expected value.
    ChecksumMismatch {
        /// Byte offset in the WAL where the mismatch was detected.
        offset: u64,
    },
    /// A record could not be deserialized from its binary representation.
    DeserializationFailed {
        /// Description of what went wrong.
        reason: String,
    },
    /// The storage file is corrupted at the given offset.
    Corrupted {
        /// Byte offset where corruption was detected.
        offset: u64,
    },
    /// An SST file has an invalid format or structure.
    InvalidSstFormat {
        /// Description of what was invalid.
        reason: String,
    },
    /// The hot tier is full and eviction could not free space.
    HotTierFull,
    /// A cryptographic operation failed (encryption, decryption, or key
    /// generation).
    Crypto {
        /// Description of what went wrong. MUST NOT contain key material.
        reason: String,
    },
    /// The WAL file uses a format version newer than this binary supports.
    ///
    /// The file was likely written by a newer version of Hearth. Downgrading
    /// is not supported — upgrade the binary or restore from backup.
    UnsupportedWalVersion {
        /// The version number found in the file.
        found: u16,
    },
    /// A corrupt WAL record was found mid-segment with cryptographically
    /// valid records after it.
    ///
    /// Truncating here would physically destroy acknowledged writes, so the
    /// open refuses and leaves the file byte-for-byte intact instead
    /// (audit 2026-08-28 §4.11#3). Only a corruption whose tail contains no
    /// valid record — a torn write from a crash — is truncated automatically.
    WalMidSegmentCorruption {
        /// Absolute byte offset of the corrupt record's frame in the segment.
        corrupt_offset: u64,
        /// Absolute byte offset of the first surviving valid record.
        survivor_offset: u64,
        /// Records that replay cleanly before the corruption.
        recovered_records: u64,
    },
    /// Realm KEKs cannot be decrypted with the current (or previous) host key.
    ///
    /// Startup is blocked. The operator must either set `HEARTH_PREVIOUS_MASTER_KEY`
    /// to the old value or restore from backup.
    HostKeyMismatch {
        /// Display names of the realms whose KEKs could not be decrypted.
        affected_realms: Vec<String>,
    },
    /// Another process (or engine instance) already holds the exclusive lock on
    /// this data directory.
    ///
    /// Only one `hearth serve` process may open a given `storage.data_dir` at a
    /// time. Stop the existing instance before starting a new one.
    AlreadyLocked {
        /// The data directory that is already locked.
        data_dir: PathBuf,
    },
    /// One or more realm KEK entries in `hearth.keys` have CRC corruption.
    ///
    /// Startup is blocked to prevent silent realm unavailability. The operator
    /// must restore `hearth.keys` from backup or remove the corrupted entries.
    /// Individual realm data encrypted under the corrupted KEK is unrecoverable
    /// without backup.
    CorruptedKeks {
        /// Display names of the realms whose KEK entries failed CRC verification.
        affected_realms: Vec<String>,
    },
    /// A Raft snapshot restore was interrupted mid-way (torn restore).
    ///
    /// The data directory contains a marker file left by the two-phase snapshot
    /// install; the process stopped between the start of Phase 1 (delete all
    /// keys) and the end of Phase 2 (replay snapshot data). Serving reads from
    /// this state risks silently returning mixed data from two different
    /// snapshots.
    ///
    /// **Recovery**: a cluster node finishes the restore itself at start-up,
    /// from the snapshot file it received (#982). This error means the open
    /// could not: either it does not finish restores (`finish_error` is
    /// `None`: start the node in cluster mode), or the snapshot file is gone
    /// or damaged (`finish_error` says why). Do not delete the marker; see
    /// `docs/guides/disaster-recovery.md`.
    TornSnapshotRestore {
        /// Path to the `SNAPSHOT_RESTORE_IN_PROGRESS` marker file.
        marker_path: PathBuf,
        /// The snapshot ID from the interrupted install (from the marker file).
        snapshot_id: String,
        /// Why the install could not be finished at start-up, when the open
        /// tried to finish it.
        finish_error: Option<String>,
    },

    /// The data directory's `FORMAT` file names a store format that this build
    /// does not read (#646), or cannot be parsed.
    ///
    /// The build refuses the directory before it reads a record, so it never
    /// misreads data that another on-disk layout wrote.
    UnsupportedStoreFormat {
        /// The data directory.
        data_dir: PathBuf,
        /// What the `FORMAT` file holds (trimmed, at most 64 bytes).
        found: String,
        /// The format this build reads.
        supported: u32,
    },

    /// A range scan was requested with `start > end`.
    ///
    /// The half-open interval `[start, end)` is only meaningful when
    /// `start <= end`; equal bounds are legal and select nothing. A reversed
    /// window used to index a legacy eager SST body as `entries[lo..hi]` with
    /// `lo > hi`, which panics — and aborts the whole multi-tenant process
    /// under the release profile's `panic=abort`. Callers that take either
    /// bound from a request MUST validate it themselves as well.
    InvalidRange,

    /// A write reached a read-only storage snapshot (#643). A backup reads
    /// such a snapshot; nothing in it may write.
    ReadOnlySnapshot,

    /// The operation was not served and **nothing was written** — cluster
    /// mode: no Raft leader could be reached, the leader refused a forwarded
    /// write because it was at its limit, or this node's reads are fenced
    /// (replication lag, or no contact); single node: the write limit was full (#596). Safe
    /// to retry after a short wait.
    ClusterUnavailable {
        /// Why it was not served.
        cause: ClusterUnavailableCause,
        /// Operator-facing detail (peer addresses, bounds). Never sent to a
        /// client: the protocol layer answers with a fixed message.
        reason: String,
    },

    /// Cluster mode: a write whose outcome is unknown — it may or may not
    /// have been applied (the connection to the leader was lost mid-call, the
    /// commit wait expired, or it committed but this node has not applied it
    /// yet). A caller must re-read before retrying: a retried conditional
    /// write could apply twice.
    ClusterWriteOutcomeUnknown {
        /// Operator-facing detail. Never sent to a client.
        reason: String,
    },
}

/// Why an operation was not served ([`StorageError::ClusterUnavailable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClusterUnavailableCause {
    /// No Raft leader could be reached within the write bound.
    NoLeader,
    /// The leader refused a forwarded write at its concurrency limit.
    LeaderBusy,
    /// This node's reads are fenced: it lags the leader beyond
    /// `cluster.read_lag_threshold_ms`.
    ReplicationLag,
    /// This node's reads are fenced: it is not in contact. A follower has
    /// not accepted an `AppendEntries` from the current leader, or a leader
    /// has had no quorum acknowledgement, within
    /// `cluster.read_lag_threshold_ms` (`cluster-consistency` R2).
    NotInContact,
    /// This node's reads are fenced: it is installing a snapshot, from the
    /// start of the install until the next contact after it
    /// (`cluster-consistency` R3).
    InstallingSnapshot,
    /// Single node: `storage.max_writes_in_flight` writes were already in
    /// progress, so this one was refused before it started (#596).
    WriteLimit,
}

impl fmt::Display for ClusterUnavailableCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoLeader => "no leader reachable",
            Self::LeaderBusy => "leader busy",
            Self::ReplicationLag => "replication lag",
            Self::NotInContact => "not in contact",
            Self::InstallingSnapshot => "installing a snapshot",
            Self::WriteLimit => "write limit full",
        })
    }
}

/// The text of [`StorageError::ClusterUnavailable`]. A single node has no
/// cluster, so a write-limit refusal names the write limit (#836).
fn fmt_unavailable(
    f: &mut fmt::Formatter<'_>,
    cause: ClusterUnavailableCause,
    reason: &str,
) -> fmt::Result {
    match cause {
        ClusterUnavailableCause::WriteLimit => write!(f, "storage write limit full: {reason}"),
        _ => write!(f, "cluster unavailable ({cause}): {reason}"),
    }
}

/// How a client should treat a storage error that means "try again later"
/// ([`StorageError::retry_class`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetryClass {
    /// Nothing was written; retry.
    Unavailable,
    /// The write may have been applied; re-read before retrying.
    OutcomeUnknown,
}

impl StorageError {
    /// The retry class of a transient cluster error; `None` for every other
    /// error (which a client cannot fix by waiting).
    #[must_use]
    pub fn retry_class(&self) -> Option<RetryClass> {
        match self {
            Self::ClusterUnavailable { .. } => Some(RetryClass::Unavailable),
            Self::ClusterWriteOutcomeUnknown { .. } => Some(RetryClass::OutcomeUnknown),
            _ => None,
        }
    }

    /// [`Self::retry_class`] of `err` when it is a [`StorageError`] — the
    /// shape the identity and RBAC layers carry storage errors in.
    #[must_use]
    pub fn retry_class_of(err: &(dyn std::error::Error + 'static)) -> Option<RetryClass> {
        err.downcast_ref::<Self>().and_then(Self::retry_class)
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "storage I/O error: {err}"),
            Self::ChecksumMismatch { offset } => {
                write!(f, "checksum mismatch at byte offset {offset}")
            }
            Self::DeserializationFailed { reason } => {
                write!(f, "deserialization failed: {reason}")
            }
            Self::Corrupted { offset } => {
                write!(f, "storage corrupted at byte offset {offset}")
            }
            Self::InvalidSstFormat { reason } => {
                write!(f, "invalid SST format: {reason}")
            }
            Self::HotTierFull => write!(f, "hot tier is full and eviction could not free space"),
            Self::InvalidRange => write!(
                f,
                "invalid scan range: the start key is greater than the end key"
            ),
            Self::ReadOnlySnapshot => f.write_str("a write reached a read-only storage snapshot"),
            Self::ClusterUnavailable { cause, reason } => fmt_unavailable(f, *cause, reason),
            Self::ClusterWriteOutcomeUnknown { reason } => {
                write!(f, "cluster write outcome unknown: {reason}")
            }
            Self::Crypto { reason } => {
                write!(f, "cryptographic operation failed: {reason}")
            }
            Self::UnsupportedWalVersion { found } => {
                write!(
                    f,
                    "WAL format version {found} is not supported by this binary; \
                     upgrade Hearth or restore from backup"
                )
            }
            Self::WalMidSegmentCorruption {
                corrupt_offset,
                survivor_offset,
                recovered_records,
            } => {
                write!(
                    f,
                    "WAL segment is corrupt at byte offset {corrupt_offset}, but valid \
                     records follow it (first at byte offset {survivor_offset}); \
                     {recovered_records} record(s) replay cleanly before the corruption. \
                     Refusing to open: automatic truncation would destroy acknowledged \
                     writes. Copy the segment aside and restore from backup, or truncate \
                     it at the corrupt offset to accept the loss explicitly"
                )
            }
            Self::HostKeyMismatch { affected_realms } => {
                let realms = affected_realms.join(", ");
                write!(
                    f,
                    "realm KEKs could not be decrypted with the current HEARTH_MASTER_KEY; \
                     affected realms: {realms}"
                )
            }
            Self::AlreadyLocked { data_dir } => {
                write!(
                    f,
                    "data directory '{}' is already locked by another process; \
                     stop the running Hearth instance before starting a new one",
                    data_dir.display()
                )
            }
            Self::CorruptedKeks { affected_realms } => {
                let realms = affected_realms.join(", ");
                write!(
                    f,
                    "CRC corruption detected in hearth.keys; startup blocked to prevent \
                     silent realm unavailability; restore from backup; affected realms: {realms}"
                )
            }
            Self::TornSnapshotRestore {
                marker_path,
                snapshot_id,
                finish_error,
            } => write_torn_restore(f, marker_path, snapshot_id, finish_error.as_deref()),
            Self::UnsupportedStoreFormat {
                data_dir,
                found,
                supported,
            } => write!(
                f,
                "the FORMAT file of data directory '{}' says {found:?}; this build reads only \
                 store format {supported}. Run the build that wrote it, or see \
                 docs/guides/upgrading.md",
                data_dir.display()
            ),
        }
    }
}

/// The message of [`StorageError::TornSnapshotRestore`]: what to do differs
/// by whether the open tried to finish the restore (#982).
fn write_torn_restore(
    f: &mut fmt::Formatter<'_>,
    marker_path: &std::path::Path,
    snapshot_id: &str,
    finish_error: Option<&str>,
) -> fmt::Result {
    write!(
        f,
        "torn Raft snapshot restore detected: marker file '{}' (snapshot {snapshot_id}) was \
         left by a process stopped during a Raft snapshot install",
        marker_path.display()
    )?;
    match finish_error {
        None => f.write_str(
            "; start the node in cluster mode, which finishes the install from the snapshot \
             file it received; do not delete the marker file",
        ),
        Some(reason) => write!(
            f,
            ", and the install cannot be finished at start-up: {reason}; do not delete the \
             marker file or wipe the data directory; see \"Torn Raft snapshot restore\" in \
             docs/guides/disaster-recovery.md"
        ),
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::ChecksumMismatch { .. }
            | Self::DeserializationFailed { .. }
            | Self::Corrupted { .. }
            | Self::InvalidSstFormat { .. }
            | Self::HotTierFull
            | Self::Crypto { .. }
            | Self::UnsupportedWalVersion { .. }
            | Self::HostKeyMismatch { .. }
            | Self::CorruptedKeks { .. }
            | Self::AlreadyLocked { .. }
            | Self::InvalidRange
            | Self::ReadOnlySnapshot
            | Self::ClusterUnavailable { .. }
            | Self::ClusterWriteOutcomeUnknown { .. }
            | Self::TornSnapshotRestore { .. }
            | Self::UnsupportedStoreFormat { .. }
            | Self::WalMidSegmentCorruption { .. } => None,
        }
    }
}

impl From<std::io::Error> for StorageError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_error_display() {
        let err = StorageError::ChecksumMismatch { offset: 42 };
        let display = format!("{err}");
        assert!(display.contains("checksum"), "got: {display}");
        assert!(display.contains("42"), "got: {display}");

        let io_err = StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "file missing",
        ));
        let display = format!("{io_err}");
        assert!(display.contains("I/O"), "got: {display}");

        // Verify it implements std::error::Error
        let _: &dyn std::error::Error = &err;
    }

    /// #836: a single node that refuses a write at its write limit logged
    /// `cluster unavailable`, which sent the operator to a cluster that does
    /// not exist. The text names the storage write limit instead.
    #[test]
    fn a_write_limit_refusal_names_the_write_limit_not_the_cluster() {
        let err = StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::WriteLimit,
            reason: "32 single-node writes already in progress (storage.max_writes_in_flight)"
                .to_string(),
        };
        let text = err.to_string();
        assert!(!text.contains("cluster"), "{text}");
        assert!(text.starts_with("storage write limit full"), "{text}");

        let lag = StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::ReplicationLag,
            reason: "x".to_string(),
        };
        assert!(lag.to_string().starts_with("cluster unavailable"), "{lag}");
    }
}
