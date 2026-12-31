use std::fmt;
use std::path::PathBuf;

#[derive(Debug)]
#[non_exhaustive]
pub enum StorageError {
    Io(std::io::Error),
    ChecksumMismatch {
        offset: u64,
    },
    DeserializationFailed {
        reason: String,
    },
    Corrupted {
        offset: u64,
    },
    InvalidSstFormat {
        reason: String,
    },
    HotTierFull,
    RecordTooLarge {
        len: usize,
    },
    Crypto {
        reason: String,
    },
    UnsupportedWalVersion {
        found: u16,
    },
    WalMidSegmentCorruption {
        corrupt_offset: u64,
        survivor_offset: u64,
        recovered_records: u64,
    },
    HostKeyMismatch {
        keys: Vec<String>,
    },
    AlreadyLocked {
        data_dir: PathBuf,
    },
    CorruptedKeks {
        keys: Vec<String>,
    },
    TornSnapshotRestore {
        marker_path: PathBuf,
        snapshot_id: String,
        finish_error: Option<String>,
    },

    UnsupportedStoreFormat {
        data_dir: PathBuf,
        found: String,
        supported: u32,
    },

    MissingStoreKey {
        key_file: PathBuf,
        sealed: PathBuf,
    },

    MissingStoreFormat {
        data_dir: PathBuf,
        supported: u32,
    },

    StoreFilesMismatch {
        data_dir: PathBuf,
        reason: String,
    },

    UpgradeRefused {
        data_dir: PathBuf,
        reason: String,
    },

    InvalidRange,

    ReadOnlySnapshot,

    DiskFull,

    ClusterUnavailable {
        cause: ClusterUnavailableCause,
        reason: String,
    },

    ClusterWriteOutcomeUnknown {
        reason: String,
    },

    RequestRepeated,

    CheckOvertaken,

    AfterChange(Box<StorageError>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClusterUnavailableCause {
    NoLeader,
    LeaderBusy,
    ReplicationLag,
    NotInContact,
    InstallingSnapshot,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetryClass {
    Unavailable,
    OutcomeUnknown,
    DiskFull,
    Repeated,
}

impl StorageError {
    #[must_use]
    pub fn retry_class(&self) -> Option<RetryClass> {
        match self {
            Self::ClusterUnavailable { .. } | Self::CheckOvertaken => Some(RetryClass::Unavailable),
            Self::ClusterWriteOutcomeUnknown { .. } => Some(RetryClass::OutcomeUnknown),
            Self::DiskFull => Some(RetryClass::DiskFull),
            Self::RequestRepeated => Some(RetryClass::Repeated),
            Self::AfterChange(e) => match e.retry_class() {
                Some(RetryClass::Unavailable | RetryClass::DiskFull) => {
                    Some(RetryClass::OutcomeUnknown)
                }
                class => class,
            },
            _ => None,
        }
    }

    #[must_use]
    pub fn retry_class_of(err: &(dyn std::error::Error + 'static)) -> Option<RetryClass> {
        err.downcast_ref::<Self>().and_then(Self::retry_class)
    }

    pub(crate) fn copy(&self) -> Self {
        match self {
            Self::ClusterUnavailable { cause, reason } => Self::ClusterUnavailable {
                cause: *cause,
                reason: reason.clone(),
            },
            Self::ClusterWriteOutcomeUnknown { reason } => Self::ClusterWriteOutcomeUnknown {
                reason: reason.clone(),
            },
            Self::DiskFull => Self::DiskFull,
            Self::RequestRepeated => Self::RequestRepeated,
            Self::CheckOvertaken => Self::CheckOvertaken,
            e => Self::Io(std::io::Error::other(e.to_string())),
        }
    }
}

impl StorageError {
    pub(crate) fn at_start(self, data_dir: &std::path::Path) -> Self {
        use std::io::ErrorKind;

        let Self::Io(e) = self else {
            return self;
        };
        let advice = match e.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => {
                ". The disk is full: free some space and start again"
            }
            ErrorKind::ReadOnlyFilesystem => {
                ". The file system is read-only: mount it writable and start again"
            }
            ErrorKind::PermissionDenied => {
                ". The user that runs Hearth must be able to read and write it"
            }
            _ => "",
        };
        Self::Io(std::io::Error::new(
            e.kind(),
            format!("data directory '{}': {e}{advice}", data_dir.display()),
        ))
    }

    fn fmt_store_format(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedStoreFormat {
                data_dir,
                found,
                supported,
            } => write!(
                f,
                "the FORMAT file of data directory '{}' says {found:?}; this build reads \
                 store format {supported} and upgrades store format {}. Run the build that wrote it, or see \
                 docs/guides/upgrading.md",
                data_dir.display(),
                supported - 1
            ),
            Self::MissingStoreKey { key_file, sealed } => write!(
                f,
                "'{}' is missing or cut short, and '{}' cannot be read without the key in it. \
                 Nothing was changed. Put hearth.keys back from a copy of this data directory, or \
                 restore a backup into a new one. See docs/guides/disaster-recovery.md",
                key_file.display(),
                sealed.display()
            ),
            Self::MissingStoreFormat {
                data_dir,
                supported,
            } => write!(
                f,
                "data directory '{}' holds store files but no FORMAT file: a build older than \
                 4.10.0 wrote it, or the FORMAT file was lost. This build reads only store \
                 format {supported}. See docs/guides/upgrading.md",
                data_dir.display()
            ),
            Self::StoreFilesMismatch { data_dir, reason } => write!(
                f,
                "the files of data directory '{}' are not the ones the store wrote last: \
                 {reason}. Refusing to start, because deleted data could come back or \
                 acknowledged writes could be missing. See \"Missing or replaced store file\" \
                 in docs/guides/disaster-recovery.md",
                data_dir.display()
            ),
            Self::UpgradeRefused { data_dir, reason } => write!(
                f,
                "data directory '{}' was not upgraded to this build's store format, and nothing \
                 was changed: {reason}",
                data_dir.display()
            ),
            _ => Ok(()),
        }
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
            Self::RecordTooLarge { len } => write!(
                f,
                "a storage record field of {len} bytes is larger than the 4 GiB on-disk limit"
            ),
            Self::InvalidRange => write!(
                f,
                "invalid scan range: the start key is greater than the end key"
            ),
            Self::ReadOnlySnapshot => f.write_str("a write reached a read-only storage snapshot"),
            Self::DiskFull => f.write_str(
                "the volume of the data directory is almost full, so the write was refused",
            ),
            Self::ClusterUnavailable { cause, reason } => fmt_unavailable(f, *cause, reason),
            Self::ClusterWriteOutcomeUnknown { reason } => {
                write!(f, "cluster write outcome unknown: {reason}")
            }
            Self::RequestRepeated => {
                f.write_str("an earlier request with the same idempotency key has made a change")
            }
            Self::CheckOvertaken => {
                f.write_str("what a check read has changed since, so nothing was written")
            }
            Self::AfterChange(e) => write!(f, "a step after a change failed: {e}"),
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
            Self::HostKeyMismatch { keys } => {
                let keys = keys.join(", ");
                write!(
                    f,
                    "the storage keys in hearth.keys could not be decrypted with the current \
                     HEARTH_MASTER_KEY; affected keys: {keys}"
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
            Self::CorruptedKeks { keys } => {
                let keys = keys.join(", ");
                write!(
                    f,
                    "CRC corruption detected in hearth.keys; startup blocked to prevent \
                     silent loss of data; restore from backup; affected keys: {keys}"
                )
            }
            Self::TornSnapshotRestore {
                marker_path,
                snapshot_id,
                finish_error,
            } => write_torn_restore(f, marker_path, snapshot_id, finish_error.as_deref()),
            Self::UnsupportedStoreFormat { .. }
            | Self::MissingStoreFormat { .. }
            | Self::MissingStoreKey { .. }
            | Self::StoreFilesMismatch { .. }
            | Self::UpgradeRefused { .. } => self.fmt_store_format(f),
        }
    }
}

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
            Self::AfterChange(e) => Some(e),
            Self::ChecksumMismatch { .. }
            | Self::DeserializationFailed { .. }
            | Self::Corrupted { .. }
            | Self::InvalidSstFormat { .. }
            | Self::HotTierFull
            | Self::RecordTooLarge { .. }
            | Self::Crypto { .. }
            | Self::UnsupportedWalVersion { .. }
            | Self::HostKeyMismatch { .. }
            | Self::CorruptedKeks { .. }
            | Self::AlreadyLocked { .. }
            | Self::InvalidRange
            | Self::ReadOnlySnapshot
            | Self::DiskFull
            | Self::RequestRepeated
            | Self::CheckOvertaken
            | Self::ClusterUnavailable { .. }
            | Self::ClusterWriteOutcomeUnknown { .. }
            | Self::TornSnapshotRestore { .. }
            | Self::UnsupportedStoreFormat { .. }
            | Self::MissingStoreFormat { .. }
            | Self::MissingStoreKey { .. }
            | Self::StoreFilesMismatch { .. }
            | Self::UpgradeRefused { .. }
            | Self::WalMidSegmentCorruption { .. } => None,
        }
    }
}

pub(crate) fn u32_len(len: usize) -> Result<u32, StorageError> {
    u32::try_from(len).map_err(|_| StorageError::RecordTooLarge { len })
}

impl From<crate::core::HalfWritten> for StorageError {
    fn from(err: crate::core::HalfWritten) -> Self {
        Self::Io(std::io::Error::other(err))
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
    fn a_length_past_u32_is_refused_as_too_large() {
        let limit = usize::try_from(u32::MAX).expect("u32 fits usize");
        assert_eq!(u32_len(limit).expect("u32::MAX fits"), u32::MAX);
        assert_eq!(u32_len(0).expect("0 fits"), 0);
        let err = u32_len(limit + 1).expect_err("u32::MAX + 1 does not fit");
        assert!(
            matches!(err, StorageError::RecordTooLarge { len } if len == limit + 1),
            "got: {err:?}"
        );
        assert!(err.to_string().contains("4294967296 bytes"), "got: {err}");
    }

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

        let _: &dyn std::error::Error = &err;
    }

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

    #[test]
    fn a_full_or_read_only_disk_at_the_start_says_what_to_do() {
        use std::io::ErrorKind;

        for (kind, advice) in [
            (ErrorKind::StorageFull, "free some space"),
            (ErrorKind::QuotaExceeded, "free some space"),
            (ErrorKind::ReadOnlyFilesystem, "mount it writable"),
            (ErrorKind::PermissionDenied, "read and write it"),
        ] {
            let error = StorageError::Io(kind.into()).at_start(std::path::Path::new("/data/h"));
            let text = error.to_string();
            assert!(
                text.contains("'/data/h'") && text.contains(advice),
                "{text}"
            );
            assert!(matches!(error, StorageError::Io(e) if e.kind() == kind));
        }
    }

    #[test]
    fn a_caller_can_tell_what_to_do_with_a_refused_write() {
        let reason = || "x".to_string();
        let unavailable = StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::NoLeader,
            reason: reason(),
        };
        let unknown = StorageError::ClusterWriteOutcomeUnknown { reason: reason() };
        let crypto = StorageError::Crypto { reason: reason() };
        for (err, class) in [
            (unavailable, Some(RetryClass::Unavailable)),
            (unknown, Some(RetryClass::OutcomeUnknown)),
            (StorageError::DiskFull, Some(RetryClass::DiskFull)),
            (crypto, None),
        ] {
            assert_eq!(StorageError::retry_class_of(&err), class, "{err}");
        }

        let io = StorageError::Io(std::io::Error::other("the cause"));
        let source = std::error::Error::source(&io).expect("an I/O error has a source");
        assert_eq!(source.to_string(), "the cause");
    }
}
