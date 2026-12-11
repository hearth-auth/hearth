use crate::storage::error::StorageError;

pub(crate) const WAL_MAGIC: [u8; 4] = *b"HWAL";

pub(crate) const WAL_VERSION_CURRENT: u16 = 1;

pub const WAL_VERSION_HEADER_SIZE: usize = 6;

pub(crate) struct WalMigration {
    pub from: u16,
    pub to: u16,
    pub apply: fn(&[u8]) -> Vec<u8>,
}

pub(crate) static MIGRATIONS: &[WalMigration] = &[WalMigration {
    from: 0,
    to: 1,
    apply: migrate_v0_to_v1,
}];

pub(crate) fn apply_migrations(
    content: &[u8],
    from_version: u16,
    target_version: u16,
) -> Result<Vec<u8>, StorageError> {
    apply_chain(MIGRATIONS, content, from_version, target_version)
}

fn apply_chain(
    migrations: &[WalMigration],
    content: &[u8],
    from_version: u16,
    target_version: u16,
) -> Result<Vec<u8>, StorageError> {
    let mut data = content.to_vec();
    let mut ver = from_version;
    for m in migrations {
        if m.from < from_version || m.from >= target_version {
            continue;
        }
        if m.from != ver {
            return Err(StorageError::DeserializationFailed {
                reason: format!("no WAL migration step available from v{ver}"),
            });
        }
        data = (m.apply)(&data);
        ver = m.to;
    }
    if ver != target_version {
        return Err(StorageError::DeserializationFailed {
            reason: format!(
                "WAL migration incomplete: reached v{ver} but target is v{target_version}"
            ),
        });
    }
    Ok(data)
}

fn migrate_v0_to_v1(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(WAL_VERSION_HEADER_SIZE + content.len());
    out.extend_from_slice(&WAL_MAGIC);
    out.extend_from_slice(&WAL_VERSION_CURRENT.to_le_bytes());
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrate_v0_to_v1_prepends_header() {
        let content = b"fake-enc-header-and-records";
        let result = migrate_v0_to_v1(content);
        assert_eq!(&result[..4], b"HWAL");
        assert_eq!(u16::from_le_bytes([result[4], result[5]]), 1);
        assert_eq!(&result[6..], content.as_ref());
    }

    #[test]
    fn apply_migrations_v0_to_v1() {
        let content = b"v0-content";
        let result = apply_migrations(content, 0, 1).expect("migration");
        assert!(result.starts_with(b"HWAL"));
        assert_eq!(&result[6..], content.as_ref());
    }

    #[test]
    fn apply_migrations_noop_when_already_at_target() {
        let content = b"already-v1";
        let result = apply_migrations(content, 1, 1).expect("noop migration");
        assert_eq!(result, content.as_ref());
    }

    #[test]
    fn apply_migrations_errors_when_target_beyond_table() {
        let content = b"v0-content";
        let err = apply_migrations(content, 0, 2).expect_err("target beyond table must fail");
        match err {
            StorageError::DeserializationFailed { reason } => {
                assert!(
                    reason.contains("reached v1") && reason.contains("target is v2"),
                    "reason should name reached/target versions, got: {reason}"
                );
            }
            other => panic!("expected DeserializationFailed, got {other:?}"),
        }
    }

    #[test]
    fn apply_chain_errors_on_gap_in_migration_table() {
        static GAPPED: &[WalMigration] = &[WalMigration {
            from: 1,
            to: 2,
            apply: migrate_v0_to_v1,
        }];
        let content = b"v0-content";
        let err = apply_chain(GAPPED, content, 0, 2).expect_err("gap in migration chain must fail");
        match err {
            StorageError::DeserializationFailed { reason } => {
                assert!(
                    reason.contains("no WAL migration step available from v0"),
                    "reason should name the missing step, got: {reason}"
                );
            }
            other => panic!("expected DeserializationFailed, got {other:?}"),
        }
    }
}
