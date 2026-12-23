use std::fs::{File, OpenOptions};
use std::path::Path;

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use tracing::{info, warn};

use crate::cluster::log_seal::{db_err, LogSeal};
use crate::storage::{SealedFiles, StorageError};

pub(super) const LOG_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("raft_log");
pub(super) const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("raft_meta");
const DATA_KEY_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("raft_data_keys");

const KEY_LOG_FORMAT: &str = "log_format";
const SEALED_LOG: &[u8] = &[1];

pub(super) struct LogFile {
    pub(super) db: Database,
    pub(super) seal: LogSeal,
}

pub(super) fn open(path: &Path, files: &SealedFiles) -> Result<LogFile, StorageError> {
    let mut log = open_file(path, files)?;
    if !log.seal.reads_clear_rows {
        crate::metrics::metrics().raft_log_unencrypted.set(0);
        return Ok(log);
    }
    let copy = path.with_extension("db.sealing");
    match sealed_copy(&log, &copy, files).and_then(|sealed| {
        files.fs().rename(&copy, path)?;
        Ok(sealed)
    }) {
        Ok(sealed) => {
            files
                .fs()
                .sync_dir(path.parent().unwrap_or_else(|| Path::new(".")))?;
            log = sealed;
            crate::metrics::metrics().raft_log_unencrypted.set(0);
            info!(path = %path.display(), "raft.db was written again with its log entries encrypted");
        }
        Err(error) => {
            let _ = files.fs().remove_file(&copy);
            crate::metrics::metrics().raft_log_unencrypted.set(1);
            warn!(
                path = %path.display(),
                %error,
                "raft.db still holds log entries that an earlier version wrote unencrypted: the \
                 encrypted copy could not be written. New entries are encrypted, and the next \
                 start tries again. The copy needs as much free disk space as raft.db has"
            );
        }
    }
    Ok(log)
}

fn private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn open_file(path: &Path, files: &SealedFiles) -> Result<LogFile, StorageError> {
    let db = Database::builder()
        .create_file(private_file(path)?)
        .map_err(db_err)?;
    let txn = db.begin_write().map_err(db_err)?;
    let seal = {
        let log = txn.open_table(LOG_TABLE).map_err(db_err)?;
        let mut meta = txn.open_table(META_TABLE).map_err(db_err)?;
        let mut keys = txn.open_table(DATA_KEY_TABLE).map_err(db_err)?;
        let format = meta
            .get(KEY_LOG_FORMAT)
            .map_err(db_err)?
            .map(|format| format.value().to_vec());
        let mut seal = LogSeal::start(files, &mut keys)?;
        match format.as_deref() {
            Some(SEALED_LOG) => {}
            Some(_) => {
                return Err(StorageError::DeserializationFailed {
                    reason: "raft.db was written by a newer version of Hearth".to_string(),
                });
            }
            None if log.is_empty().map_err(db_err)? && meta.is_empty().map_err(db_err)? => {
                meta.insert(KEY_LOG_FORMAT, SEALED_LOG).map_err(db_err)?;
            }
            None => seal.reads_clear_rows = true,
        }
        seal.drop_unused_keys(&log, &mut keys)?;
        seal
    };
    txn.commit().map_err(db_err)?;
    Ok(LogFile { db, seal })
}

fn sealed_copy(from: &LogFile, path: &Path, files: &SealedFiles) -> Result<LogFile, StorageError> {
    if path.exists() {
        files.fs().remove_file(path)?;
    }
    let mut to = open_file(path, files)?;
    let read = from.db.begin_read().map_err(db_err)?;
    let write = to.db.begin_write().map_err(db_err)?;
    {
        let mut log = write.open_table(LOG_TABLE).map_err(db_err)?;
        let old_log = read.open_table(LOG_TABLE).map_err(db_err)?;
        for row in old_log.iter().map_err(db_err)? {
            let (index, row) = row.map_err(db_err)?;
            let index = index.value();
            let sealed = to.seal.seal(index, from.seal.open(index, row.value())?)?;
            log.insert(index, sealed.as_slice()).map_err(db_err)?;
        }
        let mut meta = write.open_table(META_TABLE).map_err(db_err)?;
        let old_meta = read.open_table(META_TABLE).map_err(db_err)?;
        for row in old_meta.iter().map_err(db_err)? {
            let (key, value) = row.map_err(db_err)?;
            meta.insert(key.value(), value.value()).map_err(db_err)?;
        }
    }
    write.commit().map_err(db_err)?;
    Ok(to)
}

#[cfg(test)]
#[path = "log_file_tests.rs"]
mod tests;
