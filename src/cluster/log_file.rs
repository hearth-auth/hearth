use std::fs::{File, OpenOptions};
use std::path::Path;

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use tracing::{info, warn};

use crate::cluster::log_seal::{db_err, wrapped_key, LogSeal};
use crate::storage::{SealedFiles, StorageError};

pub(super) const LOG_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("raft_log");
pub(super) const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("raft_meta");
pub(super) const DATA_KEY_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("raft_data_keys");

const KEY_LOG_FORMAT: &str = "log_format";
const SEALED_LOG: &[u8] = &[1];

pub(super) struct LogFile {
    pub(super) db: Database,
    pub(super) seal: LogSeal,
}

pub(super) fn open(path: &Path, files: &SealedFiles) -> Result<LogFile, StorageError> {
    let log = open_sealed(path, files)?;
    match move_to_the_new_key(&log.db, files) {
        Ok(()) => files.raft_log_is_under_the_new_key(),
        Err(error) => warn!(
            path = %path.display(),
            %error,
            "raft.db still needs the old storage key; the next start tries again"
        ),
    }
    Ok(log)
}

fn move_to_the_new_key(db: &Database, files: &SealedFiles) -> Result<(), StorageError> {
    let read = db.begin_read().map_err(db_err)?;
    let Some(table) = existing(read.open_table(DATA_KEY_TABLE))? else {
        return Ok(());
    };
    let mut moved = Vec::new();
    for row in table.iter().map_err(db_err)? {
        let (number, wrapped) = row.map_err(db_err)?;
        let wrapped = wrapped_key(number.value(), wrapped.value())?;
        if let Some(wrapped) = files.wrapped_by_the_new_key(&wrapped)? {
            moved.push((number.value(), wrapped));
        }
    }
    if moved.is_empty() {
        return Ok(());
    }
    let write = db.begin_write().map_err(db_err)?;
    {
        let mut table = write.open_table(DATA_KEY_TABLE).map_err(db_err)?;
        for (number, wrapped) in &moved {
            table.insert(number, wrapped.as_slice()).map_err(db_err)?;
        }
    }
    write.commit().map_err(db_err)
}

fn open_sealed(path: &Path, files: &SealedFiles) -> Result<LogFile, StorageError> {
    if !path.try_exists()? {
        create(path, files)?;
    }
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

fn create(path: &Path, files: &SealedFiles) -> Result<(), StorageError> {
    let unfinished = path.with_extension("db.new");
    if unfinished.try_exists()? {
        files.fs().remove_file(&unfinished)?;
    }
    drop(open_file(&unfinished, files)?);
    files.fs().rename(&unfinished, path)?;
    files
        .fs()
        .sync_dir(path.parent().unwrap_or_else(|| Path::new(".")))?;
    Ok(())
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
    let read = db.begin_read().map_err(db_err)?;
    let Some(meta) = existing(read.open_table(META_TABLE))? else {
        return new_log(db, files);
    };
    let log = existing(read.open_table(LOG_TABLE))?;
    let keys = existing(read.open_table(DATA_KEY_TABLE))?;
    let format = meta.get(KEY_LOG_FORMAT).map_err(db_err)?;
    let clear = match format.as_ref().map(redb::AccessGuard::value) {
        Some(SEALED_LOG) => false,
        Some(_) => {
            return Err(StorageError::DeserializationFailed {
                reason: "raft.db was written by a newer version of Hearth".to_string(),
            });
        }
        None => true,
    };
    let empty_log = log.map_or(Ok(true), |log| log.is_empty()).map_err(db_err)?;
    if clear && empty_log && meta.is_empty().map_err(db_err)? {
        return new_log(db, files);
    }
    let seal = LogSeal::load(files, keys.as_ref(), clear)?;
    Ok(LogFile { db, seal })
}

fn existing<T>(table: Result<T, redb::TableError>) -> Result<Option<T>, StorageError> {
    match table {
        Ok(table) => Ok(Some(table)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(db_err(e)),
    }
}

fn new_log(db: Database, files: &SealedFiles) -> Result<LogFile, StorageError> {
    let txn = db.begin_write().map_err(db_err)?;
    txn.open_table(LOG_TABLE).map_err(db_err)?;
    txn.open_table(META_TABLE)
        .map_err(db_err)?
        .insert(KEY_LOG_FORMAT, SEALED_LOG)
        .map_err(db_err)?;
    txn.commit().map_err(db_err)?;
    let seal = LogSeal::load(files, None::<&redb::ReadOnlyTable<u64, &[u8]>>, false)?;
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
        let mut keys = write.open_table(DATA_KEY_TABLE).map_err(db_err)?;
        to.seal.begin(&log, &mut keys)?;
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
