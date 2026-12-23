use std::io;
use std::path::{Path, PathBuf};

use crate::storage::error::StorageError;
use crate::storage::format;
use crate::storage::fs::RealFs;

use super::{open, EmbeddedStorageEngine, StorageConfig, SNAPSHOT_RESTORE_MARKER};

const COPY_DIR: &str = "upgrade-check";

const NOT_COPIED: [&str; 2] = ["LOCK", "raft.db"];

struct Copy(PathBuf);

impl Drop for Copy {
    fn drop(&mut self) {
        if let Err(e) = remove(&self.0) {
            tracing::warn!(path = %self.0.display(), error = %e, "could not remove this copy");
        }
    }
}

fn remove(dir: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

impl Copy {
    fn of(data_dir: &Path) -> io::Result<Self> {
        let copy = Self(data_dir.join(COPY_DIR));
        std::fs::create_dir(&copy.0)?;
        for entry in std::fs::read_dir(data_dir)? {
            let entry = entry?;
            let (from, to) = (entry.path(), copy.0.join(entry.file_name()));
            if from.extension().is_some_and(|ext| ext == "sst") {
                // INVARIANT: an SST file is written once, under another name, and never changed
                // after its rename. The engine that opens the copy only adds and unlinks names.
                std::fs::hard_link(&from, &to)
                    .or_else(|_| std::fs::copy(&from, &to).map(|_| ()))?;
            } else if entry.file_type()?.is_file() && !NOT_COPIED.iter().any(|n| from.ends_with(n))
            {
                std::fs::copy(&from, &to)?;
            }
        }
        Ok(copy)
    }
}

impl EmbeddedStorageEngine {
    pub fn look_before_upgrade<T>(
        config: &StorageConfig,
        look: impl FnOnce(&Self) -> T,
    ) -> Result<Option<T>, StorageError> {
        let data_dir = &config.data_dir;
        let upgrades =
            format::is_previous(data_dir) && !data_dir.join(SNAPSHOT_RESTORE_MARKER).exists();
        let left_behind = data_dir.join(COPY_DIR);
        if !upgrades && !left_behind.exists() {
            return Ok(None);
        }
        let _locked = open::lock_data_dir(data_dir, &RealFs)?;
        remove(&left_behind)?;
        if !upgrades {
            return Ok(None);
        }
        // INVARIANT: declared before the engine, so that the copy is removed after it closes.
        let copy = Copy::of(data_dir).map_err(|e| {
            StorageError::Io(io::Error::new(
                e.kind(),
                format!(
                    "could not make a copy of '{}' to check the store before \
                     its upgrade: {e}. Nothing was changed. The copy needs free space of the size \
                     of hearth.wal on that volume",
                    data_dir.display()
                ),
            ))
        })?;
        let mut config = config.clone();
        config.data_dir.clone_from(&copy.0);
        let engine = Self::open(config)?;
        Ok(Some(look(&engine)))
    }
}
