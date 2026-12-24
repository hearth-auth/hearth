use std::path::PathBuf;

use crate::storage::encryption::KekId;
use crate::storage::error::StorageError;
use crate::storage::manifest::sst_path;
use crate::storage::sst;
use crate::storage::wal::segment;

use super::EmbeddedStorageEngine;

impl EmbeddedStorageEngine {
    #[must_use]
    pub fn holds_old_storage_keys(&self) -> bool {
        self.key_registry.holds_old_keks()
    }

    pub(super) fn an_sst_needs_an_old_key(&self) -> Result<bool, StorageError> {
        if !self.key_registry.holds_old_keks() {
            return Ok(false);
        }
        let ssts = self.ssts_and_their_keks()?;
        let (newest, _) = self.key_registry.kek_for_new_files()?;
        Ok(ssts.iter().any(|(kek_id, _)| *kek_id != newest))
    }

    pub(super) fn drop_unused_keys(&self) -> Result<(), StorageError> {
        if !self.key_registry.holds_old_keks() {
            return Ok(());
        }
        let mut in_use = self.ssts_and_their_keks()?;
        let wal = self.data_dir.join("hearth.wal");
        match segment::header_on_disk(&wal, &*self.fs)? {
            Some(header) => in_use.push((header.kek_id, wal)),
            None => return Ok(()),
        }
        in_use.extend(
            self.sealed_files()
                .raft_files_and_their_keks(&self.data_dir)?,
        );
        let keks: Vec<KekId> = in_use.iter().map(|(kek_id, _)| *kek_id).collect();
        self.key_registry.drop_old_keks_except(&keks)?;
        if !self.key_registry.holds_old_keks() {
            tracing::info!(
                "every file is under the new storage key, and the old one is gone from hearth.keys"
            );
            return Ok(());
        }
        let (newest, _) = self.key_registry.kek_for_new_files()?;
        for (_, path) in in_use.iter().filter(|(kek_id, _)| *kek_id != newest) {
            tracing::warn!(path = %path.display(), "this file still needs the old storage key");
        }
        Ok(())
    }

    fn ssts_and_their_keks(&self) -> Result<Vec<(KekId, PathBuf)>, StorageError> {
        let manifest = self.files.hold()?;
        let ssts = manifest.listing().ssts.iter();
        ssts.map(|sst| {
            let path = sst_path(&self.data_dir, sst.number);
            let (kek_id, _) = sst::read_encryption_header(&path, &*self.fs)?;
            Ok((kek_id, path))
        })
        .collect()
    }
}
