use crate::core::LockOrRefuse;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use crate::storage::encryption::{
    self, counter_nonce, DataEncryptionKey, EncryptionHeader, KekId, KeyEncryptionKey,
};
use crate::storage::error::{u32_len, StorageError};
use crate::storage::fs::Fs;
use crate::storage::key_registry::KeyRegistry;
use crate::storage::manifest::{FileId, Manifest, Segment};
use crate::storage::migrations::{WAL_MAGIC, WAL_VERSION_CURRENT, WAL_VERSION_HEADER_SIZE};

use super::{scan_records, V1_RECORD_START};

pub(super) struct NewSegment {
    pub(super) dek: DataEncryptionKey,
    header: EncryptionHeader,
}

pub(crate) trait SegmentKeys {
    fn for_new(&self) -> Result<(KekId, KeyEncryptionKey), StorageError>;

    fn of(&self, kek_id: &KekId) -> Option<KeyEncryptionKey>;
}

impl SegmentKeys for KeyRegistry {
    fn for_new(&self) -> Result<(KekId, KeyEncryptionKey), StorageError> {
        self.kek_for_new_files()
    }

    fn of(&self, kek_id: &KekId) -> Option<KeyEncryptionKey> {
        self.kek_of(kek_id)
    }
}

impl SegmentKeys for (KekId, KeyEncryptionKey) {
    fn for_new(&self) -> Result<(KekId, KeyEncryptionKey), StorageError> {
        Ok((self.0, self.1.clone_key()))
    }

    fn of(&self, _: &KekId) -> Option<KeyEncryptionKey> {
        Some(self.1.clone_key())
    }
}

impl NewSegment {
    pub(super) fn generate(
        (kek_id, kek): &(KekId, KeyEncryptionKey),
    ) -> Result<Self, StorageError> {
        let dek = encryption::generate_dek()?;
        let header = encryption::wrap_dek(&dek, kek, *kek_id)?;
        Ok(Self { dek, header })
    }

    pub(super) fn read(data: &[u8], keys: &dyn SegmentKeys) -> Result<Self, StorageError> {
        if data.len() < WAL_VERSION_HEADER_SIZE {
            return Err(StorageError::Crypto {
                reason: "WAL version header is truncated".to_string(),
            });
        }
        let version = u16::from_le_bytes([data[4], data[5]]);
        if version > WAL_VERSION_CURRENT {
            return Err(StorageError::UnsupportedWalVersion { found: version });
        }
        let header = encryption_header(data).ok_or_else(|| StorageError::Crypto {
            reason: format!("WAL file too small for headers: {} bytes", data.len()),
        })?;
        let kek = keys
            .of(&header.kek_id)
            .ok_or_else(|| StorageError::Crypto {
                reason: format!(
                    "hearth.keys does not hold the storage key {} of hearth.wal",
                    uuid::Uuid::from_bytes(header.kek_id)
                ),
            })?;
        let dek = encryption::unwrap_dek(&header, &kek)?;
        Ok(Self { dek, header })
    }

    pub(super) fn header_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(V1_RECORD_START);
        bytes.extend_from_slice(&WAL_MAGIC);
        bytes.extend_from_slice(&WAL_VERSION_CURRENT.to_le_bytes());
        bytes.extend_from_slice(&self.header.to_bytes());
        bytes
    }
}

fn encryption_header(data: &[u8]) -> Option<EncryptionHeader> {
    let bytes = data.get(WAL_VERSION_HEADER_SIZE..V1_RECORD_START)?;
    Some(EncryptionHeader::from_bytes(bytes.try_into().ok()?))
}

pub(crate) fn id_on_disk(path: &Path, fs: &dyn Fs) -> Result<Option<FileId>, StorageError> {
    Ok(header_on_disk(path, fs)?.map(|header| FileId::of(&header)))
}

pub(crate) fn header_on_disk(
    path: &Path,
    fs: &dyn Fs,
) -> Result<Option<EncryptionHeader>, StorageError> {
    let head = match fs.read_prefix(path, V1_RECORD_START) {
        Ok(head) => head,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StorageError::Io(e)),
    };
    Ok(encryption_header(&head).filter(|_| head.starts_with(&WAL_MAGIC)))
}

fn lock(manifest: &Mutex<Manifest>) -> Result<MutexGuard<'_, Manifest>, StorageError> {
    manifest.lock_or_refuse().map_err(StorageError::from)
}

pub(super) fn first_record(
    path: &Path,
    fs: &dyn Fs,
    manifest: Option<&Mutex<Manifest>>,
) -> Result<u64, StorageError> {
    let Some(manifest) = manifest else {
        return Ok(0);
    };
    let manifest = lock(manifest)?;
    let listing = manifest.listing();
    match id_on_disk(path, fs)? {
        Some(id) => [listing.wal, listing.next_wal]
            .into_iter()
            .flatten()
            .find(|segment| segment.id == id)
            .map(|segment| segment.first)
            .ok_or_else(|| {
                manifest.mismatch(
                    "hearth.wal is another write-ahead log than the one in MANIFEST".to_string(),
                )
            }),
        None if listing.wal.is_none() || listing.next_wal.is_some() => Ok(listing
            .next_wal
            .map_or(listing.flushed, |segment| segment.first)),
        None => Err(manifest
            .mismatch("hearth.wal is missing, or its start is cut off or damaged".to_string())),
    }
}

pub(super) fn announce(
    manifest: Option<&Mutex<Manifest>>,
    segment: &NewSegment,
    first: u64,
) -> Result<(), StorageError> {
    let Some(manifest) = manifest else {
        return Ok(());
    };
    let mut manifest = lock(manifest)?;
    let mut next = manifest.listing().clone();
    next.next_wal = Some(Segment {
        id: FileId::of(&segment.header),
        first,
    });
    manifest.commit(next)
}

pub(super) fn withdraw(manifest: Option<&Mutex<Manifest>>) -> Result<(), StorageError> {
    let Some(manifest) = manifest else {
        return Ok(());
    };
    let mut manifest = lock(manifest)?;
    let mut next = manifest.listing().clone();
    next.next_wal = None;
    manifest.commit(next)
}

pub(super) fn settle(
    manifest: Option<&Mutex<Manifest>>,
    segment: &NewSegment,
    first: u64,
) -> Result<(), StorageError> {
    let Some(manifest) = manifest else {
        return Ok(());
    };
    let mut manifest = lock(manifest)?;
    let mut next = manifest.listing().clone();
    next.next_wal = None;
    next.wal = Some(Segment {
        id: FileId::of(&segment.header),
        first,
    });
    if next == *manifest.listing() {
        return Ok(());
    }
    manifest.commit(next)
}

pub(super) fn flushed_records(
    manifest: Option<&Mutex<Manifest>>,
    first: u64,
    count: u64,
) -> Result<u64, StorageError> {
    let Some(manifest) = manifest else {
        return Ok(0);
    };
    let flushed = lock(manifest)?.listing().flushed;
    Ok(flushed.saturating_sub(first).min(count))
}

pub(super) fn first_after_restart(
    manifest: Option<&Mutex<Manifest>>,
    first: u64,
    count: u64,
) -> Result<u64, StorageError> {
    let Some(manifest) = manifest else {
        return Ok(first);
    };
    // INVARIANT: a flush can cover records that never reached the file. The next
    // record gets the number `first + count`, and a replay skips every number
    // below `flushed`, so `first + count` must not be below `flushed`.
    let flushed = lock(manifest)?.listing().flushed;
    Ok(first.max(flushed.saturating_sub(count)))
}

pub(super) fn sync_parent(path: &Path, fs: &dyn Fs) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        fs.sync_dir(parent)?;
    }
    Ok(())
}

pub(super) fn rebuild(
    path: &Path,
    fs: &dyn Fs,
    segment: &NewSegment,
    records: &[u8],
    old_dek: &DataEncryptionKey,
) -> Result<(), StorageError> {
    let staging = path.with_extension("wal-recovering");
    write_again(&staging, fs, segment, records, old_dek, 0)?;
    fs.rename(&staging, path)?;
    sync_parent(path, fs)
}

pub(super) struct KeptRecords<'a> {
    pub(super) records: &'a [u8],
    pub(super) old_dek: &'a DataEncryptionKey,
    pub(super) flushed: u64,
    pub(super) first: u64,
}

pub(super) fn rebuild_if_possible(
    path: &Path,
    fs: &dyn Fs,
    manifest: Option<&Mutex<Manifest>>,
    segment: &NewSegment,
    kept: &KeptRecords<'_>,
) -> Result<bool, StorageError> {
    let staging = path.with_extension("wal-recovering");
    let staged = write_again(
        &staging,
        fs,
        segment,
        kept.records,
        kept.old_dek,
        kept.flushed,
    )
    .and_then(|()| announce(manifest, segment, kept.first));
    if let Err(error) = staged {
        tracing::warn!(
            %error,
            "hearth.wal could not be written again under a new key and stays under the old one \
             until the log is rotated"
        );
        let _ = fs.remove_file(&staging);
        return Ok(false);
    }
    fs.rename(&staging, path)?;
    sync_parent(path, fs)?;
    Ok(true)
}

fn write_again(
    staging: &Path,
    fs: &dyn Fs,
    segment: &NewSegment,
    records: &[u8],
    old_dek: &DataEncryptionKey,
    flushed: u64,
) -> Result<(), StorageError> {
    const WRITE_BYTES: usize = 1024 * 1024;

    let mut staged = fs.create(staging)?;
    let mut buf = segment.header_bytes();
    scan_records(records, old_dek, flushed, &mut |old_num, plaintext, _| {
        let record_num = old_num - flushed;
        let nonce = counter_nonce(record_num);
        let aad = record_num.to_le_bytes();
        let ciphertext = encryption::encrypt_section(plaintext, &segment.dek, &nonce, &aad)?;
        buf.extend_from_slice(&u32_len(ciphertext.len())?.to_le_bytes());
        buf.extend_from_slice(&ciphertext);
        buf.extend_from_slice(&crc32fast::hash(&ciphertext).to_le_bytes());
        if buf.len() >= WRITE_BYTES {
            staged.write_all(&buf)?;
            buf.clear();
        }
        Ok(())
    })?;
    staged.write_all(&buf)?;
    staged.sync_all()?;
    Ok(())
}
