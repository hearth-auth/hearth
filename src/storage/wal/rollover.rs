use std::io::SeekFrom;
use std::path::Path;

use crate::core::LockOrRefuse;
use crate::storage::encryption::{self, counter_nonce, DataEncryptionKey};
use crate::storage::error::{u32_len, StorageError};
use crate::storage::fs::{Fs, FsFile};

use super::segment::{self, NewSegment};
use super::{scan_records_from, Ordering, Shortening, Wal, V1_RECORD_START};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WalMark {
    segment_first: u64,
    record: u64,
    offset: u64,
}

struct Tail {
    segment: NewSegment,
    records: u64,
    len: u64,
}

impl Tail {
    fn sealed(
        &mut self,
        first: u64,
        region: &[u8],
        old_dek: &DataEncryptionKey,
    ) -> Result<Vec<u8>, StorageError> {
        let mut out = Vec::with_capacity(region.len());
        let scan = scan_records_from(first, region, old_dek, 0, &mut |_, plaintext, _| {
            let nonce = counter_nonce(self.records);
            let aad = self.records.to_le_bytes();
            let sealed = encryption::encrypt_section(plaintext, &self.segment.dek, &nonce, &aad)?;
            out.extend_from_slice(&u32_len(sealed.len())?.to_le_bytes());
            out.extend_from_slice(&sealed);
            out.extend_from_slice(&crc32fast::hash(&sealed).to_le_bytes());
            self.records += 1;
            Ok(())
        })?;
        if scan.valid_len != region.len() {
            return Err(StorageError::Io(std::io::Error::other(
                "the end of the log changed while it was copied",
            )));
        }
        self.len += out.len() as u64;
        Ok(out)
    }
}

impl Wal {
    pub(crate) fn mark(&self) -> Result<WalMark, StorageError> {
        let mut file = self.file.lock_or_refuse()?;
        let offset = file.seek(SeekFrom::End(0))?;
        let rot = self.lock_rotation()?;
        Ok(WalMark {
            segment_first: rot.first,
            record: rot.record_counter,
            offset,
        })
    }

    pub(crate) fn drop_records_before(
        &self,
        mark: WalMark,
        fs: &dyn Fs,
        turn: &mut Shortening,
    ) -> Result<(), StorageError> {
        turn.failed = true;
        self.swap_log(mark, fs)?;
        turn.failed = false;
        Ok(())
    }

    fn swap_log(&self, mark: WalMark, fs: &dyn Fs) -> Result<(), StorageError> {
        let now = self.mark()?;
        if now.segment_first != mark.segment_first {
            return Ok(());
        }
        let first = mark.segment_first + mark.record;
        let old_dek = self.lock_rotation()?.dek.clone_key();
        let mut tail = Tail {
            segment: NewSegment::generate(&self.kek)?,
            records: 0,
            len: V1_RECORD_START as u64,
        };
        let listed = self.manifest.as_deref();

        let copied = self.bytes_between(fs, mark.offset, now.offset)?;
        let staging = self.path.with_extension("wal-next");
        let mut next = fs.create(&staging)?;
        next.write_all(&tail.segment.header_bytes())?;
        next.write_all(&tail.sealed(mark.record, &copied, &old_dek)?)?;
        next.sync_all()?;
        segment::announce(listed, &tail.segment, first)?;

        {
            // INVARIANT: the caller holds `shortening`, which a rotation by size takes too, so no
            // other segment is announced or put in place meanwhile.
            let mut file = self.file.lock_or_refuse()?;
            let copied = self.refuse_if_fenced().and_then(|()| {
                let end = file.seek(SeekFrom::End(0))?;
                let rest = self.bytes_between(fs, now.offset, end)?;
                if !rest.is_empty() {
                    next.write_all(&tail.sealed(now.record, &rest, &old_dek)?)?;
                    next.sync_data()?;
                }
                Ok(())
            });
            drop(next);
            if let Err(error) = copied {
                segment::withdraw(listed)?;
                return Err(error);
            }
            match self.put_in_place(&staging, fs) {
                Ok(opened) => *file = opened,
                Err(e) => {
                    self.engage_fence("rotation_write_fault");
                    return Err(e);
                }
            }
            let mut rot = self.lock_rotation()?;
            rot.dek = tail.segment.dek.clone_key();
            rot.first = first;
            rot.record_counter = tail.records;
            self.segment_len.store(tail.len, Ordering::Relaxed);
        }
        if let Err(e) = segment::settle(listed, &tail.segment, first) {
            self.engage_fence("rotation_write_fault");
            return Err(e);
        }
        Ok(())
    }

    fn put_in_place(&self, staging: &Path, fs: &dyn Fs) -> Result<Box<dyn FsFile>, StorageError> {
        fs.rename(staging, &self.path)?;
        segment::sync_parent(&self.path, fs)?;
        let mut opened = fs.open_append(&self.path)?;
        opened.seek(SeekFrom::End(0))?;
        Ok(opened)
    }

    fn bytes_between(&self, fs: &dyn Fs, from: u64, to: u64) -> Result<Vec<u8>, StorageError> {
        let mut bytes = Vec::new();
        if to > from {
            let mut log = fs.open_read(&self.path)?;
            log.seek(SeekFrom::Start(from))?;
            log.read_to_end(&mut bytes)?;
            bytes.truncate(usize::try_from(to - from).unwrap_or(usize::MAX));
        }
        Ok(bytes)
    }
}
