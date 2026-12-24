use std::path::Path;

use crate::storage::encryption::{
    self, block_nonce, DataEncryptionKey, EncryptionHeader, SST_FOOTER_BLOCK_INDEX,
};
use crate::storage::error::{u32_len, StorageError};
#[cfg(test)]
use crate::storage::fs::RealFs;
use crate::storage::fs::{Fs, FsFile};
use crate::storage::memtable::{CompositeKey, MemtableValue};

use super::{
    bloom_hashes, staging_path_for, write_footer_key, BlockHandle, BloomFilter, SstMetadata,
    BASE_HEADER_SIZE, BLOCK_TARGET_BYTES, INDEX_PARTITION_TARGET_BYTES, SST_MAGIC_V4,
    SYNC_EVERY_BYTES, TOTAL_HEADER_SIZE, WRITE_CHUNK_BYTES,
};
#[cfg(test)]
use super::{BlockIndexEntry, SST_MAGIC_V3, TRAILER_SIZE};

pub(crate) struct SstWriter;

impl SstWriter {
    #[cfg(test)]
    pub(crate) fn write_sst(
        path: &Path,
        entries: &[(CompositeKey, MemtableValue)],
        sst_number: u64,
        dek: &DataEncryptionKey,
        enc_header: &EncryptionHeader,
    ) -> Result<SstMetadata, StorageError> {
        Self::write_sst_with_fs(
            path,
            |sink| {
                for (k, v) in entries {
                    sink(k, v)?;
                }
                Ok(())
            },
            &RealFs,
            sst_number,
            dek,
            enc_header,
        )
    }

    pub(crate) fn write_sst_with_fs<Feed>(
        path: &Path,
        feed: Feed,
        fs: &dyn Fs,
        sst_number: u64,
        dek: &DataEncryptionKey,
        enc_header: &EncryptionHeader,
    ) -> Result<SstMetadata, StorageError>
    where
        Feed: FnOnce(
            &mut dyn FnMut(&CompositeKey, &MemtableValue) -> Result<(), StorageError>,
        ) -> Result<(), StorageError>,
    {
        let staging_path = staging_path_for(path);
        let metadata = removing_failed_output(fs, &staging_path, || {
            let mut file = fs.create(&staging_path)?;
            let mut body = V4BodyWriter::start(&mut *file, enc_header, sst_number, dek)?;
            feed(&mut |key, value| body.push(key, value))?;
            let metadata = body.finish()?;
            file.sync_all()?;
            drop(file);
            fs.rename(&staging_path, path)?;
            Ok(metadata)
        })?;
        if let Some(parent) = path.parent() {
            fs.sync_dir(parent)?;
        }

        Ok(metadata)
    }

    pub(super) fn serialize_entry(
        buf: &mut Vec<u8>,
        key: &CompositeKey,
        value: &MemtableValue,
    ) -> Result<(), StorageError> {
        match value {
            MemtableValue::Data(_) => buf.push(0x00),
            MemtableValue::Tombstone => buf.push(0x01),
        }

        buf.extend_from_slice(key.realm_id().as_uuid().as_bytes());

        let key_len = u32_len(key.key().len())?;
        buf.extend_from_slice(&key_len.to_le_bytes());
        buf.extend_from_slice(key.key());

        match value {
            MemtableValue::Data(v) => {
                let val_len = u32_len(v.len())?;
                buf.extend_from_slice(&val_len.to_le_bytes());
                buf.extend_from_slice(v);
            }
            MemtableValue::Tombstone => {
                buf.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        Ok(())
    }

    pub(crate) fn write_sst_streaming_with_fs<I>(
        path: &Path,
        entries: I,
        drop_tombstones: bool,
        fs: &dyn Fs,
        sst_number: u64,
        dek: &DataEncryptionKey,
        enc_header: &EncryptionHeader,
    ) -> Result<SstMetadata, StorageError>
    where
        I: IntoIterator<Item = Result<(CompositeKey, MemtableValue), StorageError>>,
    {
        removing_failed_output(fs, path, || {
            let mut file = fs.create(path)?;
            let mut body = V4BodyWriter::start(&mut *file, enc_header, sst_number, dek)?;
            for item in entries {
                let (key, value) = item?;
                if drop_tombstones && matches!(value, MemtableValue::Tombstone) {
                    continue;
                }
                body.push(&key, &value)?;
            }
            let metadata = body.finish()?;
            file.sync_all()?;
            if let Some(parent) = path.parent() {
                fs.sync_dir(parent)?;
            }
            Ok(metadata)
        })
    }
}

pub(crate) fn remove_failed_output(fs: &dyn Fs, output: &Path) {
    match fs.remove_file(output) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => tracing::warn!(
            path = %output.display(),
            error = %e,
            "failed to remove the partial output of a failed SST write"
        ),
        _ => {}
    }
}

fn removing_failed_output<T>(
    fs: &dyn Fs,
    output: &Path,
    write: impl FnOnce() -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    let result = write();
    if result.is_err() {
        remove_failed_output(fs, output);
    }
    result
}

struct V4BodyWriter<'a> {
    file: &'a mut dyn FsFile,
    sst_number: u64,
    dek: &'a DataEncryptionKey,
    file_offset: u64,
    pending: Vec<u8>,
    unsynced: usize,
    next_ordinal: u32,
    block: Vec<u8>,
    block_first_key: Option<CompositeKey>,
    partition_index: Vec<u8>,
    partition_first_key: Option<CompositeKey>,
    partition_hashes: Vec<(u64, u64)>,
    partitions: Vec<u8>,
    partition_count: u32,
    min_key: Option<CompositeKey>,
    max_key: Option<CompositeKey>,
    written: u64,
}

impl<'a> V4BodyWriter<'a> {
    fn start(
        file: &'a mut dyn FsFile,
        enc_header: &EncryptionHeader,
        sst_number: u64,
        dek: &'a DataEncryptionKey,
    ) -> Result<Self, StorageError> {
        file.write_all(&[0u8; BASE_HEADER_SIZE])?;
        file.write_all(&enc_header.to_bytes())?;
        Ok(Self {
            file,
            sst_number,
            dek,
            file_offset: TOTAL_HEADER_SIZE as u64,
            pending: Vec::with_capacity(WRITE_CHUNK_BYTES),
            unsynced: 0,
            next_ordinal: 0,
            block: Vec::new(),
            block_first_key: None,
            partition_index: Vec::new(),
            partition_first_key: None,
            partition_hashes: Vec::new(),
            partitions: Vec::new(),
            partition_count: 0,
            min_key: None,
            max_key: None,
            written: 0,
        })
    }

    fn push(&mut self, key: &CompositeKey, value: &MemtableValue) -> Result<(), StorageError> {
        self.partition_hashes
            .push(bloom_hashes(key.realm_id(), key.key()));
        if self.block_first_key.is_none() {
            self.block_first_key = Some(key.clone());
        }
        if self.partition_first_key.is_none() {
            self.partition_first_key = Some(key.clone());
        }
        if self.min_key.is_none() {
            self.min_key = Some(key.clone());
        }
        self.max_key = Some(key.clone());
        SstWriter::serialize_entry(&mut self.block, key, value)?;
        self.written = self.written.saturating_add(1);
        if self.block.len() >= BLOCK_TARGET_BYTES {
            self.seal_data_block()?;
        }
        Ok(())
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<BlockHandle, StorageError> {
        let ordinal = self.next_ordinal;
        if ordinal == SST_FOOTER_BLOCK_INDEX {
            return Err(StorageError::InvalidSstFormat {
                reason: "v4 writer: too many blocks for one file".to_string(),
            });
        }
        let too_large = || StorageError::InvalidSstFormat {
            reason: "v4 writer: block larger than 4 GiB".to_string(),
        };
        let nonce = block_nonce(self.sst_number, ordinal);
        let ct = encryption::encrypt_section(plaintext, self.dek, &nonce, &nonce)?;
        let handle = BlockHandle {
            file_offset: self.file_offset,
            ciphertext_len: u32::try_from(ct.len()).map_err(|_| too_large())?,
            plaintext_len: u32::try_from(plaintext.len()).map_err(|_| too_large())?,
            ordinal,
        };
        self.next_ordinal += 1;
        self.file_offset = self.file_offset.saturating_add(ct.len() as u64);
        if !self.pending.is_empty() && self.pending.len() + ct.len() > WRITE_CHUNK_BYTES {
            self.file.write_all(&self.pending)?;
            self.unsynced += self.pending.len();
            self.pending.clear();
            if self.unsynced >= SYNC_EVERY_BYTES {
                self.file.sync_data()?;
                self.unsynced = 0;
            }
        }
        self.pending.extend_from_slice(&ct);
        Ok(handle)
    }

    fn seal_data_block(&mut self) -> Result<(), StorageError> {
        if self.block.is_empty() {
            return Ok(());
        }
        let first_key =
            self.block_first_key
                .take()
                .ok_or_else(|| StorageError::InvalidSstFormat {
                    reason: "v4 writer: non-empty block without a first key".to_string(),
                })?;
        let block = std::mem::take(&mut self.block);
        let handle = self.seal(&block);
        self.block = block;
        self.block.clear();
        write_footer_key(&mut self.partition_index, &first_key)?;
        handle?.write(&mut self.partition_index);
        if self.partition_index.len() >= INDEX_PARTITION_TARGET_BYTES {
            self.seal_partition()?;
        }
        Ok(())
    }

    fn seal_partition(&mut self) -> Result<(), StorageError> {
        if self.partition_index.is_empty() {
            return Ok(());
        }
        let first_key =
            self.partition_first_key
                .take()
                .ok_or_else(|| StorageError::InvalidSstFormat {
                    reason: "v4 writer: non-empty partition without a first key".to_string(),
                })?;
        let filter = BloomFilter::from_hashes(&self.partition_hashes).encode();
        self.partition_hashes.clear();
        let filter_handle = self.seal(&filter)?;
        let index = std::mem::take(&mut self.partition_index);
        let index_handle = self.seal(&index);
        self.partition_index = index;
        self.partition_index.clear();
        write_footer_key(&mut self.partitions, &first_key)?;
        index_handle?.write(&mut self.partitions);
        self.partitions.push(1);
        filter_handle.write(&mut self.partitions);
        self.partition_count =
            self.partition_count
                .checked_add(1)
                .ok_or_else(|| StorageError::InvalidSstFormat {
                    reason: "v4 writer: too many partitions for one file".to_string(),
                })?;
        Ok(())
    }

    fn finish(mut self) -> Result<SstMetadata, StorageError> {
        self.seal_data_block()?;
        self.seal_partition()?;
        self.file.write_all(&self.pending)?;
        self.pending = Vec::new();

        let mut footer = Vec::with_capacity(8 + 4 + self.partitions.len() + 1);
        footer.extend_from_slice(&self.written.to_le_bytes());
        footer.extend_from_slice(&self.partition_count.to_le_bytes());
        footer.extend_from_slice(&self.partitions);
        match (&self.min_key, &self.max_key) {
            (Some(mn), Some(mx)) => {
                footer.push(1);
                write_footer_key(&mut footer, mn)?;
                write_footer_key(&mut footer, mx)?;
            }
            _ => footer.push(0),
        }

        let footer_nonce = block_nonce(self.sst_number, SST_FOOTER_BLOCK_INDEX);
        let footer_ct =
            encryption::encrypt_section(&footer, self.dek, &footer_nonce, &footer_nonce)?;
        let footer_offset = self.file_offset;
        let footer_crc = crc32fast::hash(&footer_ct);
        self.file.write_all(&footer_ct)?;

        self.file.write_all(&footer_offset.to_le_bytes())?;
        let footer_len =
            u32::try_from(footer_ct.len()).map_err(|_| StorageError::InvalidSstFormat {
                reason: "v4 writer: footer larger than 4 GiB".to_string(),
            })?;
        self.file.write_all(&footer_len.to_le_bytes())?;
        #[cfg(test)]
        let file_size = footer_offset
            .saturating_add(footer_ct.len() as u64)
            .saturating_add(TRAILER_SIZE as u64);

        let entry_count = u32::try_from(self.written).unwrap_or(u32::MAX);
        self.file.seek(std::io::SeekFrom::Start(0))?;
        let mut base_header = [0u8; BASE_HEADER_SIZE];
        base_header[0..4].copy_from_slice(SST_MAGIC_V4);
        base_header[4..8].copy_from_slice(&entry_count.to_le_bytes());
        base_header[8..12].copy_from_slice(&footer_crc.to_le_bytes());
        self.file.write_all(&base_header)?;

        Ok(SstMetadata {
            #[cfg(test)]
            entry_count,
            #[cfg(test)]
            file_size,
        })
    }
}

#[cfg(test)]
pub(super) struct V3BodyWriter<'a> {
    file: &'a mut dyn FsFile,
    sst_number: u64,
    dek: &'a DataEncryptionKey,
    file_offset: u64,
    pending: Vec<u8>,
    filter: BloomFilter,
    index: Vec<BlockIndexEntry>,
    block: Vec<u8>,
    block_first_key: Option<CompositeKey>,
    min_key: Option<CompositeKey>,
    max_key: Option<CompositeKey>,
    written: u32,
}

#[cfg(test)]
impl<'a> V3BodyWriter<'a> {
    pub(super) fn start(
        file: &'a mut dyn FsFile,
        enc_header: &EncryptionHeader,
        entry_count_hint: usize,
        sst_number: u64,
        dek: &'a DataEncryptionKey,
    ) -> Result<Self, StorageError> {
        file.write_all(&[0u8; BASE_HEADER_SIZE])?;
        file.write_all(&enc_header.to_bytes())?;
        Ok(Self {
            file,
            sst_number,
            dek,
            file_offset: TOTAL_HEADER_SIZE as u64,
            pending: Vec::with_capacity(WRITE_CHUNK_BYTES),
            filter: BloomFilter::empty_for(entry_count_hint),
            index: Vec::new(),
            block: Vec::new(),
            block_first_key: None,
            min_key: None,
            max_key: None,
            written: 0,
        })
    }

    pub(super) fn push(
        &mut self,
        key: &CompositeKey,
        value: &MemtableValue,
    ) -> Result<(), StorageError> {
        self.filter.insert(key.realm_id(), key.key());
        if self.block_first_key.is_none() {
            self.block_first_key = Some(key.clone());
        }
        if self.min_key.is_none() {
            self.min_key = Some(key.clone());
        }
        self.max_key = Some(key.clone());
        SstWriter::serialize_entry(&mut self.block, key, value)?;
        self.written = self.written.saturating_add(1);
        if self.block.len() >= BLOCK_TARGET_BYTES {
            self.seal_block()?;
        }
        Ok(())
    }

    fn seal_block(&mut self) -> Result<(), StorageError> {
        if self.block.is_empty() {
            return Ok(());
        }
        let first_key =
            self.block_first_key
                .take()
                .ok_or_else(|| StorageError::InvalidSstFormat {
                    reason: "v3 writer: non-empty block without a first key".to_string(),
                })?;
        let block_index = u32_len(self.index.len())?;
        let nonce = block_nonce(self.sst_number, block_index);
        let ct = encryption::encrypt_section(&self.block, self.dek, &nonce, &nonce)?;
        self.index.push(BlockIndexEntry {
            first_key,
            file_offset: self.file_offset,
            ciphertext_len: u32_len(ct.len())?,
            plaintext_len: u32_len(self.block.len())?,
        });
        self.file_offset = self.file_offset.saturating_add(ct.len() as u64);
        if !self.pending.is_empty() && self.pending.len() + ct.len() > WRITE_CHUNK_BYTES {
            self.file.write_all(&self.pending)?;
            self.pending.clear();
        }
        self.pending.extend_from_slice(&ct);
        self.block.clear();
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<SstMetadata, StorageError> {
        self.seal_block()?;
        self.file.write_all(&self.pending)?;
        self.pending = Vec::new();

        let mut footer = Vec::new();
        footer.extend_from_slice(&u32_len(self.index.len())?.to_le_bytes());
        for e in &self.index {
            footer.extend_from_slice(&e.file_offset.to_le_bytes());
            footer.extend_from_slice(&e.ciphertext_len.to_le_bytes());
            footer.extend_from_slice(&e.plaintext_len.to_le_bytes());
            write_footer_key(&mut footer, &e.first_key)?;
        }
        match (&self.min_key, &self.max_key) {
            (Some(mn), Some(mx)) => {
                footer.push(1);
                write_footer_key(&mut footer, mn)?;
                write_footer_key(&mut footer, mx)?;
            }
            _ => footer.push(0),
        }
        let bloom_byte_count = u32_len(self.filter.bits.len())?;
        footer.extend_from_slice(&bloom_byte_count.to_le_bytes());
        if bloom_byte_count > 0 {
            footer.push(self.filter.k);
            footer.extend_from_slice(&self.filter.bits);
        }

        let footer_nonce = block_nonce(self.sst_number, SST_FOOTER_BLOCK_INDEX);
        let footer_ct =
            encryption::encrypt_section(&footer, self.dek, &footer_nonce, &footer_nonce)?;
        let footer_offset = self.file_offset;
        let footer_crc = crc32fast::hash(&footer_ct);
        self.file.write_all(&footer_ct)?;

        self.file.write_all(&footer_offset.to_le_bytes())?;
        self.file
            .write_all(&u32_len(footer_ct.len())?.to_le_bytes())?;
        let file_size = footer_offset
            .saturating_add(footer_ct.len() as u64)
            .saturating_add(TRAILER_SIZE as u64);

        self.file.seek(std::io::SeekFrom::Start(0))?;
        let mut base_header = [0u8; BASE_HEADER_SIZE];
        base_header[0..4].copy_from_slice(SST_MAGIC_V3);
        base_header[4..8].copy_from_slice(&self.written.to_le_bytes());
        base_header[8..12].copy_from_slice(&footer_crc.to_le_bytes());
        self.file.write_all(&base_header)?;

        Ok(SstMetadata {
            entry_count: self.written,
            file_size,
        })
    }
}
