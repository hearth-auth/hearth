use std::path::Path;
use std::sync::Arc;

use uuid::Uuid;

use crate::core::RealmId;
use crate::storage::block_cache::{BlockCache, CachedBlock};
use crate::storage::encryption::{
    self, block_nonce, counter_nonce, DataEncryptionKey, EncryptionHeader, SST_FOOTER_BLOCK_INDEX,
};
use crate::storage::error::StorageError;
#[cfg(test)]
use crate::storage::fs::RealFs;
use crate::storage::fs::{FileBacking, Fs};
use crate::storage::memtable::{CompositeKey, MemtableValue};

#[cfg(test)]
use super::EntryRef;
use super::{
    count_resident_bytes, next_realm, read_entry, read_footer_key, value_view, write_footer_key,
    Block, BlockHandle, BlockIndexEntry, BlockWalk, BlockedBody, BlockedKeyCursor, BloomFilter,
    CacheUse, IndexBlock, KeyHashes, KeyRange, ParsedV2, ParsedV3Footer, Partition, Piece, SstBody,
    SstKeyCursor, SstReader, BASE_HEADER_SIZE, HANDLE_BYTES, NEXT_READER_ID, SST_MAGIC,
    SST_MAGIC_V2, SST_MAGIC_V3, SST_MAGIC_V4, SST_MIN_ENTRY_BYTES, TOTAL_HEADER_SIZE, TRAILER_SIZE,
};

impl SstReader {
    #[cfg(test)]
    pub(crate) fn open(
        path: &Path,
        sst_number: u64,
        dek: &DataEncryptionKey,
    ) -> Result<Self, StorageError> {
        Self::open_with_fs(
            path,
            &RealFs,
            sst_number,
            dek,
            Arc::new(BlockCache::new(64 * 1024 * 1024)),
        )
    }

    pub(crate) fn open_with_fs(
        path: &Path,
        fs: &dyn Fs,
        sst_number: u64,
        dek: &DataEncryptionKey,
        cache: Arc<BlockCache>,
    ) -> Result<Self, StorageError> {
        let backing = fs.map_readonly(path)?;

        if backing.len() < TOTAL_HEADER_SIZE {
            return Err(StorageError::InvalidSstFormat {
                reason: format!("file too small: {} bytes", backing.len()),
            });
        }

        let entry_count = u32::from_le_bytes(backing[4..8].try_into().map_err(|_| {
            StorageError::InvalidSstFormat {
                reason: "invalid entry count bytes".to_string(),
            }
        })?);
        let stored_crc = u32::from_le_bytes(backing[8..12].try_into().map_err(|_| {
            StorageError::InvalidSstFormat {
                reason: "invalid CRC bytes".to_string(),
            }
        })?);

        let enc_bytes: &[u8; encryption::ENCRYPTION_HEADER_SIZE] = backing
            [BASE_HEADER_SIZE..TOTAL_HEADER_SIZE]
            .try_into()
            .map_err(|_| StorageError::InvalidSstFormat {
                reason: "truncated encryption header".to_string(),
            })?;
        let _enc_header = EncryptionHeader::from_bytes(enc_bytes);

        if &backing[0..4] == SST_MAGIC_V4 {
            return Self::open_v4(backing, entry_count, stored_crc, sst_number, dek, cache);
        }
        if &backing[0..4] == SST_MAGIC_V3 {
            return Self::open_v3(backing, entry_count, stored_crc, sst_number, dek, cache);
        }

        let is_v2 = match &backing[0..4] {
            m if m == SST_MAGIC => false,
            m if m == SST_MAGIC_V2 => true,
            _ => {
                return Err(StorageError::InvalidSstFormat {
                    reason: "invalid magic bytes".to_string(),
                })
            }
        };
        let ciphertext = &backing[TOTAL_HEADER_SIZE..];
        let data_nonce = counter_nonce(sst_number);
        let aad = sst_number.to_le_bytes();
        let plaintext = encryption::decrypt_section(ciphertext, dek, &data_nonce, &aad)?;

        let computed_crc = crc32fast::hash(&plaintext);
        if stored_crc != computed_crc {
            return Err(StorageError::ChecksumMismatch {
                offset: TOTAL_HEADER_SIZE as u64,
            });
        }

        let (entries, bloom_filter) = if is_v2 {
            Self::parse_v2_plaintext(&plaintext, entry_count)?
        } else {
            (Self::deserialize_entries(&plaintext, entry_count)?, None)
        };

        let key_range = match (entries.first(), entries.last()) {
            (Some((min, _)), Some((max, _))) => Some((min.clone(), max.clone())),
            _ => None,
        };

        let body = SstBody::Eager(entries);
        let resident_bytes = count_resident_bytes(&body, bloom_filter.as_ref(), key_range.as_ref());
        Ok(Self {
            body,
            entry_count,
            sst_number,
            bloom_filter,
            key_range,
            resident_bytes,
        })
    }

    fn read_footer(
        backing: &FileBacking,
        stored_crc: u32,
        sst_number: u64,
        dek: &DataEncryptionKey,
    ) -> Result<(usize, Vec<u8>), StorageError> {
        let len = backing.len();
        if len < TOTAL_HEADER_SIZE + TRAILER_SIZE {
            return Err(StorageError::InvalidSstFormat {
                reason: "SST file too small for its trailer".to_string(),
            });
        }
        let trailer = &backing[len - TRAILER_SIZE..];
        let footer_offset = u64::from_le_bytes(trailer[0..8].try_into().map_err(|_| {
            StorageError::InvalidSstFormat {
                reason: "SST trailer: invalid footer offset".to_string(),
            }
        })?);
        let footer_offset =
            usize::try_from(footer_offset).map_err(|_| StorageError::InvalidSstFormat {
                reason: "SST trailer: footer offset is past the address space".to_string(),
            })?;
        let footer_len = u32::from_le_bytes(trailer[8..12].try_into().map_err(|_| {
            StorageError::InvalidSstFormat {
                reason: "SST trailer: invalid footer length".to_string(),
            }
        })?) as usize;

        let footer_end = footer_offset
            .checked_add(footer_len)
            .filter(|end| footer_offset >= TOTAL_HEADER_SIZE && *end <= len - TRAILER_SIZE)
            .ok_or_else(|| StorageError::InvalidSstFormat {
                reason: "SST footer offset/length out of range (truncated?)".to_string(),
            })?;

        let footer_ct = &backing[footer_offset..footer_end];
        if crc32fast::hash(footer_ct) != stored_crc {
            return Err(StorageError::ChecksumMismatch {
                offset: footer_offset as u64,
            });
        }
        let footer_nonce = block_nonce(sst_number, SST_FOOTER_BLOCK_INDEX);
        let footer_plain =
            encryption::decrypt_section(footer_ct, dek, &footer_nonce, &footer_nonce)?;
        Ok((footer_offset, footer_plain))
    }

    fn check_block_range(handle: &BlockHandle, blocks_end: usize) -> Result<(), StorageError> {
        let start = usize::try_from(handle.file_offset).unwrap_or(usize::MAX);
        let end = start
            .checked_add(handle.ciphertext_len as usize)
            .ok_or_else(|| StorageError::InvalidSstFormat {
                reason: "SST block length overflow".to_string(),
            })?;
        if start < TOTAL_HEADER_SIZE || end > blocks_end || handle.ordinal == SST_FOOTER_BLOCK_INDEX
        {
            return Err(StorageError::InvalidSstFormat {
                reason: "SST block range out of bounds (truncated?)".to_string(),
            });
        }
        Ok(())
    }

    fn open_blocked(
        backing: FileBacking,
        blocks_end: usize,
        partitions: Vec<Partition>,
        key_range: Option<KeyRange>,
        entry_count: u32,
        sst_number: u64,
        dek: &DataEncryptionKey,
        cache: Arc<BlockCache>,
    ) -> Self {
        let reader_id = NEXT_READER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let body = SstBody::Blocked(BlockedBody {
            backing,
            blocks_end,
            partitions,
            dek: dek.clone_key(),
            cache,
            reader_id,
        });
        let resident_bytes = count_resident_bytes(&body, None, key_range.as_ref());
        Self {
            body,
            entry_count,
            sst_number,
            bloom_filter: None,
            key_range,
            resident_bytes,
        }
    }

    fn open_v3(
        backing: FileBacking,
        entry_count: u32,
        stored_crc: u32,
        sst_number: u64,
        dek: &DataEncryptionKey,
        cache: Arc<BlockCache>,
    ) -> Result<Self, StorageError> {
        let (footer_offset, footer_plain) =
            Self::read_footer(&backing, stored_crc, sst_number, dek)?;
        let (index, key_range, bloom_filter) = Self::parse_v3_footer(&footer_plain)?;

        let mut index_plaintext = Vec::new();
        for (ordinal, e) in index.iter().enumerate() {
            let handle = BlockHandle {
                file_offset: e.file_offset,
                ciphertext_len: e.ciphertext_len,
                plaintext_len: e.plaintext_len,
                ordinal: u32::try_from(ordinal).map_err(|_| StorageError::InvalidSstFormat {
                    reason: "v3: too many blocks".to_string(),
                })?,
            };
            Self::check_block_range(&handle, footer_offset)?;
            write_footer_key(&mut index_plaintext, &e.first_key)?;
            handle.write(&mut index_plaintext);
        }
        let partitions = match index.first() {
            None => Vec::new(),
            Some(first) => vec![Partition {
                first_key: first.first_key.clone(),
                index: Piece::Pinned(Arc::new(CachedBlock::new(Block::Index(
                    IndexBlock::decode(index_plaintext)?,
                )))),
                filter: bloom_filter
                    .map(|filter| Piece::Pinned(Arc::new(CachedBlock::new(Block::Filter(filter))))),
            }],
        };
        Ok(Self::open_blocked(
            backing,
            footer_offset,
            partitions,
            key_range,
            entry_count,
            sst_number,
            dek,
            cache,
        ))
    }

    fn open_v4(
        backing: FileBacking,
        entry_count: u32,
        stored_crc: u32,
        sst_number: u64,
        dek: &DataEncryptionKey,
        cache: Arc<BlockCache>,
    ) -> Result<Self, StorageError> {
        let (footer_offset, footer_plain) =
            Self::read_footer(&backing, stored_crc, sst_number, dek)?;
        let (partitions, key_range) = Self::parse_v4_footer(&footer_plain)?;
        for partition in &partitions {
            for piece in std::iter::once(&partition.index).chain(&partition.filter) {
                if let Piece::Stored(handle) = piece {
                    Self::check_block_range(handle, footer_offset)?;
                }
            }
        }
        Ok(Self::open_blocked(
            backing,
            footer_offset,
            partitions,
            key_range,
            entry_count,
            sst_number,
            dek,
            cache,
        ))
    }

    fn parse_v4_footer(data: &[u8]) -> Result<(Vec<Partition>, Option<KeyRange>), StorageError> {
        let trunc = || StorageError::InvalidSstFormat {
            reason: "v4: truncated footer".to_string(),
        };
        let partition_count = data
            .get(8..12)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or_else(trunc)? as usize;
        let min_entry = 20 + 2 * HANDLE_BYTES + 1;
        let mut partitions = Vec::with_capacity(partition_count.min(data.len() / min_entry));
        let mut pos = 12;
        for _ in 0..partition_count {
            let (first_key, next) = read_footer_key(data, pos)?;
            let index = BlockHandle::read(data, next).ok_or_else(trunc)?;
            let has_filter = *data.get(next + HANDLE_BYTES).ok_or_else(trunc)?;
            let filter_pos = next + HANDLE_BYTES + 1;
            let filter = BlockHandle::read(data, filter_pos).ok_or_else(trunc)?;
            pos = filter_pos + HANDLE_BYTES;
            partitions.push(Partition {
                first_key,
                index: Piece::Stored(index),
                filter: (has_filter == 1).then_some(Piece::Stored(filter)),
            });
        }

        let has_range = *data.get(pos).ok_or_else(trunc)?;
        pos += 1;
        let key_range = if has_range == 1 {
            let (min, p1) = read_footer_key(data, pos)?;
            let (max, _) = read_footer_key(data, p1)?;
            Some((min, max))
        } else {
            None
        };
        Ok((partitions, key_range))
    }

    pub(super) fn parse_v3_footer(data: &[u8]) -> Result<ParsedV3Footer, StorageError> {
        let trunc = || StorageError::InvalidSstFormat {
            reason: "v3: truncated footer".to_string(),
        };
        let read_u32 = |data: &[u8], pos: usize| -> Result<u32, StorageError> {
            data.get(pos..pos + 4)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_le_bytes)
                .ok_or_else(trunc)
        };
        let read_u64 = |data: &[u8], pos: usize| -> Result<u64, StorageError> {
            data.get(pos..pos + 8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes)
                .ok_or_else(trunc)
        };

        let block_count = read_u32(data, 0)? as usize;
        let mut pos = 4;
        let mut index = Vec::with_capacity(block_count);
        for _ in 0..block_count {
            let file_offset = read_u64(data, pos)?;
            let ciphertext_len = read_u32(data, pos + 8)?;
            let plaintext_len = read_u32(data, pos + 12)?;
            let (first_key, next) = read_footer_key(data, pos + 16)?;
            pos = next;
            index.push(BlockIndexEntry {
                first_key,
                file_offset,
                ciphertext_len,
                plaintext_len,
            });
        }

        let has_range = *data.get(pos).ok_or_else(trunc)?;
        pos += 1;
        let key_range = if has_range == 1 {
            let (min, p1) = read_footer_key(data, pos)?;
            let (max, p2) = read_footer_key(data, p1)?;
            pos = p2;
            Some((min, max))
        } else {
            None
        };

        let bloom_byte_count = read_u32(data, pos)? as usize;
        pos += 4;
        let bloom_filter = if bloom_byte_count > 0 {
            let k = *data.get(pos).ok_or_else(trunc)?;
            pos += 1;
            let bits = data
                .get(pos..pos + bloom_byte_count)
                .ok_or_else(trunc)?
                .to_vec();
            Some(BloomFilter { bits, k })
        } else {
            None
        };

        Ok((index, key_range, bloom_filter))
    }

    pub(crate) fn may_contain(&self, realm_id: &RealmId, key: &[u8]) -> bool {
        let Some((min, max)) = &self.key_range else {
            return false;
        };
        let cmp = |ck: &CompositeKey| ck.realm_id().cmp(realm_id).then_with(|| ck.key().cmp(key));
        cmp(min).is_le() && cmp(max).is_ge()
    }

    pub(crate) fn overlaps_range(
        &self,
        realm_id: &RealmId,
        start_key: &[u8],
        end_key: &[u8],
    ) -> bool {
        let Some((min, max)) = &self.key_range else {
            return false;
        };
        let cmp = |ck: &CompositeKey, key: &[u8]| {
            ck.realm_id().cmp(realm_id).then_with(|| ck.key().cmp(key))
        };
        cmp(min, end_key).is_lt() && cmp(max, start_key).is_ge()
    }

    #[cfg(test)]
    pub(crate) fn iter_all(&self) -> Result<Vec<(CompositeKey, MemtableValue)>, StorageError> {
        match &self.body {
            SstBody::Eager(entries) => Ok(entries.clone()),
            SstBody::Blocked(body) => {
                let mut out = Vec::new();
                let mut walk = BlockWalk::from_start(body, self.sst_number, true);
                while let Some(block) = walk.next_block(None)? {
                    out.extend(block.block.data()?.iter().map(EntryRef::into_owned));
                }
                Ok(out)
            }
        }
    }

    pub(crate) fn realm_ids(&self) -> Result<Vec<RealmId>, StorageError> {
        let mut realms: Vec<RealmId> = Vec::new();
        match &self.body {
            SstBody::Eager(entries) => {
                for (key, _) in entries {
                    if realms.last() != Some(key.realm_id()) {
                        realms.push(key.realm_id().clone());
                    }
                }
            }
            SstBody::Blocked(body) => {
                let mut from: Option<RealmId> = None;
                loop {
                    let mut walk = match &from {
                        None => BlockWalk::from_start(body, self.sst_number, false),
                        Some(realm) => BlockWalk::seek(body, self.sst_number, false, realm, &[])?,
                    };
                    let mut found = None;
                    while let Some(block) = walk.next_block(None)? {
                        let data = block.block.data()?;
                        let pos = from
                            .as_ref()
                            .map_or(0, |realm| data.lower_bound(realm, &[]));
                        if let Some(entry) = data.entry(pos) {
                            found = Some(RealmId::new(Uuid::from_bytes(*entry.realm)));
                            break;
                        }
                    }
                    let Some(realm) = found else { break };
                    from = next_realm(&realm);
                    realms.push(realm);
                    if from.is_none() {
                        break;
                    }
                }
            }
        }
        Ok(realms)
    }

    #[cfg(test)]
    pub(crate) fn iter_realm(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<(Vec<u8>, MemtableValue)>, StorageError> {
        Ok(self
            .iter_all()?
            .into_iter()
            .filter(|(k, _)| k.realm_id() == realm_id)
            .map(|(k, v)| (k.key().to_vec(), v))
            .collect())
    }

    pub(crate) fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<MemtableValue>, StorageError> {
        self.get_with(realm_id, key, None, CacheUse::Fill)
    }

    pub(crate) fn get_uncached(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<MemtableValue>, StorageError> {
        self.get_with(realm_id, key, None, CacheUse::Bypass)
    }

    pub(crate) fn get_caching_metadata(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        hashes: KeyHashes,
    ) -> Result<Option<MemtableValue>, StorageError> {
        self.get_with(realm_id, key, Some(hashes), CacheUse::Metadata)
    }

    fn get_with(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        hashes: Option<KeyHashes>,
        cache: CacheUse,
    ) -> Result<Option<MemtableValue>, StorageError> {
        if !self.may_contain(realm_id, key) {
            return Ok(None);
        }
        let hashes = hashes.unwrap_or_else(|| KeyHashes::new(realm_id, key));
        if let Some(ref filter) = self.bloom_filter {
            if !filter.might_contain_hashes(hashes) {
                return Ok(None);
            }
        }
        match &self.body {
            SstBody::Eager(entries) => Ok(entries
                .binary_search_by(|(k, _)| {
                    k.realm_id().cmp(realm_id).then_with(|| k.key().cmp(key))
                })
                .ok()
                .map(|idx| entries[idx].1.clone())),
            SstBody::Blocked(body) => body.get(realm_id, key, hashes, self.sst_number, cache),
        }
    }

    pub(crate) fn range_scan(
        &self,
        realm_id: &RealmId,
        start_key: &[u8],
        end_key: &[u8],
    ) -> Result<Vec<(Vec<u8>, MemtableValue)>, StorageError> {
        self.range_scan_inner(realm_id, start_key, end_key, |v| {
            v.map_or(MemtableValue::Tombstone, |data| {
                MemtableValue::Data(data.to_vec())
            })
        })
    }

    pub(crate) fn range_scan_keys(
        &self,
        realm_id: &RealmId,
        start_key: &[u8],
        end_key: &[u8],
    ) -> Result<Vec<(Vec<u8>, bool)>, StorageError> {
        self.range_scan_inner(realm_id, start_key, end_key, |v| v.is_some())
    }

    fn range_scan_inner<T>(
        &self,
        realm_id: &RealmId,
        start_key: &[u8],
        end_key: &[u8],
        project: impl Fn(Option<&[u8]>) -> T,
    ) -> Result<Vec<(Vec<u8>, T)>, StorageError> {
        if start_key > end_key {
            return Err(StorageError::InvalidRange);
        }
        if !self.overlaps_range(realm_id, start_key, end_key) {
            return Ok(Vec::new());
        }
        let start = CompositeKey::new(realm_id.clone(), start_key.to_vec());
        let end = CompositeKey::new(realm_id.clone(), end_key.to_vec());

        match &self.body {
            SstBody::Eager(entries) => {
                let lo = entries.partition_point(|(k, _)| k < &start);
                let hi = entries.partition_point(|(k, _)| k < &end);
                Ok(entries[lo..hi]
                    .iter()
                    .map(|(k, v)| (k.key().to_vec(), project(value_view(v))))
                    .collect())
            }
            SstBody::Blocked(body) => {
                let mut out = Vec::new();
                let mut walk = BlockWalk::seek(body, self.sst_number, true, realm_id, start_key)?;
                while let Some(block) = walk.next_block(Some(&end))? {
                    for entry in block.block.data()?.iter() {
                        if entry.cmp_composite(&start).is_ge() && entry.cmp_composite(&end).is_lt()
                        {
                            out.push((entry.key().to_vec(), project(entry.value())));
                        }
                    }
                }
                Ok(out)
            }
        }
    }

    pub(crate) fn key_cursor(
        &self,
        realm_id: &RealmId,
        start_key: &[u8],
        end_key: &[u8],
    ) -> Result<SstKeyCursor<'_>, StorageError> {
        self.cursor(realm_id, start_key, end_key, true)
    }

    pub(crate) fn uncached_cursor(
        &self,
        realm_id: &RealmId,
        start_key: &[u8],
        end_key: &[u8],
    ) -> Result<SstKeyCursor<'_>, StorageError> {
        self.cursor(realm_id, start_key, end_key, false)
    }

    fn cursor(
        &self,
        realm_id: &RealmId,
        start_key: &[u8],
        end_key: &[u8],
        cached: bool,
    ) -> Result<SstKeyCursor<'_>, StorageError> {
        if start_key > end_key {
            return Err(StorageError::InvalidRange);
        }
        if !self.overlaps_range(realm_id, start_key, end_key) {
            return Ok(SstKeyCursor::Done);
        }
        let start = CompositeKey::new(realm_id.clone(), start_key.to_vec());
        let end = CompositeKey::new(realm_id.clone(), end_key.to_vec());
        match &self.body {
            SstBody::Eager(entries) => {
                let lo = entries.partition_point(|(k, _)| k < &start);
                let hi = entries.partition_point(|(k, _)| k < &end);
                Ok(SstKeyCursor::Eager {
                    entries: &entries[lo..hi],
                })
            }
            SstBody::Blocked(body) => {
                let walk = BlockWalk::seek(body, self.sst_number, cached, realm_id, start_key)?;
                let mut blocked = BlockedKeyCursor {
                    walk,
                    end,
                    block: None,
                    pos: 0,
                };
                blocked.load_block()?;
                if let Some(block) = &blocked.block {
                    blocked.pos = block
                        .block
                        .data()?
                        .lower_bound(start.realm_id(), start.key());
                }
                blocked.settle()?;
                Ok(SstKeyCursor::Blocked(blocked))
            }
        }
    }

    pub(crate) fn resident_bytes(&self) -> usize {
        self.resident_bytes
    }

    pub(crate) fn entry_count(&self) -> u32 {
        self.entry_count
    }

    pub(crate) fn sst_number(&self) -> u64 {
        self.sst_number
    }

    #[cfg(test)]
    pub(crate) fn reader_id(&self) -> Option<u64> {
        match &self.body {
            SstBody::Eager(_) => None,
            SstBody::Blocked(body) => Some(body.reader_id),
        }
    }

    fn parse_v2_plaintext(data: &[u8], expected_count: u32) -> Result<ParsedV2, StorageError> {
        if data.len() < 4 {
            return Err(StorageError::InvalidSstFormat {
                reason: "V2: truncated bloom header".to_string(),
            });
        }
        let bloom_byte_count = u32::from_le_bytes(data[0..4].try_into().map_err(|_| {
            StorageError::InvalidSstFormat {
                reason: "V2: invalid bloom byte count bytes".to_string(),
            }
        })?) as usize;
        let mut pos = 4;

        let bloom_filter = if bloom_byte_count > 0 {
            if pos >= data.len() {
                return Err(StorageError::InvalidSstFormat {
                    reason: "V2: missing bloom k byte".to_string(),
                });
            }
            let bloom_k = data[pos];
            pos += 1;
            if pos + bloom_byte_count > data.len() {
                return Err(StorageError::InvalidSstFormat {
                    reason: "V2: truncated bloom bits".to_string(),
                });
            }
            let bits = data[pos..pos + bloom_byte_count].to_vec();
            pos += bloom_byte_count;
            Some(BloomFilter { bits, k: bloom_k })
        } else {
            None
        };

        let entries = Self::deserialize_entries(&data[pos..], expected_count)?;
        Ok((entries, bloom_filter))
    }

    fn deserialize_entries(
        data: &[u8],
        expected_count: u32,
    ) -> Result<Vec<(CompositeKey, MemtableValue)>, StorageError> {
        Self::parse_entries(data, Some(expected_count))
    }

    fn parse_entries(
        data: &[u8],
        expected_count: Option<u32>,
    ) -> Result<Vec<(CompositeKey, MemtableValue)>, StorageError> {
        let cap = (expected_count.unwrap_or(0) as usize).min(data.len() / SST_MIN_ENTRY_BYTES);
        let mut entries = Vec::with_capacity(cap);
        let mut pos = 0;
        while pos < data.len() {
            let (entry, next) = read_entry(data, pos)?;
            entries.push(entry.into_owned());
            pos = next;
        }

        if let Some(expected_count) = expected_count {
            let actual_count = entries.len();
            if u32::try_from(actual_count).ok() != Some(expected_count) {
                return Err(StorageError::InvalidSstFormat {
                    reason: format!(
                        "entry count mismatch: header says {expected_count}, found {actual_count}"
                    ),
                });
            }
        }

        Ok(entries)
    }
}
