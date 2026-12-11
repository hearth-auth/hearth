use std::path::Path;
use std::sync::Arc;

use uuid::Uuid;

use crate::core::RealmId;
use crate::storage::block_cache::{BlockCache, BlockId, CachedBlock};
use crate::storage::encryption::{
    self, block_nonce, counter_nonce, DataEncryptionKey, EncryptionHeader, KekId,
    SST_FOOTER_BLOCK_INDEX,
};
use crate::storage::error::StorageError;
use crate::storage::fs::{FileBacking, Fs, FsFile, RealFs};
use crate::storage::key_merge::KeyCursor;
use crate::storage::memtable::{CompositeKey, MemtableValue};

const SST_MAGIC: &[u8; 4] = b"HSST";

const SST_MAGIC_V2: &[u8; 4] = b"HSS2";

const SST_MAGIC_V3: &[u8; 4] = b"HSS3";

const SST_MAGIC_V4: &[u8; 4] = b"HSS4";

const BASE_HEADER_SIZE: usize = 12;

pub(crate) const TOTAL_HEADER_SIZE: usize = BASE_HEADER_SIZE + encryption::ENCRYPTION_HEADER_SIZE;

const BLOCK_TARGET_BYTES: usize = 4096;

const INDEX_PARTITION_TARGET_BYTES: usize = 16 * 1024;

const TRAILER_SIZE: usize = 12;

const WRITE_CHUNK_BYTES: usize = 256 * 1024;

const SYNC_EVERY_BYTES: usize = 4 * 1024 * 1024;

const SST_MIN_ENTRY_BYTES: usize = 1 + 16 + 4 + 4;

#[derive(Debug, Clone)]
struct BlockIndexEntry {
    first_key: CompositeKey,
    file_offset: u64,
    ciphertext_len: u32,
    plaintext_len: u32,
}

#[derive(Debug)]
pub(crate) struct BloomFilter {
    bits: Vec<u8>,
    k: u8,
}

impl BloomFilter {
    fn build(entries: &[(CompositeKey, MemtableValue)]) -> Self {
        let mut filter = Self::empty_for(entries.len());
        for (key, _) in entries {
            filter.insert(key.realm_id(), key.key());
        }
        filter
    }

    fn empty_for(n: usize) -> Self {
        if n == 0 {
            return Self {
                bits: Vec::new(),
                k: 0,
            };
        }
        let bit_count = n.saturating_mul(10).max(64);
        let byte_count = bit_count.div_ceil(8);
        Self {
            bits: vec![0u8; byte_count],
            k: 7,
        }
    }

    fn from_hashes(hashes: &[(u64, u64)]) -> Self {
        let mut filter = Self::empty_for(hashes.len());
        for &(h1, h2) in hashes {
            filter.insert_hashes(h1, h2);
        }
        filter
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self::empty_for(8)
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.bits.len());
        out.push(self.k);
        out.extend_from_slice(&self.bits);
        out
    }

    fn decode(plaintext: &[u8]) -> Result<Self, StorageError> {
        let (&k, bits) = plaintext
            .split_first()
            .ok_or_else(|| StorageError::InvalidSstFormat {
                reason: "v4 filter block is empty".to_string(),
            })?;
        Ok(Self {
            bits: bits.to_vec(),
            k,
        })
    }

    fn heap_bytes(&self) -> usize {
        self.bits.capacity()
    }

    fn insert(&mut self, realm_id: &RealmId, key: &[u8]) {
        let (h1, h2) = bloom_hashes(realm_id, key);
        self.insert_hashes(h1, h2);
    }

    fn insert_hashes(&mut self, h1: u64, h2: u64) {
        if self.bits.is_empty() {
            return;
        }
        let m = (self.bits.len() * 8) as u64;
        for i in 0..u64::from(self.k) {
            let bit = h1.wrapping_add(i.wrapping_mul(h2)) % m;
            self.bits[(bit / 8) as usize] |= 1u8 << (bit % 8);
        }
    }

    #[cfg(test)]
    fn might_contain(&self, realm_id: &RealmId, key: &[u8]) -> bool {
        self.might_contain_hashes(KeyHashes::new(realm_id, key))
    }

    fn might_contain_hashes(&self, hashes: KeyHashes) -> bool {
        if self.bits.is_empty() {
            return true;
        }
        let KeyHashes(h1, h2) = hashes;
        let m = (self.bits.len() * 8) as u64;
        for i in 0..u64::from(self.k) {
            let bit = h1.wrapping_add(i.wrapping_mul(h2)) % m;
            if self.bits[(bit / 8) as usize] & (1u8 << (bit % 8)) == 0 {
                return false;
            }
        }
        true
    }
}

fn bloom_hashes(realm_id: &RealmId, key: &[u8]) -> (u64, u64) {
    let realm_bytes = realm_id.as_uuid().as_bytes();
    let h1 = {
        let mut h = crc32fast::Hasher::new();
        h.update(b"\x9e\x37\x79\xb1");
        h.update(realm_bytes);
        h.update(key);
        u64::from(h.finalize())
    };
    let h2 = {
        let mut h = crc32fast::Hasher::new();
        h.update(b"\x51\x4e\x28\xb7");
        h.update(key);
        h.update(realm_bytes);
        u64::from(h.finalize()) | 1
    };
    (h1, h2)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyHashes(u64, u64);

impl KeyHashes {
    pub(crate) fn new(realm_id: &RealmId, key: &[u8]) -> Self {
        let (h1, h2) = bloom_hashes(realm_id, key);
        Self(h1, h2)
    }
}

type ParsedV2 = (Vec<(CompositeKey, MemtableValue)>, Option<BloomFilter>);

fn staging_path_for(path: &Path) -> std::path::PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".staging");
    path.with_file_name(name)
}

fn write_footer_key(buf: &mut Vec<u8>, key: &CompositeKey) {
    buf.extend_from_slice(key.realm_id().as_uuid().as_bytes());
    #[allow(clippy::cast_possible_truncation)]
    let len = key.key().len() as u32;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(key.key());
}

fn read_footer_key(data: &[u8], pos: usize) -> Result<(CompositeKey, usize), StorageError> {
    let err = || StorageError::InvalidSstFormat {
        reason: "v3 footer: truncated key".to_string(),
    };
    if pos + 20 > data.len() {
        return Err(err());
    }
    let uuid_bytes: [u8; 16] = data[pos..pos + 16].try_into().map_err(|_| err())?;
    let key_len =
        u32::from_le_bytes(data[pos + 16..pos + 20].try_into().map_err(|_| err())?) as usize;
    let start = pos + 20;
    if start + key_len > data.len() {
        return Err(err());
    }
    let key = data[start..start + key_len].to_vec();
    Ok((
        CompositeKey::new(RealmId::new(Uuid::from_bytes(uuid_bytes)), key),
        start + key_len,
    ))
}

#[derive(Clone, Copy)]
pub(crate) struct EntryRef<'a> {
    realm: &'a [u8; 16],
    key: &'a [u8],
    value: Option<&'a [u8]>,
}

impl<'a> EntryRef<'a> {
    pub(crate) fn key(&self) -> &'a [u8] {
        self.key
    }

    pub(crate) fn value(&self) -> Option<&'a [u8]> {
        self.value
    }

    fn cmp_to(&self, realm: &RealmId, key: &[u8]) -> std::cmp::Ordering {
        self.realm
            .cmp(realm.as_uuid().as_bytes())
            .then_with(|| self.key.cmp(key))
    }

    fn cmp_composite(&self, key: &CompositeKey) -> std::cmp::Ordering {
        self.cmp_to(key.realm_id(), key.key())
    }

    fn memtable_value(&self) -> MemtableValue {
        self.value.map_or(MemtableValue::Tombstone, |v| {
            MemtableValue::Data(v.to_vec())
        })
    }

    fn into_owned(self) -> (CompositeKey, MemtableValue) {
        (
            CompositeKey::new(
                RealmId::new(Uuid::from_bytes(*self.realm)),
                self.key.to_vec(),
            ),
            self.memtable_value(),
        )
    }
}

fn next_realm(realm: &RealmId) -> Option<RealmId> {
    u128::from_be_bytes(*realm.as_uuid().as_bytes())
        .checked_add(1)
        .map(|next| RealmId::new(Uuid::from_u128(next)))
}

fn value_view(value: &MemtableValue) -> Option<&[u8]> {
    match value {
        MemtableValue::Data(data) => Some(data),
        MemtableValue::Tombstone => None,
    }
}

fn read_entry(data: &[u8], pos: usize) -> Result<(EntryRef<'_>, usize), StorageError> {
    let invalid = |reason: &str| StorageError::InvalidSstFormat {
        reason: reason.to_string(),
    };
    let len_at = |at: usize| {
        data.get(at..at.checked_add(4)?)
            .and_then(|b| b.try_into().ok())
            .map(|b| u32::from_le_bytes(b) as usize)
    };

    let entry_type = *data
        .get(pos)
        .ok_or_else(|| invalid("truncated entry: missing type byte"))?;
    let mut p = pos + 1;

    let realm: &[u8; 16] = data
        .get(p..p + 16)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| invalid("truncated entry: missing realm UUID"))?;
    p += 16;

    let key_len = len_at(p).ok_or_else(|| invalid("truncated entry: missing key length"))?;
    p += 4;
    let key = p
        .checked_add(key_len)
        .and_then(|end| data.get(p..end))
        .ok_or_else(|| invalid("truncated entry: missing key data"))?;
    p += key_len;

    let val_len = len_at(p).ok_or_else(|| invalid("truncated entry: missing value length"))?;
    p += 4;
    let value = p
        .checked_add(val_len)
        .and_then(|end| data.get(p..end))
        .ok_or_else(|| invalid("truncated entry: missing value data"))?;
    p += val_len;

    let value = match entry_type {
        0x00 => Some(value),
        0x01 => None,
        other => {
            return Err(StorageError::InvalidSstFormat {
                reason: format!("unknown entry type: {other:#x}"),
            })
        }
    };
    Ok((EntryRef { realm, key, value }, p))
}

pub(crate) struct DataBlock {
    plaintext: Vec<u8>,
    offsets: Vec<u32>,
}

impl DataBlock {
    fn decode(plaintext: Vec<u8>) -> Result<Self, StorageError> {
        let mut offsets = Vec::new();
        let mut pos = 0;
        while pos < plaintext.len() {
            offsets.push(
                u32::try_from(pos).map_err(|_| StorageError::InvalidSstFormat {
                    reason: "v3 block larger than 4 GiB".to_string(),
                })?,
            );
            pos = read_entry(&plaintext, pos)?.1;
        }
        Ok(Self { plaintext, offsets })
    }

    #[cfg(test)]
    pub(crate) fn from_entries(entries: &[(CompositeKey, MemtableValue)]) -> Self {
        let mut plaintext = Vec::new();
        for (key, value) in entries {
            SstWriter::serialize_entry(&mut plaintext, key, value);
        }
        Self::decode(plaintext).expect("serialized entries decode")
    }

    pub(crate) fn len(&self) -> usize {
        self.offsets.len()
    }

    pub(crate) fn entry(&self, index: usize) -> Option<EntryRef<'_>> {
        let pos = *self.offsets.get(index)? as usize;
        read_entry(&self.plaintext, pos)
            .ok()
            .map(|(entry, _)| entry)
    }

    fn iter(&self) -> impl Iterator<Item = EntryRef<'_>> {
        (0..self.len()).filter_map(|index| self.entry(index))
    }

    fn lower_bound(&self, realm: &RealmId, key: &[u8]) -> usize {
        let (mut lo, mut hi) = (0, self.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.entry(mid) {
                Some(entry) if entry.cmp_to(realm, key).is_lt() => lo = mid + 1,
                _ => hi = mid,
            }
        }
        lo
    }

    fn find(&self, realm: &RealmId, key: &[u8]) -> Option<EntryRef<'_>> {
        self.entry(self.lower_bound(realm, key))
            .filter(|entry| entry.cmp_to(realm, key).is_eq())
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.plaintext.capacity() + self.offsets.capacity() * std::mem::size_of::<u32>()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockHandle {
    file_offset: u64,
    ciphertext_len: u32,
    plaintext_len: u32,
    ordinal: u32,
}

const HANDLE_BYTES: usize = 8 + 4 + 4 + 4;

impl BlockHandle {
    fn write(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.file_offset.to_le_bytes());
        buf.extend_from_slice(&self.ciphertext_len.to_le_bytes());
        buf.extend_from_slice(&self.plaintext_len.to_le_bytes());
        buf.extend_from_slice(&self.ordinal.to_le_bytes());
    }

    fn read(data: &[u8], pos: usize) -> Option<Self> {
        let bytes = data.get(pos..pos.checked_add(HANDLE_BYTES)?)?;
        let u32_at = |at: usize| bytes[at..at + 4].try_into().ok().map(u32::from_le_bytes);
        Some(Self {
            file_offset: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            ciphertext_len: u32_at(8)?,
            plaintext_len: u32_at(12)?,
            ordinal: u32_at(16)?,
        })
    }
}

#[derive(Clone, Copy)]
struct IndexEntryRef<'a> {
    realm: &'a [u8; 16],
    key: &'a [u8],
    handle: BlockHandle,
}

impl IndexEntryRef<'_> {
    fn cmp_to(&self, realm: &RealmId, key: &[u8]) -> std::cmp::Ordering {
        self.realm
            .cmp(realm.as_uuid().as_bytes())
            .then_with(|| self.key.cmp(key))
    }

    fn cmp_composite(&self, key: &CompositeKey) -> std::cmp::Ordering {
        self.cmp_to(key.realm_id(), key.key())
    }
}

fn read_index_entry(data: &[u8], pos: usize) -> Result<(IndexEntryRef<'_>, usize), StorageError> {
    let truncated = || StorageError::InvalidSstFormat {
        reason: "v4 index block: truncated entry".to_string(),
    };
    let realm: &[u8; 16] = data
        .get(pos..pos + 16)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(truncated)?;
    let key_len = data
        .get(pos + 16..pos + 20)
        .and_then(|b| b.try_into().ok())
        .map(|b| u32::from_le_bytes(b) as usize)
        .ok_or_else(truncated)?;
    let key_start = pos + 20;
    let key_end = key_start.checked_add(key_len).ok_or_else(truncated)?;
    let key = data.get(key_start..key_end).ok_or_else(truncated)?;
    let handle = BlockHandle::read(data, key_end).ok_or_else(truncated)?;
    Ok((IndexEntryRef { realm, key, handle }, key_end + HANDLE_BYTES))
}

pub(crate) struct IndexBlock {
    plaintext: Vec<u8>,
    offsets: Vec<u32>,
}

impl IndexBlock {
    fn decode(plaintext: Vec<u8>) -> Result<Self, StorageError> {
        let mut offsets = Vec::new();
        let mut pos = 0;
        while pos < plaintext.len() {
            offsets.push(
                u32::try_from(pos).map_err(|_| StorageError::InvalidSstFormat {
                    reason: "v4 index block larger than 4 GiB".to_string(),
                })?,
            );
            pos = read_index_entry(&plaintext, pos)?.1;
        }
        Ok(Self { plaintext, offsets })
    }

    fn len(&self) -> usize {
        self.offsets.len()
    }

    fn entry(&self, index: usize) -> Option<IndexEntryRef<'_>> {
        let pos = *self.offsets.get(index)? as usize;
        read_index_entry(&self.plaintext, pos)
            .ok()
            .map(|(entry, _)| entry)
    }

    fn position_for(&self, realm: &RealmId, key: &[u8]) -> Option<usize> {
        let (mut lo, mut hi) = (0, self.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.entry(mid) {
                Some(entry) if entry.cmp_to(realm, key).is_le() => lo = mid + 1,
                _ => hi = mid,
            }
        }
        lo.checked_sub(1)
    }

    fn heap_bytes(&self) -> usize {
        self.plaintext.capacity() + self.offsets.capacity() * std::mem::size_of::<u32>()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    Data,
    Index,
    Filter,
}

pub(crate) enum Block {
    Data(DataBlock),
    Index(IndexBlock),
    Filter(BloomFilter),
}

impl Block {
    fn decode(kind: BlockKind, plaintext: Vec<u8>) -> Result<Self, StorageError> {
        Ok(match kind {
            BlockKind::Data => Self::Data(DataBlock::decode(plaintext)?),
            BlockKind::Index => Self::Index(IndexBlock::decode(plaintext)?),
            BlockKind::Filter => Self::Filter(BloomFilter::decode(&plaintext)?),
        })
    }

    fn kind(&self) -> BlockKind {
        match self {
            Self::Data(_) => BlockKind::Data,
            Self::Index(_) => BlockKind::Index,
            Self::Filter(_) => BlockKind::Filter,
        }
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        match self {
            Self::Data(block) => block.heap_bytes(),
            Self::Index(block) => block.heap_bytes(),
            Self::Filter(filter) => filter.heap_bytes(),
        }
    }

    pub(crate) fn is_metadata(&self) -> bool {
        !matches!(self, Self::Data(_))
    }

    fn wrong_kind() -> StorageError {
        StorageError::InvalidSstFormat {
            reason: "SST block of the wrong kind".to_string(),
        }
    }

    pub(crate) fn data(&self) -> Result<&DataBlock, StorageError> {
        match self {
            Self::Data(block) => Ok(block),
            _ => Err(Self::wrong_kind()),
        }
    }

    fn index(&self) -> Result<&IndexBlock, StorageError> {
        match self {
            Self::Index(block) => Ok(block),
            _ => Err(Self::wrong_kind()),
        }
    }

    fn filter(&self) -> Result<&BloomFilter, StorageError> {
        match self {
            Self::Filter(filter) => Ok(filter),
            _ => Err(Self::wrong_kind()),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SstMetadata {
    pub entry_count: u32,
    pub file_size: u64,
}

pub(crate) struct SstWriter;

impl SstWriter {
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
        let mut file = fs.create(&staging_path)?;

        let mut body = V4BodyWriter::start(&mut *file, enc_header, sst_number, dek)?;
        feed(&mut |key, value| body.push(key, value))?;
        let metadata = body.finish()?;
        file.sync_all()?;
        drop(file);
        fs.rename(&staging_path, path)?;
        if let Some(parent) = path.parent() {
            fs.sync_dir(parent)?;
        }

        Ok(metadata)
    }

    fn serialize_entry(buf: &mut Vec<u8>, key: &CompositeKey, value: &MemtableValue) {
        match value {
            MemtableValue::Data(_) => buf.push(0x00),
            MemtableValue::Tombstone => buf.push(0x01),
        }

        buf.extend_from_slice(key.realm_id().as_uuid().as_bytes());

        #[allow(clippy::cast_possible_truncation)]
        let key_len = key.key().len() as u32;
        buf.extend_from_slice(&key_len.to_le_bytes());
        buf.extend_from_slice(key.key());

        match value {
            MemtableValue::Data(v) => {
                #[allow(clippy::cast_possible_truncation)]
                let val_len = v.len() as u32;
                buf.extend_from_slice(&val_len.to_le_bytes());
                buf.extend_from_slice(v);
            }
            MemtableValue::Tombstone => {
                buf.extend_from_slice(&0u32.to_le_bytes());
            }
        }
    }

    fn write_sst_streaming_with_fs<I>(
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
    }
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
        SstWriter::serialize_entry(&mut self.block, key, value);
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
        write_footer_key(&mut self.partition_index, &first_key);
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
        write_footer_key(&mut self.partitions, &first_key);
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
                write_footer_key(&mut footer, mn);
                write_footer_key(&mut footer, mx);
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
            entry_count,
            file_size,
        })
    }
}

#[cfg(test)]
struct V3BodyWriter<'a> {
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
    fn start(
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

    fn push(&mut self, key: &CompositeKey, value: &MemtableValue) -> Result<(), StorageError> {
        self.filter.insert(key.realm_id(), key.key());
        if self.block_first_key.is_none() {
            self.block_first_key = Some(key.clone());
        }
        if self.min_key.is_none() {
            self.min_key = Some(key.clone());
        }
        self.max_key = Some(key.clone());
        SstWriter::serialize_entry(&mut self.block, key, value);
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
        #[allow(clippy::cast_possible_truncation)]
        let block_index = self.index.len() as u32;
        let nonce = block_nonce(self.sst_number, block_index);
        let ct = encryption::encrypt_section(&self.block, self.dek, &nonce, &nonce)?;
        #[allow(clippy::cast_possible_truncation)]
        self.index.push(BlockIndexEntry {
            first_key,
            file_offset: self.file_offset,
            ciphertext_len: ct.len() as u32,
            plaintext_len: self.block.len() as u32,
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

    fn finish(mut self) -> Result<SstMetadata, StorageError> {
        self.seal_block()?;
        self.file.write_all(&self.pending)?;
        self.pending = Vec::new();

        let mut footer = Vec::new();
        #[allow(clippy::cast_possible_truncation)]
        footer.extend_from_slice(&(self.index.len() as u32).to_le_bytes());
        for e in &self.index {
            footer.extend_from_slice(&e.file_offset.to_le_bytes());
            footer.extend_from_slice(&e.ciphertext_len.to_le_bytes());
            footer.extend_from_slice(&e.plaintext_len.to_le_bytes());
            write_footer_key(&mut footer, &e.first_key);
        }
        match (&self.min_key, &self.max_key) {
            (Some(mn), Some(mx)) => {
                footer.push(1);
                write_footer_key(&mut footer, mn);
                write_footer_key(&mut footer, mx);
            }
            _ => footer.push(0),
        }
        #[allow(clippy::cast_possible_truncation)]
        let bloom_byte_count = self.filter.bits.len() as u32;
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
        #[allow(clippy::cast_possible_truncation)]
        self.file
            .write_all(&(footer_ct.len() as u32).to_le_bytes())?;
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

pub(crate) enum SstKeyCursor<'a> {
    Done,
    Eager {
        entries: &'a [(CompositeKey, MemtableValue)],
    },
    Blocked(BlockedKeyCursor<'a>),
}

pub(crate) struct BlockedKeyCursor<'a> {
    walk: BlockWalk<'a>,
    end: CompositeKey,
    block: Option<Arc<CachedBlock>>,
    pos: usize,
}

impl BlockedKeyCursor<'_> {
    fn load_block(&mut self) -> Result<(), StorageError> {
        self.block = self.walk.next_block(Some(&self.end))?;
        self.pos = 0;
        Ok(())
    }

    fn settle(&mut self) -> Result<(), StorageError> {
        loop {
            let Some(block) = &self.block else {
                return Ok(());
            };
            match block.block.data()?.entry(self.pos) {
                Some(entry) => {
                    if entry.cmp_composite(&self.end).is_ge() {
                        self.block = None;
                    }
                    return Ok(());
                }
                None => self.load_block()?,
            }
        }
    }
}

impl SstKeyCursor<'_> {
    fn entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        match self {
            Self::Done => None,
            Self::Eager { entries } => entries.first().map(|(k, v)| (k.key(), value_view(v))),
            Self::Blocked(blocked) => blocked
                .block
                .as_ref()?
                .block
                .data()
                .ok()?
                .entry(blocked.pos)
                .map(|entry| (entry.key(), entry.value())),
        }
    }
}

impl KeyCursor for SstKeyCursor<'_> {
    fn current(&self) -> Option<(&[u8], bool)> {
        let (key, value) = self.entry()?;
        Some((key, value.is_some()))
    }

    fn value(&self) -> Option<&[u8]> {
        self.entry()?.1
    }

    fn advance(&mut self) -> Result<(), StorageError> {
        match self {
            Self::Done => Ok(()),
            Self::Eager { entries } => {
                *entries = entries.get(1..).unwrap_or_default();
                Ok(())
            }
            Self::Blocked(blocked) => {
                blocked.pos += 1;
                blocked.settle()
            }
        }
    }
}

enum SstBody {
    Eager(Vec<(CompositeKey, MemtableValue)>),
    Blocked(BlockedBody),
}

fn count_resident_bytes(
    body: &SstBody,
    bloom_filter: Option<&BloomFilter>,
    key_range: Option<&(CompositeKey, CompositeKey)>,
) -> usize {
    let body_bytes = match body {
        SstBody::Eager(entries) => {
            entries.capacity() * std::mem::size_of::<(CompositeKey, MemtableValue)>()
                + entries
                    .iter()
                    .map(|(key, value)| {
                        key.key().len()
                            + match value {
                                MemtableValue::Data(v) => v.len(),
                                MemtableValue::Tombstone => 0,
                            }
                    })
                    .sum::<usize>()
        }
        SstBody::Blocked(blocked) => {
            blocked.partitions.capacity() * std::mem::size_of::<Partition>()
                + blocked
                    .partitions
                    .iter()
                    .map(|partition| {
                        partition.first_key.key().len()
                            + partition.index.pinned_bytes()
                            + partition.filter.as_ref().map_or(0, Piece::pinned_bytes)
                    })
                    .sum::<usize>()
        }
    };
    let bloom_bytes = bloom_filter.map_or(0, |filter| filter.bits.capacity());
    let range_bytes = key_range.map_or(0, |(min, max)| min.key().len() + max.key().len());
    body_bytes + bloom_bytes + range_bytes
}

static NEXT_READER_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(test)]
thread_local! {
    static DATA_BLOCK_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn data_block_reads() -> u64 {
    DATA_BLOCK_READS.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    static BLOCK_DECRYPTS: std::cell::Cell<[u64; 3]> = const { std::cell::Cell::new([0; 3]) };
}

#[cfg(test)]
pub(crate) fn block_decrypts() -> [u64; 3] {
    BLOCK_DECRYPTS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn kind_slot(kind: BlockKind) -> usize {
    match kind {
        BlockKind::Filter => 0,
        BlockKind::Index => 1,
        BlockKind::Data => 2,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CacheUse {
    Fill,
    Metadata,
    Bypass,
}

impl CacheUse {
    fn from_cached(cached: bool) -> Self {
        if cached {
            Self::Fill
        } else {
            Self::Bypass
        }
    }

    fn reads(self) -> bool {
        self != Self::Bypass
    }

    fn fills(self, kind: BlockKind) -> bool {
        match self {
            Self::Fill => true,
            Self::Metadata => kind != BlockKind::Data,
            Self::Bypass => false,
        }
    }
}

enum Piece {
    Pinned(Arc<CachedBlock>),
    Stored(BlockHandle),
}

impl Piece {
    fn pinned_bytes(&self) -> usize {
        match self {
            Self::Pinned(block) => block.block.heap_bytes(),
            Self::Stored(_) => 0,
        }
    }
}

struct Partition {
    first_key: CompositeKey,
    index: Piece,
    filter: Option<Piece>,
}

struct BlockedBody {
    backing: FileBacking,
    blocks_end: usize,
    partitions: Vec<Partition>,
    dek: DataEncryptionKey,
    cache: Arc<BlockCache>,
    reader_id: u64,
    max_entries: usize,
}

impl BlockedBody {
    fn partition_for_key(&self, realm: &RealmId, key: &[u8]) -> Option<usize> {
        let pp = self.partitions.partition_point(|p| {
            p.first_key
                .realm_id()
                .cmp(realm)
                .then_with(|| p.first_key.key().cmp(key))
                .is_le()
        });
        pp.checked_sub(1)
    }

    fn load(
        &self,
        handle: BlockHandle,
        kind: BlockKind,
        sst_number: u64,
        cache: CacheUse,
    ) -> Result<Arc<CachedBlock>, StorageError> {
        #[cfg(test)]
        if kind == BlockKind::Data {
            DATA_BLOCK_READS.with(|reads| reads.set(reads.get() + 1));
        }
        let id = BlockId {
            reader_id: self.reader_id,
            block_index: handle.ordinal,
        };
        if cache.reads() {
            if let Some(block) = self.cache.get(id) {
                if block.block.kind() != kind {
                    return Err(Block::wrong_kind());
                }
                return Ok(block);
            }
        }
        let start = usize::try_from(handle.file_offset).unwrap_or(usize::MAX);
        let end = start
            .checked_add(handle.ciphertext_len as usize)
            .filter(|end| start >= TOTAL_HEADER_SIZE && *end <= self.blocks_end)
            .ok_or_else(|| StorageError::InvalidSstFormat {
                reason: "SST block lies outside the data section".to_string(),
            })?;
        let nonce = block_nonce(sst_number, handle.ordinal);
        let plaintext =
            encryption::decrypt_section(&self.backing[start..end], &self.dek, &nonce, &nonce)?;
        let block = Arc::new(CachedBlock::new(Block::decode(kind, plaintext)?));
        #[cfg(test)]
        BLOCK_DECRYPTS.with(|counts| {
            let mut all = counts.get();
            all[kind_slot(kind)] += 1;
            counts.set(all);
        });
        if cache.fills(kind) {
            self.cache.insert(id, Arc::clone(&block));
        }
        Ok(block)
    }

    fn piece(
        &self,
        piece: &Piece,
        kind: BlockKind,
        sst_number: u64,
        cache: CacheUse,
    ) -> Result<Arc<CachedBlock>, StorageError> {
        match piece {
            Piece::Pinned(block) => Ok(Arc::clone(block)),
            Piece::Stored(handle) => self.load(*handle, kind, sst_number, cache),
        }
    }

    fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        hashes: KeyHashes,
        sst_number: u64,
        cache: CacheUse,
    ) -> Result<Option<MemtableValue>, StorageError> {
        let Some(partition) = self
            .partition_for_key(realm_id, key)
            .and_then(|p| self.partitions.get(p))
        else {
            return Ok(None);
        };
        if let Some(filter) = &partition.filter {
            let filter = self.piece(filter, BlockKind::Filter, sst_number, cache)?;
            if !filter.block.filter()?.might_contain_hashes(hashes) {
                return Ok(None);
            }
        }
        let index = self.piece(&partition.index, BlockKind::Index, sst_number, cache)?;
        let index = index.block.index()?;
        let Some(entry) = index
            .position_for(realm_id, key)
            .and_then(|i| index.entry(i))
        else {
            return Ok(None);
        };
        let block = self.load(entry.handle, BlockKind::Data, sst_number, cache)?;
        Ok(block
            .block
            .data()?
            .find(realm_id, key)
            .map(|entry| entry.memtable_value()))
    }
}

struct BlockWalk<'a> {
    body: &'a BlockedBody,
    sst_number: u64,
    cached: bool,
    partition: usize,
    index: Option<Arc<CachedBlock>>,
    next: usize,
}

impl<'a> BlockWalk<'a> {
    fn from_start(body: &'a BlockedBody, sst_number: u64, cached: bool) -> Self {
        Self {
            body,
            sst_number,
            cached,
            partition: 0,
            index: None,
            next: 0,
        }
    }

    fn seek(
        body: &'a BlockedBody,
        sst_number: u64,
        cached: bool,
        realm: &RealmId,
        key: &[u8],
    ) -> Result<Self, StorageError> {
        let mut walk = Self::from_start(body, sst_number, cached);
        if let Some(p) = body.partition_for_key(realm, key) {
            walk.partition = p;
            let index = walk.load_index()?;
            walk.next = index.block.index()?.position_for(realm, key).unwrap_or(0);
            walk.index = Some(index);
        }
        Ok(walk)
    }

    fn load_index(&self) -> Result<Arc<CachedBlock>, StorageError> {
        let partition = self.body.partitions.get(self.partition).ok_or_else(|| {
            StorageError::InvalidSstFormat {
                reason: "SST partition out of range".to_string(),
            }
        })?;
        self.body.piece(
            &partition.index,
            BlockKind::Index,
            self.sst_number,
            CacheUse::from_cached(self.cached),
        )
    }

    fn next_block(
        &mut self,
        end: Option<&CompositeKey>,
    ) -> Result<Option<Arc<CachedBlock>>, StorageError> {
        loop {
            let Some(partition) = self.body.partitions.get(self.partition) else {
                return Ok(None);
            };
            if self.index.is_none() {
                if end.is_some_and(|end| partition.first_key >= *end) {
                    return Ok(None);
                }
                self.index = Some(self.load_index()?);
            }
            let next = match &self.index {
                Some(index) => index.block.index()?.entry(self.next).map(|entry| {
                    let past_end = end.is_some_and(|end| entry.cmp_composite(end).is_ge());
                    (past_end, entry.handle)
                }),
                None => None,
            };
            match next {
                Some((true, _)) => return Ok(None),
                Some((false, handle)) => {
                    self.next += 1;
                    return self
                        .body
                        .load(
                            handle,
                            BlockKind::Data,
                            self.sst_number,
                            CacheUse::from_cached(self.cached),
                        )
                        .map(Some);
                }
                None => {
                    self.partition += 1;
                    self.index = None;
                    self.next = 0;
                }
            }
        }
    }
}

pub(crate) struct SstReader {
    body: SstBody,
    entry_count: u32,
    sst_number: u64,
    bloom_filter: Option<BloomFilter>,
    key_range: Option<(CompositeKey, CompositeKey)>,
    resident_bytes: usize,
}

impl std::fmt::Debug for SstReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.body {
            SstBody::Eager(_) => "eager",
            SstBody::Blocked(_) => "blocked",
        };
        f.debug_struct("SstReader")
            .field("kind", &kind)
            .field("entry_count", &self.entry_count)
            .field("sst_number", &self.sst_number)
            .finish_non_exhaustive()
    }
}

impl SstReader {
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
        #[allow(clippy::cast_possible_truncation)]
        let footer_offset = u64::from_le_bytes(trailer[0..8].try_into().map_err(|_| {
            StorageError::InvalidSstFormat {
                reason: "SST trailer: invalid footer offset".to_string(),
            }
        })?) as usize;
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

    #[allow(clippy::too_many_arguments)]
    fn open_blocked(
        backing: FileBacking,
        blocks_end: usize,
        partitions: Vec<Partition>,
        max_entries: usize,
        key_range: Option<(CompositeKey, CompositeKey)>,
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
            max_entries,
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
            write_footer_key(&mut index_plaintext, &e.first_key);
            handle.write(&mut index_plaintext);
        }
        let max_entries = index
            .iter()
            .map(|e| e.plaintext_len as usize / SST_MIN_ENTRY_BYTES)
            .fold(0usize, usize::saturating_add);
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
            max_entries,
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
        let (max_entries, partitions, key_range) = Self::parse_v4_footer(&footer_plain)?;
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
            max_entries,
            key_range,
            entry_count,
            sst_number,
            dek,
            cache,
        ))
    }

    #[allow(clippy::type_complexity)]
    fn parse_v4_footer(
        data: &[u8],
    ) -> Result<(usize, Vec<Partition>, Option<(CompositeKey, CompositeKey)>), StorageError> {
        let trunc = || StorageError::InvalidSstFormat {
            reason: "v4: truncated footer".to_string(),
        };
        let entry_count = data
            .get(0..8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
            .ok_or_else(trunc)?;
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
        Ok((
            usize::try_from(entry_count).unwrap_or(usize::MAX),
            partitions,
            key_range,
        ))
    }

    #[allow(clippy::type_complexity)]
    fn parse_v3_footer(
        data: &[u8],
    ) -> Result<
        (
            Vec<BlockIndexEntry>,
            Option<(CompositeKey, CompositeKey)>,
            Option<BloomFilter>,
        ),
        StorageError,
    > {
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

    pub(crate) fn iter_all(&self) -> Result<Vec<(CompositeKey, MemtableValue)>, StorageError> {
        match &self.body {
            SstBody::Eager(entries) => Ok(entries.clone()),
            SstBody::Blocked(body) => {
                let cap_bound = self.authenticated_max_entries();
                let mut out = Vec::with_capacity((self.entry_count as usize).min(cap_bound));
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

    pub(crate) fn authenticated_max_entries(&self) -> usize {
        match &self.body {
            SstBody::Eager(entries) => entries.len(),
            SstBody::Blocked(body) => body.max_entries,
        }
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
            #[allow(clippy::cast_possible_truncation)]
            let actual_count = entries.len() as u32;
            if actual_count != expected_count {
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

struct SstCursor<'a> {
    reader: &'a SstReader,
    buf: std::collections::VecDeque<(CompositeKey, MemtableValue)>,
    walk: Option<BlockWalk<'a>>,
    exhausted: bool,
}

impl<'a> SstCursor<'a> {
    fn new(reader: &'a SstReader) -> Self {
        let walk = match &reader.body {
            SstBody::Blocked(body) => Some(BlockWalk::from_start(body, reader.sst_number, false)),
            SstBody::Eager(_) => None,
        };
        Self {
            reader,
            buf: std::collections::VecDeque::new(),
            walk,
            exhausted: false,
        }
    }

    fn fill(&mut self) -> Result<(), StorageError> {
        while self.buf.is_empty() && !self.exhausted {
            match (&self.reader.body, &mut self.walk) {
                (SstBody::Blocked(_), Some(walk)) => match walk.next_block(None)? {
                    Some(block) => self
                        .buf
                        .extend(block.block.data()?.iter().map(EntryRef::into_owned)),
                    None => self.exhausted = true,
                },
                (SstBody::Eager(entries), _) => {
                    self.buf.extend(entries.iter().cloned());
                    self.exhausted = true;
                }
                (SstBody::Blocked(_), None) => self.exhausted = true,
            }
        }
        Ok(())
    }

    fn peek_key(&mut self) -> Result<Option<&CompositeKey>, StorageError> {
        self.fill()?;
        Ok(self.buf.front().map(|(k, _)| k))
    }

    fn pop(&mut self) -> Result<Option<(CompositeKey, MemtableValue)>, StorageError> {
        self.fill()?;
        Ok(self.buf.pop_front())
    }
}

struct MergeHead {
    key: CompositeKey,
    idx: usize,
}

impl PartialEq for MergeHead {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.idx == other.idx
    }
}
impl Eq for MergeHead {}
impl Ord for MergeHead {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .key
            .cmp(&self.key)
            .then_with(|| other.idx.cmp(&self.idx))
    }
}
impl PartialOrd for MergeHead {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct KMergeIter<'a> {
    cursors: Vec<SstCursor<'a>>,
    heap: std::collections::BinaryHeap<MergeHead>,
    seeded: bool,
}

impl<'a> KMergeIter<'a> {
    fn new(inputs: &[&'a SstReader]) -> Self {
        Self {
            cursors: inputs.iter().map(|r| SstCursor::new(r)).collect(),
            heap: std::collections::BinaryHeap::new(),
            seeded: false,
        }
    }

    fn seed(&mut self) -> Result<(), StorageError> {
        for idx in 0..self.cursors.len() {
            if let Some(key) = self.cursors[idx].peek_key()? {
                let key = key.clone();
                self.heap.push(MergeHead { key, idx });
            }
        }
        self.seeded = true;
        Ok(())
    }

    fn repush(&mut self, idx: usize) -> Result<(), StorageError> {
        if let Some(key) = self.cursors[idx].peek_key()? {
            let key = key.clone();
            self.heap.push(MergeHead { key, idx });
        }
        Ok(())
    }

    fn advance(&mut self) -> Result<Option<(CompositeKey, MemtableValue)>, StorageError> {
        if !self.seeded {
            self.seed()?;
        }
        let Some(MergeHead { key: min_key, idx }) = self.heap.pop() else {
            return Ok(None);
        };
        let mut equal = vec![idx];
        while self.heap.peek().is_some_and(|top| top.key == min_key) {
            if let Some(head) = self.heap.pop() {
                equal.push(head.idx);
            }
        }
        let newest = equal.iter().copied().max().unwrap_or(idx);
        let mut winner: Option<MemtableValue> = None;
        for ci in equal {
            if let Some((_, value)) = self.cursors[ci].pop()? {
                if ci == newest {
                    winner = Some(value);
                }
            }
            self.repush(ci)?;
        }
        let value = winner.ok_or_else(|| StorageError::InvalidSstFormat {
            reason: "compaction merge: winning entry vanished".to_string(),
        })?;
        Ok(Some((min_key, value)))
    }
}

impl Iterator for KMergeIter<'_> {
    type Item = Result<(CompositeKey, MemtableValue), StorageError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.advance().transpose()
    }
}

pub(crate) fn compact(
    input_ssts: &[&SstReader],
    output_path: &Path,
    output_sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
) -> Result<SstMetadata, StorageError> {
    compact_with_fs(
        input_ssts,
        output_path,
        &RealFs,
        output_sst_number,
        dek,
        enc_header,
    )
}

pub(crate) fn compact_with_fs(
    input_ssts: &[&SstReader],
    output_path: &Path,
    fs: &dyn Fs,
    output_sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
) -> Result<SstMetadata, StorageError> {
    compact_with_fs_opts(
        input_ssts,
        output_path,
        fs,
        output_sst_number,
        dek,
        enc_header,
        true,
    )
}

pub(crate) fn compact_with_fs_opts(
    input_ssts: &[&SstReader],
    output_path: &Path,
    fs: &dyn Fs,
    output_sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
    drop_tombstones: bool,
) -> Result<SstMetadata, StorageError> {
    let merged = KMergeIter::new(input_ssts);

    SstWriter::write_sst_streaming_with_fs(
        output_path,
        merged,
        drop_tombstones,
        fs,
        output_sst_number,
        dek,
        enc_header,
    )
}

pub(crate) fn read_encryption_header(
    path: &Path,
    fs: &dyn Fs,
) -> Result<(KekId, EncryptionHeader), StorageError> {
    let data = fs.read_prefix(path, TOTAL_HEADER_SIZE)?;
    if data.len() < TOTAL_HEADER_SIZE {
        return Err(StorageError::InvalidSstFormat {
            reason: format!("file too small for header: {} bytes", data.len()),
        });
    }

    if ![SST_MAGIC, SST_MAGIC_V2, SST_MAGIC_V3, SST_MAGIC_V4]
        .iter()
        .any(|magic| data[0..4] == magic[..])
    {
        return Err(StorageError::InvalidSstFormat {
            reason: "invalid magic bytes".to_string(),
        });
    }

    let enc_bytes: &[u8; encryption::ENCRYPTION_HEADER_SIZE] = data
        [BASE_HEADER_SIZE..TOTAL_HEADER_SIZE]
        .try_into()
        .map_err(|_| StorageError::InvalidSstFormat {
            reason: "truncated encryption header".to_string(),
        })?;

    let enc_header = EncryptionHeader::from_bytes(enc_bytes);
    let kek_id = enc_header.kek_id;

    Ok((kek_id, enc_header))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::RealmId;
    use crate::storage::encryption;
    use crate::storage::memtable::{Memtable, MemtableConfig};

    fn test_encryption_context() -> (DataEncryptionKey, EncryptionHeader) {
        let dek = encryption::generate_dek().expect("dek");
        let kek = encryption::generate_kek().expect("kek");
        let kek_id = [0x42u8; encryption::KEK_ID_SIZE];
        let enc_header = encryption::wrap_dek(&dek, &kek, kek_id).expect("wrap");
        (dek, enc_header)
    }

    fn data_blocks(reader: &SstReader) -> Vec<Arc<CachedBlock>> {
        let SstBody::Blocked(body) = &reader.body else {
            panic!("expected a block-structured SST");
        };
        let mut walk = BlockWalk::from_start(body, reader.sst_number, false);
        let mut blocks = Vec::new();
        while let Some(block) = walk.next_block(None).expect("walk") {
            blocks.push(block);
        }
        blocks
    }

    fn partitions(reader: &SstReader) -> &[Partition] {
        let SstBody::Blocked(body) = &reader.body else {
            panic!("expected a block-structured SST");
        };
        &body.partitions
    }

    fn write_v3_for_test(
        path: &Path,
        entries: &[(CompositeKey, MemtableValue)],
        sst_number: u64,
        dek: &DataEncryptionKey,
        enc_header: &EncryptionHeader,
    ) {
        let mut file = RealFs.create(path).expect("create");
        let mut body = V3BodyWriter::start(&mut *file, enc_header, entries.len(), sst_number, dek)
            .expect("start");
        for (key, value) in entries {
            body.push(key, value).expect("push");
        }
        body.finish().expect("finish");
        file.sync_all().expect("sync");
    }

    #[test]
    fn data_block_entries_sort_and_search_as_composite_keys() {
        let realms = [
            RealmId::new(Uuid::from_bytes([0x00; 16])),
            RealmId::new(Uuid::from_bytes([
                0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff,
            ])),
            RealmId::new(Uuid::from_bytes([0x80; 16])),
            RealmId::new(Uuid::from_bytes([0xff; 16])),
        ];
        let keys: [&[u8]; 5] = [b"", b"a", b"a\x00", b"ab", b"b"];
        let mut entries: Vec<(CompositeKey, MemtableValue)> = realms
            .iter()
            .flat_map(|realm| {
                keys.iter().enumerate().map(move |(i, key)| {
                    let value = if i % 2 == 0 {
                        MemtableValue::Data(key.to_vec())
                    } else {
                        MemtableValue::Tombstone
                    };
                    (CompositeKey::new(realm.clone(), key.to_vec()), value)
                })
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let block = DataBlock::from_entries(&entries);

        assert_eq!(block.len(), entries.len());
        for (i, (key, value)) in entries.iter().enumerate() {
            let entry = block.entry(i).expect("entry");
            assert_eq!(
                entry.into_owned(),
                (key.clone(), value.clone()),
                "entry {i}"
            );
            for (other, _) in &entries {
                assert_eq!(
                    entry.cmp_composite(other),
                    key.cmp(other),
                    "{key:?} against {other:?}"
                );
            }
            assert_eq!(block.lower_bound(key.realm_id(), key.key()), i);
            assert_eq!(
                block
                    .find(key.realm_id(), key.key())
                    .map(|e| e.memtable_value()),
                Some(value.clone())
            );
        }
        let absent = RealmId::new(Uuid::from_bytes([0x40; 16]));
        assert!(block.find(&absent, b"a").is_none());
        assert_eq!(block.lower_bound(&absent, b"a"), 2 * keys.len());
    }

    #[test]
    fn flush_memtable_to_sst_produces_valid_format() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("test.sst");

        let mt = Memtable::new(MemtableConfig::default());
        let realm = RealmId::generate();

        mt.put(&realm, b"key1", b"value1").expect("put");
        mt.put(&realm, b"key2", b"value2").expect("put");
        mt.put(&realm, b"key3", b"value3").expect("put");

        let entries = mt.iter_all();
        let (dek, enc_header) = test_encryption_context();
        let metadata =
            SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

        assert_eq!(metadata.entry_count, 3);
        assert!(metadata.file_size > 0);

        let raw = std::fs::read(&sst_path).expect("read file");
        assert!(raw.len() >= TOTAL_HEADER_SIZE);
        assert_eq!(&raw[0..4], b"HSS4", "new SSTs must use V4 magic");
        assert_eq!(u32::from_le_bytes(raw[4..8].try_into().expect("bytes")), 3);
    }

    #[test]
    fn read_sst_matches_original_memtable_contents() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("test.sst");

        let mt = Memtable::new(MemtableConfig::default());
        let realm = RealmId::generate();

        mt.put(&realm, b"alpha", b"val-a").expect("put");
        mt.put(&realm, b"bravo", b"val-b").expect("put");
        mt.delete(&realm, b"charlie").expect("delete");
        mt.put(&realm, b"delta", b"val-d").expect("put");

        let original_entries = mt.iter_all();
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &original_entries, 1, &dek, &enc_header)
            .expect("write_sst");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        let read_entries = reader.iter_all().expect("iter_all");

        assert_eq!(read_entries.len(), original_entries.len());
        for (orig, read) in original_entries.iter().zip(read_entries.iter()) {
            assert_eq!(orig, read);
        }
    }

    #[test]
    fn a_v4_reader_holds_only_its_partition_list_on_the_heap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (dek, enc_header) = test_encryption_context();
        let realm = RealmId::generate();
        let entries: Vec<(CompositeKey, MemtableValue)> = (0..20_000)
            .map(|i| {
                (
                    CompositeKey::new(realm.clone(), format!("key-{i:08}").into_bytes()),
                    MemtableValue::Data(vec![b'v'; 200]),
                )
            })
            .collect();
        let v4_path = dir.path().join("v4.sst");
        let v3_path = dir.path().join("v3.sst");
        SstWriter::write_sst(&v4_path, &entries, 1, &dek, &enc_header).expect("write v4");
        write_v3_for_test(&v3_path, &entries, 2, &dek, &enc_header);
        let v4 = SstReader::open(&v4_path, 1, &dek).expect("open v4");
        let v3 = SstReader::open(&v3_path, 2, &dek).expect("open v3");

        assert!(
            partitions(&v4).len() >= 2,
            "precondition: 4.7 MB of rows span several partitions"
        );
        assert!(
            v4.resident_bytes() < 4096,
            "a v4 reader of 20,000 rows holds {} bytes of heap",
            v4.resident_bytes()
        );
        let bloom_bytes = 20_000 * 10 / 8;
        assert!(
            v3.resident_bytes() > bloom_bytes,
            "a v3 reader reports {} bytes; its Bloom filter alone is {bloom_bytes}",
            v3.resident_bytes()
        );
        for (key, value) in entries.iter().step_by(997) {
            assert_eq!(
                v4.get(&realm, key.key()).expect("get v4").as_ref(),
                Some(value)
            );
            assert_eq!(
                v3.get(&realm, key.key()).expect("get v3").as_ref(),
                Some(value)
            );
        }
    }

    #[test]
    fn compaction_sizes_each_filter_from_its_real_row_count() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let rows = |range: std::ops::Range<usize>| -> Vec<(CompositeKey, MemtableValue)> {
            range
                .map(|i| {
                    (
                        CompositeKey::new(realm.clone(), format!("key-{i:08}").into_bytes()),
                        MemtableValue::Data(vec![b'v'; 120]),
                    )
                })
                .collect()
        };
        let (dek, enc) = test_encryption_context();
        let (a_path, b_path) = (dir.path().join("a.sst"), dir.path().join("b.sst"));
        SstWriter::write_sst(&a_path, &rows(0..10_000), 1, &dek, &enc).expect("write a");
        SstWriter::write_sst(&b_path, &rows(5_000..15_000), 2, &dek, &enc).expect("write b");
        let a = SstReader::open(&a_path, 1, &dek).expect("open a");
        let b = SstReader::open(&b_path, 2, &dek).expect("open b");
        let out_path = dir.path().join("out.sst");
        let meta = compact(&[&a, &b], &out_path, 3, &dek, &enc).expect("compact");
        assert_eq!(meta.entry_count, 15_000, "the inputs overlap by 5,000 rows");

        let out = SstReader::open(&out_path, 3, &dek).expect("open output");
        let SstBody::Blocked(body) = &out.body else {
            panic!("compaction writes a blocked SST");
        };
        let filter_bytes: usize = body
            .partitions
            .iter()
            .map(|p| {
                let filter = p.filter.as_ref().expect("a v4 partition has a filter");
                let block = body
                    .piece(filter, BlockKind::Filter, 3, CacheUse::Bypass)
                    .expect("load filter");
                block.block.filter().expect("filter block").bits.len()
            })
            .sum();
        let exact = 15_000 * 10 / 8;
        assert!(
            filter_bytes >= exact && filter_bytes <= exact + 8 * body.partitions.len(),
            "15,000 rows took {filter_bytes} bytes of filter; 10 bits a row is {exact}"
        );
        for i in (0..15_000).step_by(499) {
            assert!(
                out.get(&realm, format!("key-{i:08}").as_bytes())
                    .expect("get")
                    .is_some(),
                "row {i}"
            );
        }
    }

    #[test]
    fn compaction_merges_deduplicates_and_removes_tombstones() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        let sst1_path = dir.path().join("sst1.sst");
        let entries1 = vec![
            (
                CompositeKey::new(realm.clone(), b"key1".to_vec()),
                MemtableValue::Data(b"v1-old".to_vec()),
            ),
            (
                CompositeKey::new(realm.clone(), b"key2".to_vec()),
                MemtableValue::Data(b"v2".to_vec()),
            ),
            (
                CompositeKey::new(realm.clone(), b"key3".to_vec()),
                MemtableValue::Data(b"v3".to_vec()),
            ),
        ];
        let (dek1, enc1) = test_encryption_context();
        SstWriter::write_sst(&sst1_path, &entries1, 1, &dek1, &enc1).expect("write sst1");

        let sst2_path = dir.path().join("sst2.sst");
        let entries2 = vec![
            (
                CompositeKey::new(realm.clone(), b"key1".to_vec()),
                MemtableValue::Data(b"v1-new".to_vec()),
            ),
            (
                CompositeKey::new(realm.clone(), b"key3".to_vec()),
                MemtableValue::Tombstone,
            ),
        ];
        let (dek2, enc2) = test_encryption_context();
        SstWriter::write_sst(&sst2_path, &entries2, 2, &dek2, &enc2).expect("write sst2");

        let reader1 = SstReader::open(&sst1_path, 1, &dek1).expect("open sst1");
        let reader2 = SstReader::open(&sst2_path, 2, &dek2).expect("open sst2");
        let output_path = dir.path().join("compacted.sst");
        let (dek_out, enc_out) = test_encryption_context();
        let metadata =
            compact(&[&reader1, &reader2], &output_path, 3, &dek_out, &enc_out).expect("compact");

        assert_eq!(metadata.entry_count, 2);

        let compacted = SstReader::open(&output_path, 3, &dek_out).expect("open compacted");
        let all = compacted.iter_all().expect("iter_all");

        assert_eq!(all.len(), 2);
        assert_eq!(all[0].0.key(), b"key1");
        assert_eq!(all[0].1, MemtableValue::Data(b"v1-new".to_vec()));
        assert_eq!(all[1].0.key(), b"key2");
        assert_eq!(all[1].1, MemtableValue::Data(b"v2".to_vec()));
    }

    #[test]
    fn streaming_compaction_merges_correctly_across_many_blocks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let key = |i: usize| CompositeKey::new(realm.clone(), format!("key{i:06}").into_bytes());
        const N: usize = 2000;

        let mut old_entries: Vec<(CompositeKey, MemtableValue)> = (0..N)
            .map(|i| (key(i), MemtableValue::Data(format!("old-{i}").into_bytes())))
            .collect();
        old_entries.sort_by(|a, b| a.0.cmp(&b.0));
        let (dek_old, enc_old) = test_encryption_context();
        let old_path = dir.path().join("old.sst");
        SstWriter::write_sst(&old_path, &old_entries, 1, &dek_old, &enc_old).expect("write old");

        let mut new_entries: Vec<(CompositeKey, MemtableValue)> = (0..N)
            .filter_map(|i| {
                if i % 10 == 0 {
                    Some((key(i), MemtableValue::Tombstone))
                } else if i % 2 == 0 {
                    Some((key(i), MemtableValue::Data(format!("new-{i}").into_bytes())))
                } else {
                    None
                }
            })
            .collect();
        new_entries.sort_by(|a, b| a.0.cmp(&b.0));
        let (dek_new, enc_new) = test_encryption_context();
        let new_path = dir.path().join("new.sst");
        SstWriter::write_sst(&new_path, &new_entries, 2, &dek_new, &enc_new).expect("write new");

        let old_reader = SstReader::open(&old_path, 1, &dek_old).expect("open old");
        let new_reader = SstReader::open(&new_path, 2, &dek_new).expect("open new");
        assert!(
            data_blocks(&old_reader).len() > 1,
            "corpus must span multiple blocks"
        );

        let (dek_out, enc_out) = test_encryption_context();
        let out_path = dir.path().join("compacted.sst");
        let meta = compact(
            &[&old_reader, &new_reader],
            &out_path,
            3,
            &dek_out,
            &enc_out,
        )
        .expect("compact");

        let expected: Vec<(String, String)> = (0..N)
            .filter_map(|i| {
                if i % 10 == 0 {
                    None
                } else if i % 2 == 0 {
                    Some((format!("key{i:06}"), format!("new-{i}")))
                } else {
                    Some((format!("key{i:06}"), format!("old-{i}")))
                }
            })
            .collect();
        assert_eq!(meta.entry_count as usize, expected.len());

        let compacted = SstReader::open(&out_path, 3, &dek_out).expect("open compacted");
        let all = compacted.iter_all().expect("iter_all");
        assert_eq!(all.len(), expected.len());
        for (i, (got, (exp_key, exp_val))) in all.iter().zip(expected.iter()).enumerate() {
            assert_eq!(got.0.key(), exp_key.as_bytes(), "key order mismatch at {i}");
            assert_eq!(
                got.1,
                MemtableValue::Data(exp_val.clone().into_bytes()),
                "value mismatch at {i}"
            );
        }
        for w in all.windows(2) {
            assert!(w[0].0 < w[1].0, "entries not strictly sorted");
        }

        assert!(
            compacted.get(&realm, b"key000010").expect("get").is_none(),
            "deleted key must be absent"
        );
        assert_eq!(
            compacted.get(&realm, b"key000002").expect("get"),
            Some(MemtableValue::Data(b"new-2".to_vec())),
            "even key overwritten by newer SST"
        );
        assert_eq!(
            compacted.get(&realm, b"key001997").expect("get"),
            Some(MemtableValue::Data(b"old-1997".to_vec())),
            "odd key retained from older SST"
        );
    }

    #[test]
    fn streaming_partial_compaction_preserves_tombstones_across_blocks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let key = |i: usize| CompositeKey::new(realm.clone(), format!("key{i:06}").into_bytes());
        const N: usize = 1500;

        let mut a: Vec<(CompositeKey, MemtableValue)> = (0..N)
            .map(|i| (key(i), MemtableValue::Data(format!("a-{i}").into_bytes())))
            .collect();
        a.sort_by(|x, y| x.0.cmp(&y.0));
        let (dek_a, enc_a) = test_encryption_context();
        let a_path = dir.path().join("a.sst");
        SstWriter::write_sst(&a_path, &a, 5, &dek_a, &enc_a).expect("write a");

        let mut b: Vec<(CompositeKey, MemtableValue)> = (0..N)
            .filter(|i| i % 7 == 0)
            .map(|i| (key(i), MemtableValue::Tombstone))
            .collect();
        b.sort_by(|x, y| x.0.cmp(&y.0));
        let (dek_b, enc_b) = test_encryption_context();
        let b_path = dir.path().join("b.sst");
        SstWriter::write_sst(&b_path, &b, 6, &dek_b, &enc_b).expect("write b");

        let reader_a = SstReader::open(&a_path, 5, &dek_a).expect("open a");
        let reader_b = SstReader::open(&b_path, 6, &dek_b).expect("open b");
        let (dek_out, enc_out) = test_encryption_context();
        let out_path = dir.path().join("partial.sst");
        compact_with_fs_opts(
            &[&reader_a, &reader_b],
            &out_path,
            &RealFs,
            6,
            &dek_out,
            &enc_out,
            false,
        )
        .expect("partial compact");

        let compacted = SstReader::open(&out_path, 6, &dek_out).expect("open partial");
        assert_eq!(
            compacted.get(&realm, b"key000007").expect("get"),
            Some(MemtableValue::Tombstone),
            "tombstone must be preserved in a partial merge"
        );
        assert_eq!(
            compacted.get(&realm, b"key001400").expect("get"),
            Some(MemtableValue::Tombstone),
            "tombstone in a late block must be preserved too"
        );
        assert_eq!(
            compacted.get(&realm, b"key000008").expect("get"),
            Some(MemtableValue::Data(b"a-8".to_vec())),
        );
    }

    #[test]
    fn streaming_compaction_holds_bounded_entries_regardless_of_corpus() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let key = |i: usize| CompositeKey::new(realm.clone(), format!("key{i:06}").into_bytes());
        const N: usize = 4000;

        let mut a_entries: Vec<(CompositeKey, MemtableValue)> = (0..N)
            .step_by(2)
            .map(|i| (key(i), MemtableValue::Data(format!("a-{i}").into_bytes())))
            .collect();
        a_entries.sort_by(|x, y| x.0.cmp(&y.0));
        let (dek_a, enc_a) = test_encryption_context();
        let a_path = dir.path().join("a.sst");
        SstWriter::write_sst(&a_path, &a_entries, 1, &dek_a, &enc_a).expect("write a");

        let mut b_entries: Vec<(CompositeKey, MemtableValue)> = (1..N)
            .step_by(2)
            .map(|i| (key(i), MemtableValue::Data(format!("b-{i}").into_bytes())))
            .collect();
        b_entries.sort_by(|x, y| x.0.cmp(&y.0));
        let (dek_b, enc_b) = test_encryption_context();
        let b_path = dir.path().join("b.sst");
        SstWriter::write_sst(&b_path, &b_entries, 2, &dek_b, &enc_b).expect("write b");

        let reader_a = SstReader::open(&a_path, 1, &dek_a).expect("open a");
        let reader_b = SstReader::open(&b_path, 2, &dek_b).expect("open b");

        let max_block_entries = |reader: &SstReader| -> usize {
            let blocks = data_blocks(reader);
            assert!(
                blocks.len() >= 8,
                "corpus must span many blocks (got {})",
                blocks.len()
            );
            blocks
                .iter()
                .map(|b| b.block.data().expect("data block").len())
                .max()
                .unwrap_or(0)
        };
        let block_cap = max_block_entries(&reader_a).max(max_block_entries(&reader_b));

        let inputs = [&reader_a, &reader_b];
        let bound = block_cap * (inputs.len() + 1);

        let mut merge = KMergeIter::new(&inputs);
        let mut produced = 0usize;
        let mut peak = 0usize;
        while let Some(item) = merge.next() {
            item.expect("merge item");
            produced += 1;
            let resident: usize = merge.cursors.iter().map(|c| c.buf.len()).sum();
            peak = peak.max(resident);
            assert!(
                resident <= bound,
                "streaming merge held {resident} entries (> bound {bound} = \
                 {block_cap} block × {} inputs + 1); compaction is materialising \
                 more than O(#inputs × block) — the HEA-1922 streaming property \
                 is broken",
                inputs.len()
            );
        }

        assert_eq!(produced, N, "merge must yield every key exactly once");
        assert!(
            peak < N / 4,
            "peak residency {peak} is not meaningfully below corpus {N}; the \
             bound would not distinguish streaming from an eager merge"
        );
    }

    #[test]
    fn may_contain_prunes_keys_outside_range() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("range.sst");
        let realm = RealmId::generate();

        let entries = vec![
            (
                CompositeKey::new(realm.clone(), b"key1".to_vec()),
                MemtableValue::Data(b"v1".to_vec()),
            ),
            (
                CompositeKey::new(realm.clone(), b"key3".to_vec()),
                MemtableValue::Data(b"v3".to_vec()),
            ),
        ];
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

        assert!(!reader.may_contain(&realm, b"key0"), "below min pruned");
        assert!(!reader.may_contain(&realm, b"key9"), "above max pruned");
        assert!(reader.may_contain(&realm, b"key1"), "min boundary kept");
        assert!(reader.may_contain(&realm, b"key3"), "max boundary kept");
        assert!(reader.may_contain(&realm, b"key2"), "interior kept");

        let other = RealmId::generate();
        assert!(!reader.may_contain(&other, b"key2"));

        assert!(reader.get(&realm, b"key9").expect("get").is_none());
    }

    #[test]
    fn empty_sst_never_contains_or_overlaps() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("empty_range.sst");
        let entries: Vec<(CompositeKey, MemtableValue)> = vec![];
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

        let realm = RealmId::generate();
        assert!(!reader.may_contain(&realm, b"anything"));
        assert!(!reader.overlaps_range(&realm, b"a", b"z"));
    }

    #[test]
    fn overlaps_range_prunes_disjoint_scan_windows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("scan_range.sst");
        let realm = RealmId::generate();

        let entries = vec![
            (
                CompositeKey::new(realm.clone(), b"key3".to_vec()),
                MemtableValue::Data(b"v3".to_vec()),
            ),
            (
                CompositeKey::new(realm.clone(), b"key6".to_vec()),
                MemtableValue::Data(b"v6".to_vec()),
            ),
        ];
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

        assert!(!reader.overlaps_range(&realm, b"key0", b"key3"));
        assert!(!reader.overlaps_range(&realm, b"key7", b"key9"));
        assert!(reader.overlaps_range(&realm, b"key0", b"key4"));
        assert!(reader.overlaps_range(&realm, b"key5", b"key9"));

        assert_eq!(
            reader
                .range_scan(&realm, b"key7", b"key9")
                .expect("range_scan"),
            [] as [(std::vec::Vec<u8>, crate::storage::memtable::MemtableValue); 0]
        );
        assert_eq!(
            reader
                .range_scan(&realm, b"key0", b"zzz")
                .expect("range_scan")
                .len(),
            2
        );
    }

    #[test]
    fn empty_memtable_flush_produces_valid_sst() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("empty.sst");

        let entries: Vec<(CompositeKey, MemtableValue)> = vec![];
        let (dek, enc_header) = test_encryption_context();
        let metadata =
            SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

        assert_eq!(metadata.entry_count, 0);

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        assert_eq!(reader.entry_count(), 0);
        assert_eq!(
            reader.iter_all().expect("iter_all"),
            [] as [(
                crate::storage::memtable::CompositeKey,
                crate::storage::memtable::MemtableValue
            ); 0]
        );
    }

    #[test]
    fn wrong_dek_fails_decryption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("wrong_dek.sst");

        let realm = RealmId::generate();
        let entries = vec![(
            CompositeKey::new(realm, b"key1".to_vec()),
            MemtableValue::Data(b"val1".to_vec()),
        )];
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

        let wrong_dek = encryption::generate_dek().expect("wrong dek");
        let result = SstReader::open(&sst_path, 1, &wrong_dek);

        assert!(result.is_err());
    }

    #[test]
    fn wrong_sst_number_fails_decryption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("wrong_num.sst");

        let realm = RealmId::generate();
        let entries = vec![(
            CompositeKey::new(realm, b"key1".to_vec()),
            MemtableValue::Data(b"val1".to_vec()),
        )];
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 42, &dek, &enc_header).expect("write_sst");

        let result = SstReader::open(&sst_path, 99, &dek);

        assert!(result.is_err());
    }

    #[test]
    fn corruption_in_ciphertext_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("corrupt.sst");

        let realm = RealmId::generate();
        let entries = vec![(
            CompositeKey::new(realm.clone(), b"key1".to_vec()),
            MemtableValue::Data(b"val1".to_vec()),
        )];
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

        let mut raw = std::fs::read(&sst_path).expect("read");
        raw[TOTAL_HEADER_SIZE + 1] ^= 0xFF;
        std::fs::write(&sst_path, &raw).expect("write corrupt");

        let result = SstReader::open(&sst_path, 1, &dek);
        let is_err = result.is_err() || result.expect("open").get(&realm, b"key1").is_err();
        assert!(is_err, "corrupt block must surface an error on read");
    }

    #[test]
    fn invalid_magic_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("bad_magic.sst");

        let realm = RealmId::generate();
        let entries = vec![(
            CompositeKey::new(realm, b"k".to_vec()),
            MemtableValue::Data(b"v".to_vec()),
        )];
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

        let mut raw = std::fs::read(&sst_path).expect("read");
        raw[0..4].copy_from_slice(b"BAAD");
        std::fs::write(&sst_path, &raw).expect("write");

        let result = SstReader::open(&sst_path, 1, &dek);
        assert!(matches!(result, Err(StorageError::InvalidSstFormat { .. })));
    }

    #[test]
    fn realm_isolation_in_reader() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("multi_realm.sst");

        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();

        let mt = Memtable::new(MemtableConfig::default());
        mt.put(&realm_a, b"a-key1", b"a-val1").expect("put");
        mt.put(&realm_a, b"a-key2", b"a-val2").expect("put");
        mt.put(&realm_b, b"b-key1", b"b-val1").expect("put");

        let entries = mt.iter_all();
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

        let a_entries = reader.iter_realm(&realm_a).expect("iter_realm");
        assert_eq!(a_entries.len(), 2);
        for (k, _) in &a_entries {
            assert!(k.starts_with(b"a-key"), "unexpected key: {k:?}");
        }

        let b_entries = reader.iter_realm(&realm_b).expect("iter_realm");
        assert_eq!(b_entries.len(), 1);
        assert_eq!(b_entries[0].0, b"b-key1".to_vec());

        let ghost = RealmId::generate();
        assert_eq!(
            reader.iter_realm(&ghost).expect("iter_realm"),
            [] as [(std::vec::Vec<u8>, crate::storage::memtable::MemtableValue); 0]
        );
    }

    #[test]
    fn compaction_all_tombstones_produces_empty_sst() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        let sst_path = dir.path().join("tombstones.sst");
        let entries = vec![
            (
                CompositeKey::new(realm.clone(), b"k1".to_vec()),
                MemtableValue::Tombstone,
            ),
            (
                CompositeKey::new(realm, b"k2".to_vec()),
                MemtableValue::Tombstone,
            ),
        ];
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        let output_path = dir.path().join("compacted.sst");
        let (dek_out, enc_out) = test_encryption_context();
        let metadata = compact(&[&reader], &output_path, 2, &dek_out, &enc_out).expect("compact");

        assert_eq!(metadata.entry_count, 0);
        let compacted = SstReader::open(&output_path, 2, &dek_out).expect("open compacted");
        assert_eq!(
            compacted.iter_all().expect("iter_all"),
            [] as [(
                crate::storage::memtable::CompositeKey,
                crate::storage::memtable::MemtableValue
            ); 0]
        );
    }

    #[test]
    fn bloom_filter_unit_insert_and_query() {
        let realm = RealmId::generate();
        let entries: Vec<(CompositeKey, MemtableValue)> = (0u32..50)
            .map(|i| {
                let key = format!("k{i:04}").into_bytes();
                (
                    CompositeKey::new(realm.clone(), key),
                    MemtableValue::Data(vec![i as u8]),
                )
            })
            .collect();

        let filter = BloomFilter::build(&entries);
        assert!(
            !filter.bits.is_empty(),
            "non-empty entry set must produce a filter"
        );

        for (key, _) in &entries {
            assert!(
                filter.might_contain(key.realm_id(), key.key()),
                "false negative for key {:?} — silent data loss",
                key.key()
            );
        }
    }

    #[test]
    fn bloom_filter_rejects_different_realm_same_key_bytes() {
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();

        let hashes_a = bloom_hashes(&realm_a, b"shared-key");
        let hashes_b = bloom_hashes(&realm_b, b"shared-key");
        assert_ne!(
            hashes_a, hashes_b,
            "realm must participate in the bloom hash — identical key bytes in \
             different realms must not hash to the same probe positions"
        );

        let filter = BloomFilter::build(&[(
            CompositeKey::new(realm_a.clone(), b"shared-key".to_vec()),
            MemtableValue::Data(b"v".to_vec()),
        )]);
        assert!(
            filter.might_contain(&realm_a, b"shared-key"),
            "the inserted realm/key must never be a false negative"
        );
    }

    #[test]
    fn bloom_filter_empty_entries_is_empty_and_permissive() {
        let filter = BloomFilter::build(&[]);
        assert_eq!(filter.bits, [] as [u8; 0]);
        let realm = RealmId::generate();
        assert!(filter.might_contain(&realm, b"any-key"));
    }

    #[test]
    fn bloom_filter_survives_sst_write_and_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("bloom_reopen.sst");
        let realm = RealmId::generate();

        let entries: Vec<(CompositeKey, MemtableValue)> = (0u32..200)
            .map(|i| {
                let key = format!("user:{i:08}").into_bytes();
                (
                    CompositeKey::new(realm.clone(), key),
                    MemtableValue::Data(vec![42u8; 16]),
                )
            })
            .collect();

        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("reopen");

        assert!(
            !partitions(&reader).is_empty()
                && partitions(&reader).iter().all(|p| p.filter.is_some()),
            "every partition of a new SST must have its Bloom filter after reopen"
        );

        for (key, _) in &entries {
            assert!(
                reader
                    .get(key.realm_id(), key.key())
                    .expect("get")
                    .is_some(),
                "bloom filter false negative after reopen for key {:?}",
                key.key()
            );
        }
        assert!(reader
            .get(&realm, b"totally-absent")
            .expect("get")
            .is_none());
    }

    #[test]
    fn sst_get_bloom_rejects_wrong_realm_without_false_negative() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("reject.sst");
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();

        let entries = vec![(
            CompositeKey::new(realm_a.clone(), b"key1".to_vec()),
            MemtableValue::Data(b"value".to_vec()),
        )];
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

        assert!(reader.get(&realm_a, b"key1").expect("get").is_some());
        assert!(reader.get(&realm_b, b"key1").expect("get").is_none());
    }

    use proptest::prelude::*;

    proptest! {
        #[test]
        fn proptest_bloom_no_false_negatives(
            keys in prop::collection::vec(
                prop::collection::vec(any::<u8>(), 1..64usize),
                1..200usize,
            )
        ) {
            let realm = RealmId::generate();
            let entries: Vec<(CompositeKey, MemtableValue)> = keys
                .into_iter()
                .map(|key| (CompositeKey::new(realm.clone(), key), MemtableValue::Data(vec![0u8])))
                .collect();

            let filter = BloomFilter::build(&entries);
            for (ck, _) in &entries {
                prop_assert!(
                    filter.might_contain(ck.realm_id(), ck.key()),
                    "false negative for key {:?}",
                    ck.key()
                );
            }
        }
    }

    #[test]
    fn compaction_single_sst_input_preserves_live_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        let sst_path = dir.path().join("single.sst");
        let entries = vec![
            (
                CompositeKey::new(realm.clone(), b"k1".to_vec()),
                MemtableValue::Data(b"v1".to_vec()),
            ),
            (
                CompositeKey::new(realm.clone(), b"k2".to_vec()),
                MemtableValue::Tombstone,
            ),
            (
                CompositeKey::new(realm, b"k3".to_vec()),
                MemtableValue::Data(b"v3".to_vec()),
            ),
        ];
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        let output_path = dir.path().join("compacted.sst");
        let (dek_out, enc_out) = test_encryption_context();
        let metadata = compact(&[&reader], &output_path, 2, &dek_out, &enc_out).expect("compact");

        assert_eq!(metadata.entry_count, 2);
        let compacted = SstReader::open(&output_path, 2, &dek_out).expect("open compacted");
        let all = compacted.iter_all().expect("iter_all");
        assert_eq!(all[0].0.key(), b"k1");
        assert_eq!(all[1].0.key(), b"k3");
    }

    #[test]
    fn point_lookup_and_range_scan_over_sst() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("lookup.sst");
        let realm = RealmId::generate();

        let mt = Memtable::new(MemtableConfig::default());
        mt.put(&realm, b"apple", b"v-apple").expect("put");
        mt.put(&realm, b"banana", b"v-banana").expect("put");
        mt.put(&realm, b"cherry", b"v-cherry").expect("put");
        mt.put(&realm, b"date", b"v-date").expect("put");
        mt.put(&realm, b"elderberry", b"v-elder").expect("put");
        mt.delete(&realm, b"fig").expect("delete");

        let entries = mt.iter_all();
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

        assert_eq!(
            reader.get(&realm, b"banana").expect("get"),
            Some(MemtableValue::Data(b"v-banana".to_vec()))
        );
        assert_eq!(reader.get(&realm, b"grape").expect("get"), None);
        assert_eq!(
            reader.get(&realm, b"fig").expect("get"),
            Some(MemtableValue::Tombstone)
        );

        let range = reader
            .range_scan(&realm, b"banana", b"date")
            .expect("range");
        assert_eq!(range.len(), 2);
        assert_eq!(range[0].0, b"banana".to_vec());
        assert_eq!(range[1].0, b"cherry".to_vec());

        let ghost = RealmId::generate();
        assert_eq!(
            reader.range_scan(&ghost, b"a", b"z").expect("range"),
            [] as [(std::vec::Vec<u8>, crate::storage::memtable::MemtableValue); 0]
        );
        assert_eq!(reader.get(&ghost, b"apple").expect("get"), None);

        let realm_entries = reader.iter_realm(&realm).expect("iter_realm");
        assert_eq!(realm_entries.len(), 6);
    }

    struct ByteCountingFs {
        inner: crate::storage::fs::RealFs,
        whole_file_bytes: std::sync::atomic::AtomicUsize,
        prefix_bytes: std::sync::atomic::AtomicUsize,
    }

    impl ByteCountingFs {
        fn new() -> Self {
            Self {
                inner: crate::storage::fs::RealFs,
                whole_file_bytes: std::sync::atomic::AtomicUsize::new(0),
                prefix_bytes: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl Fs for ByteCountingFs {
        fn open_append(&self, path: &Path) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
            self.inner.open_append(path)
        }
        fn create(&self, path: &Path) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
            self.inner.create(path)
        }
        fn open_read(&self, path: &Path) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
            self.inner.open_read(path)
        }
        fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
            let data = self.inner.read(path)?;
            self.whole_file_bytes
                .fetch_add(data.len(), std::sync::atomic::Ordering::Relaxed);
            Ok(data)
        }
        fn read_prefix(&self, path: &Path, len: usize) -> std::io::Result<Vec<u8>> {
            let data = self.inner.read_prefix(path, len)?;
            self.prefix_bytes
                .fetch_add(data.len(), std::sync::atomic::Ordering::Relaxed);
            Ok(data)
        }
        fn write(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
            self.inner.write(path, data)
        }
        fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
            self.inner.create_dir_all(path)
        }
        fn read_dir(&self, path: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
            self.inner.read_dir(path)
        }
        fn remove_file(&self, path: &Path) -> std::io::Result<()> {
            self.inner.remove_file(path)
        }
        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.inner.rename(from, to)
        }
        fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
            self.inner.sync_dir(dir)
        }
    }

    #[test]
    fn read_encryption_header_reads_only_the_header() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("big.sst");

        let realm = RealmId::generate();
        let value = vec![b'v'; 4096];
        let entries: Vec<_> = (0..256)
            .map(|i| {
                (
                    CompositeKey::new(realm.clone(), format!("key{i:04}").into_bytes()),
                    MemtableValue::Data(value.clone()),
                )
            })
            .collect();
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

        let file_len = std::fs::metadata(&sst_path).expect("metadata").len() as usize;
        assert!(
            file_len > 512 * 1024,
            "the fixture must be large enough for the difference to matter, got {file_len} bytes"
        );

        let fs = ByteCountingFs::new();
        let (_kek_id, _hdr) = read_encryption_header(&sst_path, &fs).expect("read header");

        let whole = fs
            .whole_file_bytes
            .load(std::sync::atomic::Ordering::Relaxed);
        let prefix = fs.prefix_bytes.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            whole, 0,
            "reading a {TOTAL_HEADER_SIZE}-byte header must not read the whole file"
        );
        assert!(
            prefix <= 4096,
            "header read took {prefix} bytes; it needs {TOTAL_HEADER_SIZE}"
        );
    }

    #[test]
    fn read_encryption_header_extracts_kek_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("enc_header.sst");

        let realm = RealmId::generate();
        let entries = vec![(
            CompositeKey::new(realm, b"key1".to_vec()),
            MemtableValue::Data(b"val1".to_vec()),
        )];
        let (dek, enc_header) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

        let (kek_id, _) = read_encryption_header(&sst_path, &RealFs).expect("read header");
        assert_eq!(kek_id, enc_header.kek_id);
    }

    fn fixed_entries(realm: &RealmId, n: u32) -> Vec<(CompositeKey, MemtableValue)> {
        (0..n)
            .map(|i| {
                (
                    CompositeKey::new(realm.clone(), format!("k{i:06}").into_bytes()),
                    MemtableValue::Data(vec![(i % 251) as u8; 80]),
                )
            })
            .collect()
    }

    fn read_v3_index(raw: &[u8], sst_number: u64, dek: &DataEncryptionKey) -> Vec<BlockIndexEntry> {
        let len = raw.len();
        let trailer = &raw[len - TRAILER_SIZE..];
        let footer_offset = u64::from_le_bytes(trailer[0..8].try_into().expect("off")) as usize;
        let footer_len = u32::from_le_bytes(trailer[8..12].try_into().expect("len")) as usize;
        let footer_ct = &raw[footer_offset..footer_offset + footer_len];
        let nonce = block_nonce(sst_number, SST_FOOTER_BLOCK_INDEX);
        let footer_plain =
            encryption::decrypt_section(footer_ct, dek, &nonce, &nonce).expect("decrypt footer");
        let (index, _, _) = SstReader::parse_v3_footer(&footer_plain).expect("parse footer");
        index
    }

    #[test]
    fn v3_multi_block_round_trip_all_keys_and_tombstones() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("multi.sst");
        let realm = RealmId::generate();

        let mut entries = fixed_entries(&realm, 400);
        entries.push((
            CompositeKey::new(realm.clone(), b"k999999".to_vec()),
            MemtableValue::Tombstone,
        ));
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let (dek, enc) = test_encryption_context();
        write_v3_for_test(&sst_path, &entries, 1, &dek, &enc);

        let raw = std::fs::read(&sst_path).expect("read");
        assert_eq!(&raw[0..4], b"HSS3");
        let index = read_v3_index(&raw, 1, &dek);
        assert!(
            index.len() >= 3,
            "expected several blocks, got {}",
            index.len()
        );

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        for (k, v) in &entries {
            assert_eq!(
                reader.get(k.realm_id(), k.key()).expect("get").as_ref(),
                Some(v),
                "key {:?} not read back correctly",
                k.key()
            );
        }
        assert_eq!(
            reader.get(&realm, b"k999999").expect("get"),
            Some(MemtableValue::Tombstone)
        );
        assert_eq!(reader.iter_all().expect("iter_all").len(), entries.len());
    }

    #[test]
    fn v3_block_tamper_fails_aead_no_panic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("tamper.sst");
        let realm = RealmId::generate();
        let entries = fixed_entries(&realm, 200);
        let (dek, enc) = test_encryption_context();
        write_v3_for_test(&sst_path, &entries, 1, &dek, &enc);

        let mut raw = std::fs::read(&sst_path).expect("read");
        let index = read_v3_index(&raw, 1, &dek);
        let off0 = index[0].file_offset as usize;
        raw[off0 + 3] ^= 0xFF;
        std::fs::write(&sst_path, &raw).expect("rewrite");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        let first_key = entries[0].0.key().to_vec();
        let result = reader.get(&realm, &first_key);
        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "tampered block must surface a crypto error, got {result:?}"
        );
    }

    #[test]
    fn v3_block_swap_forgery_fails_position_binding() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("swap.sst");
        let realm = RealmId::generate();
        let entries = fixed_entries(&realm, 400);
        let (dek, enc) = test_encryption_context();
        write_v3_for_test(&sst_path, &entries, 1, &dek, &enc);

        let mut raw = std::fs::read(&sst_path).expect("read");
        let index = read_v3_index(&raw, 1, &dek);
        assert!(index.len() >= 3);
        assert_eq!(
            index[0].ciphertext_len, index[1].ciphertext_len,
            "test needs equal-length blocks for a clean splice"
        );
        let (off0, len0) = (
            index[0].file_offset as usize,
            index[0].ciphertext_len as usize,
        );
        let off1 = index[1].file_offset as usize;
        let block0 = raw[off0..off0 + len0].to_vec();
        raw[off1..off1 + len0].copy_from_slice(&block0);
        std::fs::write(&sst_path, &raw).expect("rewrite");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        let block1_key = index[1].first_key.key().to_vec();
        let result = reader.get(&realm, &block1_key);
        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "block-swap must fail position binding, got {result:?}"
        );
    }

    fn write_either(
        v3: bool,
        path: &Path,
        entries: &[(CompositeKey, MemtableValue)],
        sst_number: u64,
        dek: &DataEncryptionKey,
        enc: &EncryptionHeader,
    ) {
        if v3 {
            write_v3_for_test(path, entries, sst_number, dek, enc);
        } else {
            SstWriter::write_sst(path, entries, sst_number, dek, enc).expect("write v4");
        }
    }

    fn stored(piece: &Piece) -> BlockHandle {
        match piece {
            Piece::Stored(handle) => *handle,
            Piece::Pinned(_) => panic!("expected a v4 piece stored in the file"),
        }
    }

    const PARTITIONED_ROWS: u32 = 40_000;

    fn realms_of(entries: &[(CompositeKey, MemtableValue)]) -> Vec<RealmId> {
        let mut realms: Vec<RealmId> = entries.iter().map(|(k, _)| k.realm_id().clone()).collect();
        realms.dedup();
        realms
    }

    fn edge_realms() -> Vec<RealmId> {
        [0_u128, 1, 2, 0x4000, 0x4001, u128::MAX - 1, u128::MAX]
            .into_iter()
            .map(|n| RealmId::new(Uuid::from_u128(n)))
            .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        fn proptest_realm_ids_match_a_full_read(
            rows in prop::collection::vec((0..7_usize, 0..400_u32, any::<bool>()), 0..1_500),
            v3 in any::<bool>(),
        ) {
            let realms = edge_realms();
            let mut map = std::collections::BTreeMap::new();
            for (realm, key, tombstone) in rows {
                let value = if tombstone {
                    MemtableValue::Tombstone
                } else {
                    MemtableValue::Data(vec![b'v'; 120])
                };
                map.insert(
                    CompositeKey::new(realms[realm].clone(), format!("k{key:05}").into_bytes()),
                    value,
                );
            }
            let entries: Vec<_> = map.into_iter().collect();
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("realms.sst");
            let (dek, enc) = test_encryption_context();
            write_either(v3, &path, &entries, 1, &dek, &enc);
            let reader = SstReader::open(&path, 1, &dek).expect("open");
            prop_assert_eq!(reader.realm_ids().expect("realm_ids"), realms_of(&entries));
        }
    }

    #[test]
    fn realm_ids_across_partitions_reads_one_block_per_realm() {
        let realms = edge_realms();
        let mut entries = Vec::new();
        for realm in &realms {
            entries.extend(fixed_entries(realm, PARTITIONED_ROWS / 7));
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("partitioned-realms.sst");
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&path, &entries, 1, &dek, &enc).expect("write");
        let reader = SstReader::open(&path, 1, &dek).expect("open");
        assert!(
            partitions(&reader).len() >= 3,
            "precondition: {} partitions",
            partitions(&reader).len()
        );
        let blocks = data_blocks(&reader).len();

        let before = data_block_reads();
        assert_eq!(reader.realm_ids().expect("realm_ids"), realms);
        let reads = data_block_reads() - before;
        assert!(
            reads <= 2 * realms.len() as u64,
            "{reads} data blocks read for {} realms in a file of {blocks} blocks",
            realms.len()
        );
    }

    #[test]
    fn a_metadata_caching_lookup_caches_filter_and_index_blocks_but_no_data_block() {
        let realm = RealmId::new(Uuid::from_u128(0x905));
        let entries = fixed_entries(&realm, PARTITIONED_ROWS);
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("metadata-caching.sst");
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&path, &entries, 1, &dek, &enc).expect("write");
        let reader = SstReader::open(&path, 1, &dek).expect("open");
        let decrypted_since = |before: [u64; 3]| {
            let after = block_decrypts();
            [0, 1, 2].map(|kind| after[kind] - before[kind])
        };
        let present = b"k012345";
        let absent = b"k012345-absent";
        let expected = Some(entries[12_345].1.clone());

        let before = block_decrypts();
        assert_eq!(
            reader
                .get_caching_metadata(&realm, present, KeyHashes::new(&realm, present))
                .expect("get"),
            expected
        );
        assert_eq!(decrypted_since(before), [1, 1, 1], "first lookup");

        let before = block_decrypts();
        assert_eq!(
            reader
                .get_caching_metadata(&realm, present, KeyHashes::new(&realm, present))
                .expect("get"),
            expected
        );
        assert_eq!(decrypted_since(before), [0, 0, 1], "second lookup");

        let before = block_decrypts();
        assert_eq!(
            reader
                .get_caching_metadata(&realm, absent, KeyHashes::new(&realm, absent))
                .expect("get"),
            None
        );
        assert_eq!(decrypted_since(before), [0, 0, 0], "absent key");
    }

    #[test]
    fn realm_ids_of_a_v1_file() {
        let realms = edge_realms();
        let entries: Vec<_> = realms
            .iter()
            .flat_map(|realm| {
                [b"a".to_vec(), b"b".to_vec()].map(|key| {
                    (
                        CompositeKey::new(realm.clone(), key),
                        MemtableValue::Data(b"v".to_vec()),
                    )
                })
            })
            .collect();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("v1.sst");
        let (dek, enc) = test_encryption_context();
        write_v1_manual(&path, &entries, 1, &dek, &enc);
        let reader = SstReader::open(&path, 1, &dek).expect("open");
        assert_eq!(reader.realm_ids().expect("realm_ids"), realms);
    }

    #[test]
    fn v4_round_trip_across_partitions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("partitioned.sst");
        let realm = RealmId::generate();
        let mut entries = fixed_entries(&realm, PARTITIONED_ROWS);
        for (i, (_, value)) in entries.iter_mut().enumerate() {
            if i % 11 == 0 {
                *value = MemtableValue::Tombstone;
            }
        }
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        let parts = partitions(&reader);
        assert!(parts.len() >= 3, "precondition: {} partitions", parts.len());

        let boundaries: Vec<usize> = parts
            .iter()
            .map(|p| {
                entries
                    .iter()
                    .position(|(k, _)| k == &p.first_key)
                    .expect("a partition starts at a stored key")
            })
            .collect();
        assert_eq!(boundaries[0], 0);
        for &b in &boundaries[1..] {
            for (k, v) in &entries[b - 1..=b] {
                assert_eq!(reader.get(&realm, k.key()).expect("get").as_ref(), Some(v));
            }
        }
        for (k, v) in entries.iter().step_by(7) {
            assert_eq!(reader.get(&realm, k.key()).expect("get").as_ref(), Some(v));
        }
        for absent in [&b"a"[..], b"k000100x", b"z"] {
            assert_eq!(reader.get(&realm, absent).expect("get"), None, "{absent:?}");
        }
        assert_eq!(reader.iter_all().expect("iter_all"), entries);

        let b = boundaries[1];
        let (start, end) = (entries[b - 50].0.key(), entries[b + 50].0.key());
        let scanned = reader.range_scan(&realm, start, end).expect("scan");
        let expected: Vec<(Vec<u8>, MemtableValue)> = entries[b - 50..b + 50]
            .iter()
            .map(|(k, v)| (k.key().to_vec(), v.clone()))
            .collect();
        assert_eq!(scanned, expected);
        let mut cursor = reader.key_cursor(&realm, start, end).expect("cursor");
        let mut walked = Vec::new();
        while let Some((key, alive)) = cursor.current() {
            walked.push((key.to_vec(), alive));
            cursor.advance().expect("advance");
        }
        assert_eq!(
            walked,
            reader
                .range_scan_keys(&realm, start, end)
                .expect("scan keys")
        );
    }

    #[test]
    fn v4_index_and_filter_block_tamper_fails_aead_no_panic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("tamper_v4.sst");
        let realm = RealmId::generate();
        let entries = fixed_entries(&realm, PARTITIONED_ROWS);
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
        let (index0, filter1, key0, key1) = {
            let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
            let parts = partitions(&reader);
            (
                stored(&parts[0].index),
                stored(parts[1].filter.as_ref().expect("filter")),
                parts[0].first_key.key().to_vec(),
                parts[1].first_key.key().to_vec(),
            )
        };

        let mut raw = std::fs::read(&sst_path).expect("read");
        raw[index0.file_offset as usize + 3] ^= 0xFF;
        raw[filter1.file_offset as usize + 3] ^= 0xFF;
        std::fs::write(&sst_path, &raw).expect("rewrite");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        for key in [key0, key1] {
            let result = reader.get(&realm, &key);
            assert!(
                matches!(result, Err(StorageError::Crypto { .. })),
                "a tampered piece must surface a crypto error, got {result:?}"
            );
        }
    }

    #[test]
    fn v4_filter_block_swap_forgery_fails_position_binding() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("swap_v4.sst");
        let realm = RealmId::generate();
        let entries = fixed_entries(&realm, PARTITIONED_ROWS);
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
        let (filter0, filter1, key1) = {
            let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
            let parts = partitions(&reader);
            (
                stored(parts[0].filter.as_ref().expect("filter")),
                stored(parts[1].filter.as_ref().expect("filter")),
                parts[1].first_key.key().to_vec(),
            )
        };
        assert_eq!(
            filter0.ciphertext_len, filter1.ciphertext_len,
            "test needs equal-length filter blocks for a clean splice"
        );

        let mut raw = std::fs::read(&sst_path).expect("read");
        let (off0, off1) = (filter0.file_offset as usize, filter1.file_offset as usize);
        let len = filter0.ciphertext_len as usize;
        let block0 = raw[off0..off0 + len].to_vec();
        raw[off1..off1 + len].copy_from_slice(&block0);
        std::fs::write(&sst_path, &raw).expect("rewrite");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        let result = reader.get(&realm, &key1);
        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "a filter block moved to another partition must fail, got {result:?}"
        );
    }

    #[test]
    fn truncated_v3_and_v4_files_are_clean_errors() {
        let realm = RealmId::generate();
        let entries = fixed_entries(&realm, 200);
        for v3 in [true, false] {
            let dir = tempfile::tempdir().expect("tempdir");
            let (dek, enc) = test_encryption_context();
            for cut in [TRAILER_SIZE + 8, 0] {
                let sst_path = dir.path().join(format!("trunc_{v3}_{cut}.sst"));
                write_either(v3, &sst_path, &entries, 1, &dek, &enc);
                let mut raw = std::fs::read(&sst_path).expect("read");
                let keep = if cut == 0 {
                    TOTAL_HEADER_SIZE + 100
                } else {
                    raw.len() - cut
                };
                raw.truncate(keep);
                std::fs::write(&sst_path, &raw).expect("rewrite");
                let result = SstReader::open(&sst_path, 1, &dek);
                assert!(
                    matches!(
                        result,
                        Err(StorageError::InvalidSstFormat { .. }
                            | StorageError::ChecksumMismatch { .. })
                    ),
                    "v3={v3}, cut={cut}: a truncated file must be a clean error, got {result:?}"
                );
            }
        }
    }

    #[test]
    fn v3_files_still_read_and_compact_into_v4() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let mut entries = fixed_entries(&realm, 2_000);
        entries[10].1 = MemtableValue::Tombstone;
        let (dek, enc) = test_encryption_context();
        let v3_path = dir.path().join("old.sst");
        write_v3_for_test(&v3_path, &entries, 1, &dek, &enc);
        assert_eq!(&std::fs::read(&v3_path).expect("read")[0..4], b"HSS3");
        let v3 = SstReader::open(&v3_path, 1, &dek).expect("open v3");
        for (k, v) in &entries {
            assert_eq!(v3.get(&realm, k.key()).expect("get").as_ref(), Some(v));
        }

        let out_path = dir.path().join("new.sst");
        compact(&[&v3], &out_path, 2, &dek, &enc).expect("compact");
        assert_eq!(&std::fs::read(&out_path).expect("read")[0..4], b"HSS4");
        let v4 = SstReader::open(&out_path, 2, &dek).expect("open v4");
        let live: Vec<_> = entries
            .iter()
            .filter(|(_, v)| matches!(v, MemtableValue::Data(_)))
            .cloned()
            .collect();
        assert_eq!(
            v4.iter_all().expect("iter_all"),
            live,
            "a full merge drops tombstones"
        );
    }

    fn write_v1_manual(
        path: &Path,
        entries: &[(CompositeKey, MemtableValue)],
        sst_number: u64,
        dek: &DataEncryptionKey,
        enc_header: &EncryptionHeader,
    ) {
        let mut plaintext = Vec::new();
        for (k, v) in entries {
            SstWriter::serialize_entry(&mut plaintext, k, v);
        }
        let crc = crc32fast::hash(&plaintext);
        let nonce = counter_nonce(sst_number);
        let aad = sst_number.to_le_bytes();
        let ct = encryption::encrypt_section(&plaintext, dek, &nonce, &aad).expect("encrypt");
        let mut out = Vec::new();
        out.extend_from_slice(SST_MAGIC);
        #[allow(clippy::cast_possible_truncation)]
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&enc_header.to_bytes());
        out.extend_from_slice(&ct);
        std::fs::write(path, &out).expect("write v1");
    }

    fn write_v2_manual(
        path: &Path,
        entries: &[(CompositeKey, MemtableValue)],
        sst_number: u64,
        dek: &DataEncryptionKey,
        enc_header: &EncryptionHeader,
    ) {
        let mut payload = Vec::new();
        for (k, v) in entries {
            SstWriter::serialize_entry(&mut payload, k, v);
        }
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&0u32.to_le_bytes());
        plaintext.extend_from_slice(&payload);
        let crc = crc32fast::hash(&plaintext);
        let nonce = counter_nonce(sst_number);
        let aad = sst_number.to_le_bytes();
        let ct = encryption::encrypt_section(&plaintext, dek, &nonce, &aad).expect("encrypt");
        let mut out = Vec::new();
        out.extend_from_slice(SST_MAGIC_V2);
        #[allow(clippy::cast_possible_truncation)]
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&enc_header.to_bytes());
        out.extend_from_slice(&ct);
        std::fs::write(path, &out).expect("write v2");
    }

    #[test]
    fn v2_tampered_entry_count_does_not_oversize_allocation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("bad_count_v2.sst");
        let realm = RealmId::generate();
        let entries = fixed_entries(&realm, 200);
        let (dek, enc) = test_encryption_context();
        write_v2_manual(&sst_path, &entries, 7, &dek, &enc);

        let mut raw = std::fs::read(&sst_path).expect("read");
        raw[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&sst_path, &raw).expect("rewrite");

        let err = SstReader::open(&sst_path, 7, &dek).expect_err("tampered count must be rejected");
        assert!(
            matches!(err, StorageError::InvalidSstFormat { ref reason }
                if reason.contains("entry count mismatch")),
            "expected a clean count-mismatch error, got: {err:?}"
        );
    }

    #[test]
    fn reversed_scan_window_on_a_legacy_eager_sst_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("reversed_v2.sst");
        let realm = RealmId::generate();
        let entries = fixed_entries(&realm, 200);
        let (dek, enc) = test_encryption_context();
        write_v2_manual(&sst_path, &entries, 7, &dek, &enc);
        let reader = SstReader::open(&sst_path, 7, &dek).expect("open");

        let err = reader
            .range_scan(&realm, b"k000150", b"k000050")
            .expect_err("reversed window must be refused");
        assert!(
            matches!(err, StorageError::InvalidRange),
            "expected InvalidRange, got: {err:?}"
        );
        let err = reader
            .range_scan_keys(&realm, b"k000150", b"k000050")
            .expect_err("reversed window must be refused");
        assert!(
            matches!(err, StorageError::InvalidRange),
            "expected InvalidRange, got: {err:?}"
        );

        assert_eq!(
            reader
                .range_scan(&realm, b"k000050", b"k000050")
                .expect("equal bounds are legal"),
            [] as [(std::vec::Vec<u8>, crate::storage::memtable::MemtableValue); 0]
        );
    }

    #[test]
    fn v1_and_v2_legacy_files_still_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let entries = vec![
            (
                CompositeKey::new(realm.clone(), b"alpha".to_vec()),
                MemtableValue::Data(b"a".to_vec()),
            ),
            (
                CompositeKey::new(realm.clone(), b"bravo".to_vec()),
                MemtableValue::Tombstone,
            ),
            (
                CompositeKey::new(realm.clone(), b"charlie".to_vec()),
                MemtableValue::Data(b"c".to_vec()),
            ),
        ];

        for (name, sst_num, write) in [
            (
                "legacy_v1.sst",
                1u64,
                write_v1_manual
                    as fn(
                        &Path,
                        &[(CompositeKey, MemtableValue)],
                        u64,
                        &DataEncryptionKey,
                        &EncryptionHeader,
                    ),
            ),
            ("legacy_v2.sst", 2u64, write_v2_manual),
        ] {
            let path = dir.path().join(name);
            let (dek, enc) = test_encryption_context();
            write(&path, &entries, sst_num, &dek, &enc);
            let reader = SstReader::open(&path, sst_num, &dek).expect("open legacy");
            assert_eq!(
                reader.get(&realm, b"alpha").expect("get"),
                Some(MemtableValue::Data(b"a".to_vec())),
                "{name}: alpha"
            );
            assert_eq!(
                reader.get(&realm, b"bravo").expect("get"),
                Some(MemtableValue::Tombstone),
                "{name}: bravo tombstone"
            );
            assert_eq!(
                reader.get(&realm, b"charlie").expect("get"),
                Some(MemtableValue::Data(b"c".to_vec())),
                "{name}: charlie"
            );
            assert_eq!(
                reader.get(&realm, b"absent").expect("get"),
                None,
                "{name}: absent"
            );
            assert_eq!(
                reader.iter_all().expect("iter_all").len(),
                3,
                "{name}: iter_all"
            );
        }
    }

    #[test]
    fn v3_tampered_entry_count_does_not_oversize_allocation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("bad_count.sst");
        let realm = RealmId::generate();
        let entries = fixed_entries(&realm, 200);
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");

        let mut raw = std::fs::read(&sst_path).expect("read");
        raw[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&sst_path, &raw).expect("rewrite");

        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        assert_eq!(reader.entry_count(), u32::MAX, "tampered count is loaded");

        let all = reader.iter_all().expect("iter_all");
        assert_eq!(all.len(), entries.len(), "real entries recovered");
        for (orig, got) in entries.iter().zip(all.iter()) {
            assert_eq!(orig, got);
        }
    }

    #[test]
    fn compaction_tampered_input_entry_count_does_not_oversize_allocation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let src_path = dir.path().join("tampered_input.sst");
        let entries = fixed_entries(&realm, 200);
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&src_path, &entries, 1, &dek, &enc).expect("write");

        let mut raw = std::fs::read(&src_path).expect("read");
        raw[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&src_path, &raw).expect("rewrite");

        let tampered = SstReader::open(&src_path, 1, &dek).expect("open");
        assert_eq!(tampered.entry_count(), u32::MAX, "tampered count is loaded");

        let (dek_out, enc_out) = test_encryption_context();
        let out_path = dir.path().join("compacted.sst");
        let meta = compact_with_fs_opts(
            &[&tampered],
            &out_path,
            &RealFs,
            2,
            &dek_out,
            &enc_out,
            true,
        )
        .expect("compaction must not abort on a tampered input count");

        assert_eq!(
            meta.entry_count as usize,
            entries.len(),
            "real count written"
        );
        let compacted = SstReader::open(&out_path, 2, &dek_out).expect("open compacted");
        let all = compacted.iter_all().expect("iter_all");
        assert_eq!(all.len(), entries.len(), "real entries recovered");
        for (orig, got) in entries.iter().zip(all.iter()) {
            assert_eq!(orig, got);
        }
    }

    #[test]
    fn v3_bounded_cache_reads_correctly_under_eviction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sst_path = dir.path().join("evict.sst");
        let realm = RealmId::generate();
        let entries = fixed_entries(&realm, 800);
        let (dek, enc) = test_encryption_context();
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");

        let cache = Arc::new(BlockCache::new(16 * 1024));
        let reader =
            SstReader::open_with_fs(&sst_path, &RealFs, 1, &dek, Arc::clone(&cache)).expect("open");

        for step in [1usize, 7, 13] {
            let mut i = 0usize;
            while i < entries.len() {
                let (k, v) = &entries[i];
                assert_eq!(
                    reader.get(k.realm_id(), k.key()).expect("get").as_ref(),
                    Some(v),
                    "wrong value for {:?} under eviction",
                    k.key()
                );
                i += step;
            }
        }
        assert!(
            cache.resident_bytes() <= 16 * 1024 + 16 * 4096,
            "cache residency {} exceeds cap + slack",
            cache.resident_bytes()
        );
    }

    fn walk_cursor(
        reader: &SstReader,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Vec<(Vec<u8>, bool)> {
        let mut cursor = reader.key_cursor(realm, start, end).expect("key_cursor");
        let mut out = Vec::new();
        while let Some((key, alive)) = cursor.current() {
            out.push((key.to_vec(), alive));
            cursor.advance().expect("advance");
        }
        out
    }

    #[test]
    fn key_cursor_walks_what_range_scan_keys_collects() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let other_realm = RealmId::generate();
        let mut entries = fixed_entries(&realm, 400);
        for (i, (_, value)) in entries.iter_mut().enumerate() {
            if i % 7 == 0 {
                *value = MemtableValue::Tombstone;
            }
        }
        let (dek, enc) = test_encryption_context();
        let blocked_path = dir.path().join("cursor_v3.sst");
        SstWriter::write_sst(&blocked_path, &entries, 1, &dek, &enc).expect("write v3");
        let eager_path = dir.path().join("cursor_v2.sst");
        write_v2_manual(&eager_path, &entries, 2, &dek, &enc);
        let blocked = SstReader::open(&blocked_path, 1, &dek).expect("open v3");
        let eager = SstReader::open(&eager_path, 2, &dek).expect("open v2");
        assert!(
            data_blocks(&blocked).len() > 3,
            "precondition: a blocked SST of several blocks"
        );
        assert!(
            matches!(eager.body, SstBody::Eager(_)),
            "precondition: eager"
        );

        let windows: [(&[u8], &[u8]); 6] = [
            (b"k", b"l"),
            (b"k000123", b"k000321"),
            (b"k000050", b"k000051"),
            (b"k000050", b"k000050"),
            (b"a", b"b"),
            (b"k000399", b"z"),
        ];
        for (kind, reader) in [("blocked", &blocked), ("eager", &eager)] {
            for (start, end) in windows {
                assert_eq!(
                    walk_cursor(reader, &realm, start, end),
                    reader
                        .range_scan_keys(&realm, start, end)
                        .expect("range_scan_keys"),
                    "window {:?}..{:?} on the {kind} SST",
                    String::from_utf8_lossy(start),
                    String::from_utf8_lossy(end),
                );
            }
            assert_eq!(walk_cursor(reader, &other_realm, b"k", b"l"), Vec::new());
            assert!(matches!(
                reader.key_cursor(&realm, b"k000150", b"k000050"),
                Err(StorageError::InvalidRange)
            ));
        }
    }

    struct SyncGapFs {
        inner: RealFs,
        max_gap: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl SyncGapFs {
        fn new() -> Self {
            Self {
                inner: RealFs,
                max_gap: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }
        }

        fn max_gap(&self) -> usize {
            self.max_gap.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    struct SyncGapFile {
        inner: Box<dyn FsFile>,
        unsynced: std::sync::atomic::AtomicUsize,
        max_gap: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl FsFile for SyncGapFile {
        fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
            self.inner.write_all(buf)?;
            let unsynced = self.unsynced.get_mut();
            *unsynced += buf.len();
            self.max_gap
                .fetch_max(*unsynced, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        fn read_to_end(&mut self, buf: &mut Vec<u8>) -> std::io::Result<usize> {
            self.inner.read_to_end(buf)
        }
        fn sync_all(&self) -> std::io::Result<()> {
            self.inner.sync_all()?;
            self.unsynced.store(0, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        fn sync_data(&self) -> std::io::Result<()> {
            self.inner.sync_data()?;
            self.unsynced.store(0, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
        fn set_len(&self, size: u64) -> std::io::Result<()> {
            self.inner.set_len(size)
        }
    }

    impl Fs for SyncGapFs {
        fn open_append(&self, path: &Path) -> std::io::Result<Box<dyn FsFile>> {
            self.inner.open_append(path)
        }
        fn create(&self, path: &Path) -> std::io::Result<Box<dyn FsFile>> {
            Ok(Box::new(SyncGapFile {
                inner: self.inner.create(path)?,
                unsynced: std::sync::atomic::AtomicUsize::new(0),
                max_gap: Arc::clone(&self.max_gap),
            }))
        }
        fn open_read(&self, path: &Path) -> std::io::Result<Box<dyn FsFile>> {
            self.inner.open_read(path)
        }
        fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
            self.inner.read(path)
        }
        fn read_prefix(&self, path: &Path, len: usize) -> std::io::Result<Vec<u8>> {
            self.inner.read_prefix(path, len)
        }
        fn write(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
            self.inner.write(path, data)
        }
        fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
            self.inner.create_dir_all(path)
        }
        fn read_dir(&self, path: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
            self.inner.read_dir(path)
        }
        fn remove_file(&self, path: &Path) -> std::io::Result<()> {
            self.inner.remove_file(path)
        }
        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.inner.rename(from, to)
        }
        fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
            self.inner.sync_dir(dir)
        }
    }

    fn four_sync_intervals_of_entries() -> Vec<(CompositeKey, MemtableValue)> {
        let realm = RealmId::generate();
        let value = vec![b'v'; 4096];
        (0..4 * SYNC_EVERY_BYTES / value.len())
            .map(|i| {
                (
                    CompositeKey::new(realm.clone(), format!("key{i:06}").into_bytes()),
                    MemtableValue::Data(value.clone()),
                )
            })
            .collect()
    }

    fn assert_synced_as_written(path: &Path, fs: &SyncGapFs) {
        let len = std::fs::metadata(path).expect("metadata").len();
        assert!(
            len >= 4 * SYNC_EVERY_BYTES as u64,
            "the fixture must span several sync intervals, got {len} bytes"
        );
        let gap = fs.max_gap();
        assert!(
            gap <= SYNC_EVERY_BYTES + 2 * WRITE_CHUNK_BYTES,
            "{gap} bytes went to the file between two syncs"
        );
    }

    #[test]
    fn the_compaction_writer_syncs_as_it_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("000001.sst");
        let fs = SyncGapFs::new();
        let (dek, enc_header) = test_encryption_context();
        let entries = four_sync_intervals_of_entries();

        SstWriter::write_sst_streaming_with_fs(
            &path,
            entries.into_iter().map(Ok),
            false,
            &fs,
            1,
            &dek,
            &enc_header,
        )
        .expect("write");

        assert_synced_as_written(&path, &fs);
    }

    #[test]
    fn the_flush_writer_syncs_as_it_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("000001.sst");
        let fs = SyncGapFs::new();
        let (dek, enc_header) = test_encryption_context();
        let entries = four_sync_intervals_of_entries();

        SstWriter::write_sst_with_fs(
            &path,
            |push| {
                for (key, value) in &entries {
                    push(key, value)?;
                }
                Ok(())
            },
            &fs,
            1,
            &dek,
            &enc_header,
        )
        .expect("write");

        assert_synced_as_written(&path, &fs);
    }
}
