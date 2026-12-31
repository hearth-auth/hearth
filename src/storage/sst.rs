use std::path::Path;
use std::sync::Arc;

use uuid::Uuid;

use crate::core::RealmId;
use crate::storage::block_cache::{BlockCache, BlockId, CachedBlock};
use crate::storage::encryption::{self, block_nonce, DataEncryptionKey, EncryptionHeader, KekId};
use crate::storage::error::{u32_len, StorageError};
#[cfg(test)]
use crate::storage::fs::RealFs;
use crate::storage::fs::{FileBacking, Fs};
use crate::storage::key_merge::KeyCursor;
use crate::storage::memtable::{CompositeKey, MemtableValue};

mod merge;
mod reader;
mod writer;

pub(crate) use writer::{remove_failed_output, SstWriter};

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
    #[cfg(test)]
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

    #[cfg(test)]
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
type KeyRange = (CompositeKey, CompositeKey);
type ParsedV3Footer = (Vec<BlockIndexEntry>, Option<KeyRange>, Option<BloomFilter>);

fn staging_path_for(path: &Path) -> std::path::PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".staging");
    path.with_file_name(name)
}

fn write_footer_key(buf: &mut Vec<u8>, key: &CompositeKey) -> Result<(), StorageError> {
    buf.extend_from_slice(key.realm_id().as_uuid().as_bytes());
    let len = u32_len(key.key().len())?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(key.key());
    Ok(())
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
            SstWriter::serialize_entry(&mut plaintext, key, value).expect("serialize");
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
    #[cfg(test)]
    pub entry_count: u32,
    #[cfg(test)]
    pub file_size: u64,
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
            encryption::decrypt_section(&self.backing[start..end], &self.dek, &nonce, &nonce)
                .map_err(|_| StorageError::Crypto {
                    reason: format!(
                        "SST file {sst_number:06}.sst cannot be read: a block is damaged, or was \
                         written with another key"
                    ),
                })?;
        let block = Arc::new(CachedBlock::new(Block::decode(kind, plaintext)?));
        #[cfg(test)]
        BLOCK_DECRYPTS.with(|counts| {
            let mut all = counts.get();
            all[kind_slot(kind)] += 1;
            counts.set(all);
        });
        if cache.fills(kind) {
            self.cache.insert(id, &block);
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
    key_range: Option<KeyRange>,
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

struct SstCursor<'a> {
    reader: &'a SstReader,
    buf: std::collections::VecDeque<(CompositeKey, MemtableValue)>,
    walk: Option<BlockWalk<'a>>,
    exhausted: bool,
}

struct MergeHead {
    key: CompositeKey,
    idx: usize,
}

pub(crate) struct KMergeIter<'a> {
    cursors: Vec<SstCursor<'a>>,
    heap: std::collections::BinaryHeap<MergeHead>,
    seeded: bool,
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
mod tests;

#[cfg(kani)]
mod proofs;
