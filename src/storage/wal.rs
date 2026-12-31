use crate::core::LockOrRefuse;
use crate::core::LockUnpoisoned;
use crate::core::{RealmId, Timestamp};
use crate::storage::encryption::{
    self, counter_nonce, DataEncryptionKey, KekId, ENCRYPTION_HEADER_SIZE,
};
use crate::storage::error::{u32_len, StorageError};
use crate::storage::fs::{FileBacking, Fs, FsFile};
use crate::storage::manifest::Manifest;
use crate::storage::migrations::{self, WAL_MAGIC, WAL_VERSION_CURRENT, WAL_VERSION_HEADER_SIZE};
use std::collections::VecDeque;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Instant;
use uuid::Uuid;

fn elapsed_ns(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalOperation {
    Put,
    Delete,
    Batch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalEntry {
    pub timestamp: Timestamp,
    pub realm_id: RealmId,
    pub operation: WalOperation,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

impl WalEntry {
    pub fn serialize(&self) -> Result<Vec<u8>, StorageError> {
        let mut buf = Vec::with_capacity(8 + 16 + 1 + 4 + self.key.len() + 4 + self.value.len());

        buf.extend_from_slice(&self.timestamp.as_micros().to_le_bytes());

        buf.extend_from_slice(self.realm_id.as_uuid().as_bytes());

        let op_byte: u8 = match self.operation {
            WalOperation::Put => 0,
            WalOperation::Delete => 1,
            WalOperation::Batch => 2,
        };
        buf.push(op_byte);

        let key_len = u32_len(self.key.len())?;
        buf.extend_from_slice(&key_len.to_le_bytes());
        buf.extend_from_slice(&self.key);

        let val_len = u32_len(self.value.len())?;
        buf.extend_from_slice(&val_len.to_le_bytes());
        buf.extend_from_slice(&self.value);

        Ok(buf)
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, StorageError> {
        if data.len() < 33 {
            return Err(StorageError::DeserializationFailed {
                reason: format!("payload too short: {} bytes", data.len()),
            });
        }

        let mut pos = 0;

        let ts_bytes: [u8; 8] =
            data[pos..pos + 8]
                .try_into()
                .map_err(|_| StorageError::DeserializationFailed {
                    reason: "invalid timestamp bytes".to_string(),
                })?;
        let timestamp = Timestamp::from_micros(i64::from_le_bytes(ts_bytes));
        pos += 8;

        let uuid_bytes: [u8; 16] =
            data[pos..pos + 16]
                .try_into()
                .map_err(|_| StorageError::DeserializationFailed {
                    reason: "invalid UUID bytes".to_string(),
                })?;
        let realm_id = RealmId::new(Uuid::from_bytes(uuid_bytes));
        pos += 16;

        let operation = match data[pos] {
            0 => WalOperation::Put,
            1 => WalOperation::Delete,
            2 => WalOperation::Batch,
            other => {
                return Err(StorageError::DeserializationFailed {
                    reason: format!("unknown operation byte: {other}"),
                })
            }
        };
        pos += 1;

        if data.len() < pos + 4 {
            return Err(StorageError::DeserializationFailed {
                reason: "truncated key length".to_string(),
            });
        }
        let key_len_bytes: [u8; 4] =
            data[pos..pos + 4]
                .try_into()
                .map_err(|_| StorageError::DeserializationFailed {
                    reason: "invalid key length bytes".to_string(),
                })?;
        let key_len = u32::from_le_bytes(key_len_bytes) as usize;
        pos += 4;

        if data.len() < pos + key_len {
            return Err(StorageError::DeserializationFailed {
                reason: "truncated key data".to_string(),
            });
        }
        let key = data[pos..pos + key_len].to_vec();
        pos += key_len;

        if data.len() < pos + 4 {
            return Err(StorageError::DeserializationFailed {
                reason: "truncated value length".to_string(),
            });
        }
        let val_len_bytes: [u8; 4] =
            data[pos..pos + 4]
                .try_into()
                .map_err(|_| StorageError::DeserializationFailed {
                    reason: "invalid value length bytes".to_string(),
                })?;
        let val_len = u32::from_le_bytes(val_len_bytes) as usize;
        pos += 4;

        if data.len() < pos + val_len {
            return Err(StorageError::DeserializationFailed {
                reason: "truncated value data".to_string(),
            });
        }
        let value = data[pos..pos + val_len].to_vec();

        Ok(WalEntry {
            timestamp,
            realm_id,
            operation,
            key,
            value,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchEntry {
    pub operation: WalOperation,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

pub fn encode_batch_payload(entries: &[BatchEntry]) -> Result<Vec<u8>, StorageError> {
    let mut buf = Vec::with_capacity(4 + entries.len() * 16);
    let count = u32_len(entries.len())?;
    buf.extend_from_slice(&count.to_le_bytes());
    for entry in entries {
        let sub_op: u8 = match entry.operation {
            WalOperation::Put => 0,
            WalOperation::Delete => 1,
            WalOperation::Batch => {
                return Err(StorageError::DeserializationFailed {
                    reason: "batches cannot nest".to_string(),
                })
            }
        };
        buf.push(sub_op);
        let k_len = u32_len(entry.key.len())?;
        buf.extend_from_slice(&k_len.to_le_bytes());
        buf.extend_from_slice(&entry.key);
        let v_len = u32_len(entry.value.len())?;
        buf.extend_from_slice(&v_len.to_le_bytes());
        buf.extend_from_slice(&entry.value);
    }
    Ok(buf)
}

pub fn decode_batch_payload(data: &[u8]) -> Result<Vec<BatchEntry>, StorageError> {
    if data.len() < 4 {
        return Err(StorageError::DeserializationFailed {
            reason: "batch payload missing count".to_string(),
        });
    }
    let count_bytes: [u8; 4] =
        data[0..4]
            .try_into()
            .map_err(|_| StorageError::DeserializationFailed {
                reason: "invalid batch count".to_string(),
            })?;
    let count = u32::from_le_bytes(count_bytes) as usize;
    let mut pos = 4usize;
    const MIN_BATCH_ENTRY_SIZE: usize = 9;
    let count = count.min(data.len().saturating_sub(4) / MIN_BATCH_ENTRY_SIZE);
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 1 > data.len() {
            return Err(StorageError::DeserializationFailed {
                reason: "truncated batch sub-op".to_string(),
            });
        }
        let operation = match data[pos] {
            0 => WalOperation::Put,
            1 => WalOperation::Delete,
            other => {
                return Err(StorageError::DeserializationFailed {
                    reason: format!("invalid batch sub-op byte: {other}"),
                })
            }
        };
        pos += 1;

        if pos + 4 > data.len() {
            return Err(StorageError::DeserializationFailed {
                reason: "truncated batch key length".to_string(),
            });
        }
        let k_len_bytes: [u8; 4] =
            data[pos..pos + 4]
                .try_into()
                .map_err(|_| StorageError::DeserializationFailed {
                    reason: "invalid batch key length".to_string(),
                })?;
        let k_len = u32::from_le_bytes(k_len_bytes) as usize;
        pos += 4;
        if pos + k_len > data.len() {
            return Err(StorageError::DeserializationFailed {
                reason: "truncated batch key".to_string(),
            });
        }
        let key = data[pos..pos + k_len].to_vec();
        pos += k_len;

        if pos + 4 > data.len() {
            return Err(StorageError::DeserializationFailed {
                reason: "truncated batch value length".to_string(),
            });
        }
        let v_len_bytes: [u8; 4] =
            data[pos..pos + 4]
                .try_into()
                .map_err(|_| StorageError::DeserializationFailed {
                    reason: "invalid batch value length".to_string(),
                })?;
        let v_len = u32::from_le_bytes(v_len_bytes) as usize;
        pos += 4;
        if pos + v_len > data.len() {
            return Err(StorageError::DeserializationFailed {
                reason: "truncated batch value".to_string(),
            });
        }
        let value = data[pos..pos + v_len].to_vec();
        pos += v_len;

        entries.push(BatchEntry {
            operation,
            key,
            value,
        });
    }
    Ok(entries)
}

pub(super) const V1_RECORD_START: usize = WAL_VERSION_HEADER_SIZE + ENCRYPTION_HEADER_SIZE;
const V1_RECORD_OFFSET: u64 = V1_RECORD_START as u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncMode {
    EveryWrite,
    None,
}

#[derive(Debug, Clone)]
pub struct WalConfig {
    pub max_size: u64,
    pub sync_mode: SyncMode,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            max_size: 64 * 1024 * 1024,
            sync_mode: SyncMode::EveryWrite,
        }
    }
}

struct RotationState {
    dek: DataEncryptionKey,
    first: u64,
    record_counter: u64,
}

pub(crate) struct GroupSlot {
    plaintext: Vec<u8>,
    ticket: u64,
}

pub(crate) enum WalDurabilityHandle {
    Immediate,
    Pending(CommitTicket),
}

pub(crate) struct CommitTicket {
    leader: Option<LeaderGuard>,
    ticket: u64,
}

impl CommitTicket {
    pub(crate) fn leads_commit(&self) -> bool {
        self.leader.is_some()
    }
}

const MAX_LEADER_BATCHES: usize = 1;

struct GroupState {
    pending: VecDeque<GroupSlot>,
    leader_active: bool,
    next_ticket: u64,
}

#[derive(Default)]
struct CommitSignal {
    completed: u64,
    failed_from: Option<(u64, String)>,
    leader_vacant: bool,
}

#[derive(PartialEq)]
enum Lead {
    Claimed,
    Committing,
    Done,
}

struct LeaderGuard {
    group: Arc<Mutex<GroupState>>,
    signal: Arc<(Mutex<CommitSignal>, Condvar)>,
    in_flight_from: Option<u64>,
    lead: Lead,
}

fn announce_leader_vacancy(signal: &(Mutex<CommitSignal>, Condvar)) {
    signal.0.lock_unpoisoned().leader_vacant = true;
    signal.1.notify_all();
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if self.lead == Lead::Done {
            return;
        }
        let mut gs = self.group.lock_unpoisoned();
        if self.lead == Lead::Claimed {
            gs.leader_active = false;
            drop(gs);
            announce_leader_vacancy(&self.signal);
            return;
        }
        let failed_from = self
            .in_flight_from
            .or(gs.pending.front().map(|slot| slot.ticket));
        gs.pending.clear();

        let (lock, cv) = &*self.signal;
        {
            let mut sig = lock.lock_unpoisoned();
            if let Some(from) = failed_from {
                if sig.failed_from.is_none() {
                    sig.failed_from = Some((
                        from,
                        "WAL leader exited unexpectedly; write failed".to_string(),
                    ));
                }
            }
            sig.completed = sig.completed.max(gs.next_ticket.saturating_sub(1));
        }
        gs.leader_active = false;
        drop(gs);
        cv.notify_all();
    }
}

#[derive(Default)]
pub(crate) struct CommitProfile {
    batches: AtomicU64,
    entries: AtomicU64,
    encrypt_ns: AtomicU64,
    write_ns: AtomicU64,
    fsync_ns: AtomicU64,
    signal_ns: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
pub struct CommitProfileSnapshot {
    pub batches: u64,
    pub entries: u64,
    pub encrypt_ns: u64,
    pub write_ns: u64,
    pub fsync_ns: u64,
    pub signal_ns: u64,
}

type PreRotateFn = Arc<dyn Fn(&Wal) -> Result<(), StorageError> + Send + Sync>;

pub struct Wal {
    file: Mutex<Box<dyn FsFile>>,
    path: PathBuf,
    config: WalConfig,
    rotation: Mutex<RotationState>,
    kek: (KekId, encryption::KeyEncryptionKey),
    record_start: u64,
    pre_rotate_fn: Option<PreRotateFn>,
    manifest: Option<Arc<Mutex<Manifest>>>,
    opened_at: u64,
    group: Arc<Mutex<GroupState>>,
    commit_signal: Arc<(Mutex<CommitSignal>, Condvar)>,
    sync_count: AtomicU64,
    commit_profile: CommitProfile,
    fenced: AtomicBool,
    segment_len: AtomicU64,
    shortening: Mutex<Shortening>,
    #[cfg(feature = "test-hooks")]
    pub commit_barrier: Option<Arc<std::sync::Barrier>>,
}

pub(crate) struct Shortening {
    failed: bool,
}

struct RecordScan {
    count: u64,
    valid_len: usize,
}

fn probe_survivors(region: &[u8], from: usize) -> Option<usize> {
    const MIN_FRAME: usize = 4 + encryption::TAG_SIZE + 4;

    let mut off = from;
    while off + MIN_FRAME <= region.len() {
        let len_bytes: [u8; 4] = match region[off..off + 4].try_into() {
            Ok(b) => b,
            Err(_) => return None,
        };
        let len = u32::from_le_bytes(len_bytes) as usize;
        if len < encryption::TAG_SIZE || off + 4 + len + 4 > region.len() {
            off += 1;
            continue;
        }
        let ciphertext = &region[off + 4..off + 4 + len];
        let crc_bytes: [u8; 4] = match region[off + 4 + len..off + 4 + len + 4].try_into() {
            Ok(b) => b,
            Err(_) => return None,
        };
        if u32::from_le_bytes(crc_bytes) == crc32fast::hash(ciphertext) {
            return Some(off);
        }
        off += 1;
    }
    None
}

fn refuse_if_survivors(
    region: &[u8],
    corrupt_start: usize,
    recovered_records: u64,
) -> Result<(), StorageError> {
    match probe_survivors(region, corrupt_start + 1) {
        Some(survivor_off) => Err(StorageError::WalMidSegmentCorruption {
            corrupt_offset: V1_RECORD_OFFSET + corrupt_start as u64,
            survivor_offset: V1_RECORD_OFFSET + survivor_off as u64,
            recovered_records,
        }),
        None => Ok(()),
    }
}

type RecordVisitor<'a> = dyn FnMut(u64, &[u8], WalEntry) -> Result<(), StorageError> + 'a;

fn scan_records(
    region: &[u8],
    dek: &DataEncryptionKey,
    skip: u64,
    visit: &mut RecordVisitor<'_>,
) -> Result<RecordScan, StorageError> {
    scan_records_from(0, region, dek, skip, visit)
}

fn scan_records_from(
    first: u64,
    region: &[u8],
    dek: &DataEncryptionKey,
    skip: u64,
    visit: &mut RecordVisitor<'_>,
) -> Result<RecordScan, StorageError> {
    let mut pos: usize = 0;
    let mut valid_len: usize = 0;
    let mut record_num: u64 = first;

    while pos + 4 <= region.len() {
        let record_start = pos;

        let len_bytes: [u8; 4] = match region[pos..pos + 4].try_into() {
            Ok(b) => b,
            Err(_) => break,
        };
        let payload_len = u32::from_le_bytes(len_bytes) as usize;
        pos += 4;

        if payload_len < encryption::TAG_SIZE || pos + payload_len + 4 > region.len() {
            refuse_if_survivors(region, record_start, record_num)?;
            break;
        }

        let ciphertext = &region[pos..pos + payload_len];
        pos += payload_len;

        let crc_bytes: [u8; 4] = match region[pos..pos + 4].try_into() {
            Ok(b) => b,
            Err(_) => break,
        };
        let stored_crc = u32::from_le_bytes(crc_bytes);
        let computed_crc = crc32fast::hash(ciphertext);
        pos += 4;

        if stored_crc != computed_crc {
            refuse_if_survivors(region, record_start, record_num)?;

            if pos < region.len() {
                tracing::warn!(
                    offset = record_start,
                    "WAL replay: CRC mismatch with trailing data but no \
                     surviving records — truncating to last good record. After a crash or a \
                     power loss this is normal and no acknowledged write is lost. Without \
                     one, the disk damaged the end of the log and acknowledged writes can be \
                     missing: see the disaster recovery guide"
                );
            }
            break;
        }

        if record_num >= skip {
            let nonce = counter_nonce(record_num);
            let aad = record_num.to_le_bytes();
            let plaintext = encryption::decrypt_section(ciphertext, dek, &nonce, &aad)?;
            let entry = WalEntry::deserialize(&plaintext).map_err(|e| {
                StorageError::DeserializationFailed {
                    reason: format!(
                        "WAL record {record_num} at offset {} authenticated but does not \
                         decode ({e}); refusing to open rather than discard it and every \
                         record after it — was this segment written by a newer binary?",
                        V1_RECORD_OFFSET + record_start as u64
                    ),
                }
            })?;
            visit(record_num, &plaintext, entry)?;
        }

        record_num += 1;
        valid_len = pos;
    }

    Ok(RecordScan {
        count: record_num - first,
        valid_len,
    })
}

fn repair_partial_header(
    path: &Path,
    file: &mut dyn FsFile,
    file_size: u64,
) -> Result<u64, StorageError> {
    if file_size == 0 || file_size > V1_RECORD_OFFSET {
        return Ok(file_size);
    }

    let mut head = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    file.read_to_end(&mut head)?;

    let short = head.len() < V1_RECORD_START;
    let partial_v1 = short && head.starts_with(&WAL_MAGIC);
    let partial_v0 = !partial_v1 && head.len() < ENCRYPTION_HEADER_SIZE;
    let never_written = head.iter().all(|byte| *byte == 0);
    if !(partial_v1 || partial_v0 || never_written) {
        file.seek(SeekFrom::Start(0))?;
        return Ok(file_size);
    }

    tracing::warn!(
        path = %path.display(),
        header_bytes = file_size,
        "WAL recovery: header is incomplete (write fault or power loss \
         during segment creation or rotation) — re-initialising an empty \
         segment; no record can be lost because the record region starts at \
         byte 82"
    );
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(0)
}

impl Wal {
    pub fn open_with_fs(
        path: &Path,
        config: WalConfig,
        fs: &dyn Fs,
        kek: &encryption::KeyEncryptionKey,
        kek_id: KekId,
    ) -> Result<Self, StorageError> {
        Self::open_listed(path, config, fs, &(kek_id, kek.clone_key()), None)
    }

    pub(crate) fn open_listed(
        path: &Path,
        config: WalConfig,
        fs: &dyn Fs,
        keys: &dyn SegmentKeys,
        manifest: Option<Arc<Mutex<Manifest>>>,
    ) -> Result<Self, StorageError> {
        let kek = keys.for_new()?;
        let listed = manifest.as_deref();
        let first = segment::first_record(path, fs, listed)?;
        let mut file = fs.open_append(path)?;
        let file_size = file.seek(SeekFrom::End(0))?;

        let file_size = repair_partial_header(path, &mut *file, file_size)?;

        let (segment, first, count) = if file_size == 0 {
            let fresh = NewSegment::generate(&kek)?;
            segment::announce(listed, &fresh, first)?;
            file.write_all(&fresh.header_bytes())?;
            file.sync_all()?;
            segment::sync_parent(path, fs)?;
            (fresh, first, 0)
        } else {
            let mut data = fs.map_readonly(path)?;
            let migrate = !data.starts_with(&WAL_MAGIC);
            if migrate {
                data =
                    FileBacking::Heap(migrations::apply_migrations(&data, 0, WAL_VERSION_CURRENT)?);
            }
            let current = NewSegment::read(&data, keys)?;

            let record_data = &data[V1_RECORD_START..];
            let scan = scan_records(record_data, &current.dek, 0, &mut |_, _, _| Ok(()))?;
            segment::settle(listed, &current, first)?;

            if scan.valid_len == record_data.len() {
                if migrate {
                    file.set_len(0)?;
                    file.seek(SeekFrom::Start(0))?;
                    file.write_all(&data)?;
                    file.sync_all()?;
                }
                let fresh = NewSegment::generate(&kek)?;
                let flushed = segment::flushed_records(listed, first, scan.count)?;
                let kept = KeptRecords {
                    records: record_data,
                    old_dek: &current.dek,
                    flushed,
                    first: first + flushed,
                };
                if segment::rebuild_if_possible(path, fs, listed, &fresh, &kept)? {
                    file = fs.open_append(path)?;
                    (fresh, kept.first, scan.count - flushed)
                } else {
                    (current, first, scan.count)
                }
            } else {
                tracing::warn!(
                    discarded_bytes = record_data.len() - scan.valid_len,
                    recovered_records = scan.count,
                    "WAL recovery: truncating corrupt tail and re-keying segment"
                );
                let fresh = NewSegment::generate(&kek)?;
                segment::announce(listed, &fresh, first)?;
                segment::rebuild(
                    path,
                    fs,
                    &fresh,
                    &record_data[..scan.valid_len],
                    &current.dek,
                )?;
                file = fs.open_append(path)?;
                (fresh, first, scan.count)
            }
        };
        file.seek(SeekFrom::End(0))?;
        let first = segment::first_after_restart(listed, first, count)?;
        segment::settle(listed, &segment, first)?;

        Ok(Self {
            file: Mutex::new(file),
            path: path.to_path_buf(),
            config,
            rotation: Mutex::new(RotationState {
                dek: segment.dek,
                first,
                record_counter: count,
            }),
            pre_rotate_fn: None,
            manifest,
            opened_at: first + count,
            kek,
            record_start: V1_RECORD_OFFSET,
            commit_signal: Arc::new((Mutex::new(CommitSignal::default()), Condvar::new())),
            group: Arc::new(Mutex::new(GroupState {
                pending: VecDeque::new(),
                leader_active: false,
                next_ticket: 1,
            })),
            sync_count: AtomicU64::new(0),
            commit_profile: CommitProfile::default(),
            fenced: AtomicBool::new(false),
            segment_len: AtomicU64::new(0),
            shortening: Mutex::new(Shortening { failed: false }),
            #[cfg(feature = "test-hooks")]
            commit_barrier: None,
        })
    }

    pub(crate) fn replay(
        &self,
        fs: &dyn Fs,
        flushed: u64,
        visit: &mut dyn FnMut(u64, &WalEntry) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let (dek, first) = {
            let rot = self.lock_rotation()?;
            (rot.dek.clone_key(), rot.first)
        };
        let data = fs.map_readonly(&self.path)?;
        scan_records(
            &data[V1_RECORD_START..],
            &dek,
            flushed.saturating_sub(first),
            &mut |record_num, _, entry| visit(first + record_num, &entry),
        )?;
        Ok(())
    }

    pub(crate) fn covered_by<R>(
        &self,
        take_rows: impl FnOnce() -> Result<R, StorageError>,
    ) -> Result<(u64, R), StorageError> {
        if self.config.sync_mode == SyncMode::EveryWrite {
            let gs = self.group.lock_or_refuse()?;
            return Ok((self.position_of(gs.next_ticket), take_rows()?));
        }
        let written = {
            let rot = self.lock_rotation()?;
            rot.first + rot.record_counter
        };
        Ok((written, take_rows()?))
    }

    fn position_of(&self, ticket: u64) -> u64 {
        self.opened_at + ticket - 1
    }

    fn lock_rotation(&self) -> Result<std::sync::MutexGuard<'_, RotationState>, StorageError> {
        self.rotation.lock_or_refuse().map_err(StorageError::from)
    }

    pub fn append(&self, entry: &WalEntry) -> Result<(), StorageError> {
        self.append_with_pre_rotate(entry, || Ok(()))
    }

    pub(crate) fn engage_fence(&self, reason: &'static str) {
        if self.fenced.swap(true, Ordering::AcqRel) {
            return;
        }
        tracing::error!(
            reason,
            path = %self.path.display(),
            "WAL write fence engaged — every subsequent write is refused for the \
             life of this process; restart to clear it, and free space first if the disk is \
             full. /readyz reports not-ready."
        );
        crate::metrics::metrics().mark_wal_write_fenced(reason);
    }

    pub fn is_fenced(&self) -> bool {
        if self.file.is_poisoned()
            || self.group.is_poisoned()
            || self.rotation.is_poisoned()
            || self.commit_signal.0.is_poisoned()
        {
            self.engage_fence("panic_in_log_write");
        }
        self.fenced.load(Ordering::Acquire)
    }

    pub(crate) fn refuse_if_fenced(&self) -> Result<(), StorageError> {
        if self.is_fenced() {
            return Err(StorageError::Io(std::io::Error::other(
                "WAL fenced after write fault — all subsequent writes rejected",
            )));
        }
        Ok(())
    }

    pub(crate) fn enqueue_entry<A, F>(
        &self,
        entry: &WalEntry,
        apply: A,
        pre_rotate: F,
    ) -> Result<WalDurabilityHandle, StorageError>
    where
        A: FnOnce() -> Result<(), StorageError>,
        F: FnOnce() -> Result<(), StorageError>,
    {
        self.refuse_if_fenced()?;

        let plaintext = entry.serialize()?;

        if self.config.sync_mode != SyncMode::EveryWrite {
            return self
                .write_entry_no_sync(&plaintext, apply, pre_rotate)
                .map(|()| WalDurabilityHandle::Immediate);
        }

        drop(pre_rotate);

        self.enqueue_slot(plaintext, apply)
            .map(WalDurabilityHandle::Pending)
    }

    fn enqueue_slot<A>(&self, plaintext: Vec<u8>, apply: A) -> Result<CommitTicket, StorageError>
    where
        A: FnOnce() -> Result<(), StorageError>,
    {
        let mut gs = self.group.lock_or_refuse()?;
        apply()?;
        let ticket = gs.next_ticket;
        gs.next_ticket += 1;
        gs.pending.push_back(GroupSlot { plaintext, ticket });
        let leader = self.claim_lead(&mut gs);
        Ok(CommitTicket { leader, ticket })
    }

    fn claim_lead(&self, gs: &mut GroupState) -> Option<LeaderGuard> {
        if std::mem::replace(&mut gs.leader_active, true) {
            return None;
        }
        Some(LeaderGuard {
            group: Arc::clone(&self.group),
            signal: Arc::clone(&self.commit_signal),
            in_flight_from: None,
            lead: Lead::Claimed,
        })
    }

    pub(crate) fn await_entry_durable<F>(
        &self,
        CommitTicket { leader, ticket }: CommitTicket,
        pre_rotate: F,
    ) -> Result<(), StorageError>
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        #[cfg(feature = "test-hooks")]
        if let Some(ref b) = self.commit_barrier {
            b.wait();
        }

        let mut pre_rotate = Some(pre_rotate);
        if let Some(leader) = leader {
            self.lead_group_commit(leader, pre_rotate.take())?;
        }

        self.await_ticket_or_lead(ticket, &mut pre_rotate)
    }

    pub fn append_with_pre_rotate<F>(
        &self,
        entry: &WalEntry,
        pre_rotate: F,
    ) -> Result<(), StorageError>
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        self.append_applying(entry, || Ok(()), pre_rotate)
    }

    pub(crate) fn append_applying<A, F>(
        &self,
        entry: &WalEntry,
        apply: A,
        pre_rotate: F,
    ) -> Result<(), StorageError>
    where
        A: FnOnce() -> Result<(), StorageError>,
        F: FnOnce() -> Result<(), StorageError>,
    {
        self.refuse_if_fenced()?;

        let plaintext = entry.serialize()?;

        if self.config.sync_mode != SyncMode::EveryWrite {
            return self.write_entry_no_sync(&plaintext, apply, pre_rotate);
        }

        let ticket = self.enqueue_slot(plaintext, apply)?;
        self.await_entry_durable(ticket, pre_rotate)
    }

    pub(crate) fn await_applied_durable<F>(&self, pre_rotate: F) -> Result<(), StorageError>
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        if self.config.sync_mode != SyncMode::EveryWrite {
            return Ok(());
        }
        let newest = {
            let gs = self.group.lock_or_refuse()?;
            gs.next_ticket.saturating_sub(1)
        };
        if newest == 0 {
            return Ok(());
        }
        self.await_ticket_or_lead(newest, &mut Some(pre_rotate))
    }

    fn await_ticket_or_lead<F>(
        &self,
        ticket: u64,
        pre_rotate: &mut Option<F>,
    ) -> Result<(), StorageError>
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        let (lock, cv) = &*self.commit_signal;
        loop {
            {
                let mut sig = lock.lock_or_refuse()?;
                while sig.completed < ticket && !sig.leader_vacant {
                    sig = cv.wait(sig).map_err(|_| {
                        StorageError::Io(std::io::Error::other("WAL commit condvar poisoned"))
                    })?;
                }
                if sig.completed >= ticket {
                    return match &sig.failed_from {
                        Some((from, msg)) if ticket >= *from => {
                            Err(StorageError::Io(std::io::Error::other(msg.clone())))
                        }
                        _ => Ok(()),
                    };
                }
                sig.leader_vacant = false;
            }
            let claimed = {
                let mut gs = self.group.lock_or_refuse()?;
                if gs.pending.is_empty() {
                    None
                } else {
                    self.claim_lead(&mut gs)
                }
            };
            if let Some(leader) = claimed {
                self.lead_group_commit(leader, pre_rotate.take())?;
            }
        }
    }

    fn write_entry_no_sync<A, F>(
        &self,
        plaintext: &[u8],
        apply: A,
        pre_rotate: F,
    ) -> Result<(), StorageError>
    where
        A: FnOnce() -> Result<(), StorageError>,
        F: FnOnce() -> Result<(), StorageError>,
    {
        self.wait_while_full();
        let mut file = self.file.lock_or_refuse()?;
        self.refuse_if_fenced()?;

        let file_size = file.seek(SeekFrom::End(0))?;
        let approx_record_size = 4 + plaintext.len() as u64 + encryption::TAG_SIZE as u64 + 4;
        let rotated = if let Some(mut turn) = self.turn_to_rotate(file_size + approx_record_size) {
            pre_rotate()?;
            let next = {
                let rot = self.lock_rotation()?;
                rot.first + rot.record_counter
            };
            self.rotate_locked(&mut **file, next, &mut turn)?;
            true
        } else {
            false
        };

        let base_len = if rotated {
            file.seek(SeekFrom::End(0))?
        } else {
            file_size
        };
        self.segment_len
            .store(base_len + approx_record_size, Ordering::Relaxed);

        apply()?;

        let (record_num, dek) = {
            // INVARIANT: every mutation of `rotation.record_counter` — here, in
            // `commit_batch`, and in `rotate_locked` — happens while this same file
            // mutex is held, so no other writer can take this record number. The
            // counter moves only after the record is in the file: `covered_by`
            // reads it without the file mutex, and a flush must not list a record
            // number as covered that a later record can still get.
            let rot = self.lock_rotation()?;
            (rot.record_counter, rot.dek.clone_key())
        };
        let nonce = counter_nonce(record_num);
        let aad = record_num.to_le_bytes();

        let write_result: Result<(), StorageError> = (|| {
            let ciphertext = encryption::encrypt_section(plaintext, &dek, &nonce, &aad)?;
            let crc = crc32fast::hash(&ciphertext);

            let payload_len = u32_len(ciphertext.len())?;
            let mut buf = Vec::with_capacity(4 + ciphertext.len() + 4);
            buf.extend_from_slice(&payload_len.to_le_bytes());
            buf.extend_from_slice(&ciphertext);
            buf.extend_from_slice(&crc.to_le_bytes());
            file.write_all(&buf)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            match file.set_len(base_len) {
                Ok(()) => {
                    file.seek(SeekFrom::End(0))?;
                }
                Err(truncate_err) => {
                    tracing::error!(
                        error = %truncate_err,
                        base_len,
                        record_num,
                        "WAL write fault: rollback truncation failed"
                    );
                    self.engage_fence("write_rollback_failed");
                }
            }
            return Err(err);
        }
        self.lock_rotation()?.record_counter = record_num + 1;

        Ok(())
    }

    fn lead_group_commit<F>(
        &self,
        mut guard: LeaderGuard,
        pre_rotate: Option<F>,
    ) -> Result<(), StorageError>
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        guard.lead = Lead::Committing;

        let mut pre_rotate_opt = pre_rotate;
        let mut batch: Vec<GroupSlot>;
        let mut committed: usize = 0;

        loop {
            {
                let mut gs = self.group.lock_or_refuse()?;
                if gs.pending.is_empty() {
                    gs.leader_active = false;
                    guard.lead = Lead::Done;
                    return Ok(());
                }
                if committed >= MAX_LEADER_BATCHES {
                    gs.leader_active = false;
                    guard.lead = Lead::Done;
                    drop(gs);
                    announce_leader_vacancy(&self.commit_signal);
                    return Ok(());
                }
                batch = gs.pending.drain(..).collect();
                guard.in_flight_from = Some(batch[0].ticket);
            }

            self.commit_batch(&batch, pre_rotate_opt.take());
            guard.in_flight_from = None;
            committed += 1;
        }
    }

    fn commit_batch<F>(&self, batch: &[GroupSlot], pre_rotate: Option<F>)
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        let commit_result: Result<(), StorageError> = (|| {
            self.wait_while_full();
            let mut file = self.file.lock_or_refuse()?;
            self.refuse_if_fenced()?;

            let file_size = file.seek(SeekFrom::End(0))?;
            let approx_total: u64 = batch
                .iter()
                .map(|s| 4 + s.plaintext.len() as u64 + encryption::TAG_SIZE as u64 + 4)
                .sum();

            let mut segment_start = file_size;
            if let Some(mut turn) = self.turn_to_rotate(file_size + approx_total) {
                if let Some(f) = pre_rotate.filter(|_| self.pre_rotate_fn.is_none()) {
                    f()?;
                }
                self.rotate_locked(&mut **file, self.position_of(batch[0].ticket), &mut turn)?;
                segment_start = self.record_start;
            }
            self.segment_len
                .store(segment_start + approx_total, Ordering::Relaxed);

            let t_encrypt = Instant::now();
            let (first_record_num, dek) = {
                let mut rot = self.lock_rotation()?;
                let first = rot.record_counter;
                rot.record_counter += batch.len() as u64;
                (first, rot.dek.clone_key())
            };

            let cipher = encryption::SectionCipher::new(&dek)?;

            let mut buf: Vec<u8> = Vec::with_capacity(usize::try_from(approx_total).unwrap_or(0));
            for (i, slot) in batch.iter().enumerate() {
                let record_num = first_record_num + i as u64;
                let nonce = counter_nonce(record_num);
                let aad = record_num.to_le_bytes();

                let payload_len = u32_len(slot.plaintext.len() + encryption::TAG_SIZE)?;
                buf.extend_from_slice(&payload_len.to_le_bytes());

                let ct_start = buf.len();
                let ct_len = cipher.seal_into(&mut buf, &slot.plaintext, &nonce, &aad)?;
                let crc = crc32fast::hash(&buf[ct_start..ct_start + ct_len]);
                buf.extend_from_slice(&crc.to_le_bytes());
            }
            let encrypt_ns = elapsed_ns(t_encrypt);

            let t_write = Instant::now();
            file.write_all(&buf)?;
            self.commit_profile
                .write_ns
                .fetch_add(elapsed_ns(t_write), Ordering::Relaxed);

            let t_fsync = Instant::now();
            file.sync_data()?;
            let fsync_elapsed = t_fsync.elapsed();
            let fsync_ns = u64::try_from(fsync_elapsed.as_nanos()).unwrap_or(u64::MAX);
            crate::metrics::metrics()
                .storage_wal_fsync_duration_seconds
                .observe(fsync_elapsed.as_secs_f64());
            self.sync_count.fetch_add(1, Ordering::Relaxed);

            let p = &self.commit_profile;
            p.encrypt_ns.fetch_add(encrypt_ns, Ordering::Relaxed);
            p.fsync_ns.fetch_add(fsync_ns, Ordering::Relaxed);
            p.batches.fetch_add(1, Ordering::Relaxed);
            p.entries.fetch_add(batch.len() as u64, Ordering::Relaxed);
            Ok(())
        })();

        if commit_result.is_err() {
            self.engage_fence("group_commit_write_fault");
        }

        let err_msg = commit_result.as_ref().err().map(ToString::to_string);
        let t_signal = Instant::now();

        if let Some(last) = batch.last() {
            let (lock, cv) = &*self.commit_signal;
            {
                let mut sig = lock.lock_unpoisoned();
                if let Some(msg) = err_msg {
                    if sig.failed_from.is_none() {
                        sig.failed_from = Some((batch[0].ticket, msg));
                    }
                }
                sig.completed = sig.completed.max(last.ticket);
            }
            cv.notify_all();
        }
        self.commit_profile
            .signal_ns
            .fetch_add(elapsed_ns(t_signal), Ordering::Relaxed);
    }

    pub fn read_all(&self) -> Result<Vec<WalEntry>, StorageError> {
        let mut file = self.file.lock_or_refuse()?;

        let dek = self.lock_rotation()?.dek.clone_key();

        let file_size = file.seek(SeekFrom::End(0))?;
        if file_size <= self.record_start {
            return Ok(Vec::new());
        }

        let mut all_data = Vec::new();
        file.seek(SeekFrom::Start(self.record_start))?;
        file.read_to_end(&mut all_data)?;

        let mut entries = Vec::new();
        scan_records(&all_data, &dek, 0, &mut |_, _, entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    pub fn sync(&self) -> Result<(), StorageError> {
        let file = self.file.lock_or_refuse()?;
        file.sync_all()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn is_held(&self) -> bool {
        self.file.try_lock().is_err()
    }

    pub fn sync_count(&self) -> u64 {
        self.sync_count.load(Ordering::Relaxed)
    }

    pub fn commit_profile(&self) -> CommitProfileSnapshot {
        let p = &self.commit_profile;
        CommitProfileSnapshot {
            batches: p.batches.load(Ordering::Relaxed),
            entries: p.entries.load(Ordering::Relaxed),
            encrypt_ns: p.encrypt_ns.load(Ordering::Relaxed),
            write_ns: p.write_ns.load(Ordering::Relaxed),
            fsync_ns: p.fsync_ns.load(Ordering::Relaxed),
            signal_ns: p.signal_ns.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn turn_to_shorten(&self) -> Option<MutexGuard<'_, Shortening>> {
        let max = self.config.max_size;
        if max == 0 || self.segment_len.load(Ordering::Relaxed) < max - max / 4 {
            return None;
        }
        self.shortening
            .try_lock_unpoisoned()
            .filter(|turn| !turn.failed)
    }

    fn turn_to_rotate(&self, len: u64) -> Option<MutexGuard<'_, Shortening>> {
        let max = self.config.max_size;
        if max == 0 || len <= max {
            return None;
        }
        self.shortening.try_lock_unpoisoned()
    }

    fn wait_while_full(&self) {
        let max = self.config.max_size;
        if max > 0 && self.segment_len.load(Ordering::Relaxed) > max {
            drop(self.shortening.lock_unpoisoned());
        }
    }

    pub(crate) fn set_pre_rotate_fn(
        &mut self,
        f: impl Fn(&Self) -> Result<(), StorageError> + Send + Sync + 'static,
    ) {
        self.pre_rotate_fn = Some(Arc::new(f));
    }

    #[cfg(test)]
    pub(crate) fn run_pre_rotate_fn(&self) -> Result<(), StorageError> {
        match self.pre_rotate_fn {
            Some(ref flush) => flush(self),
            None => Ok(()),
        }
    }

    fn rotate_locked(
        &self,
        file: &mut dyn FsFile,
        next: u64,
        turn: &mut Shortening,
    ) -> Result<(), StorageError> {
        let listed = self.manifest.as_deref();
        let fresh = NewSegment::generate(&self.kek)?;
        if let Some(ref flush) = self.pre_rotate_fn {
            flush(self)?;
        }
        segment::announce(listed, &fresh, next)?;

        let rotate_result: Result<(), StorageError> = (|| {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&fresh.header_bytes())?;
            if listed.is_some() || self.config.sync_mode == SyncMode::EveryWrite {
                file.sync_all()?;
            }
            segment::settle(listed, &fresh, next)
        })();

        if let Err(err) = rotate_result {
            tracing::error!(
                error = %err,
                "WAL rotation failed after the segment was truncated; the next \
                 start re-initialises the segment"
            );
            self.engage_fence("rotation_write_fault");
            return Err(err);
        }

        let mut rot = self.lock_rotation()?;
        rot.dek = fresh.dek;
        rot.first = next;
        rot.record_counter = 0;
        turn.failed = false;
        Ok(())
    }
}

impl std::fmt::Debug for Wal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let record_counter = self
            .rotation
            .try_lock_unpoisoned()
            .map_or(0, |r| r.record_counter);
        f.debug_struct("Wal")
            .field("path", &self.path)
            .field("config", &self.config)
            .field("record_counter", &record_counter)
            .finish_non_exhaustive()
    }
}

mod rollover;
pub(crate) mod segment;

use segment::{KeptRecords, NewSegment, SegmentKeys};

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
