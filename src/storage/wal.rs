use crate::core::{RealmId, Timestamp};
use crate::storage::encryption::{
    self, counter_nonce, DataEncryptionKey, EncryptionHeader, KekId, ENCRYPTION_HEADER_SIZE,
};
use crate::storage::error::StorageError;
use crate::storage::fs::{Fs, FsFile};
use crate::storage::migrations::{self, WAL_MAGIC, WAL_VERSION_CURRENT, WAL_VERSION_HEADER_SIZE};
use std::collections::VecDeque;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + 16 + 1 + 4 + self.key.len() + 4 + self.value.len());

        buf.extend_from_slice(&self.timestamp.as_micros().to_le_bytes());

        buf.extend_from_slice(self.realm_id.as_uuid().as_bytes());

        let op_byte: u8 = match self.operation {
            WalOperation::Put => 0,
            WalOperation::Delete => 1,
            WalOperation::Batch => 2,
        };
        buf.push(op_byte);

        #[allow(clippy::cast_possible_truncation)]
        let key_len = self.key.len() as u32;
        buf.extend_from_slice(&key_len.to_le_bytes());
        buf.extend_from_slice(&self.key);

        #[allow(clippy::cast_possible_truncation)]
        let val_len = self.value.len() as u32;
        buf.extend_from_slice(&val_len.to_le_bytes());
        buf.extend_from_slice(&self.value);

        buf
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
    #[allow(clippy::cast_possible_truncation)]
    let count = entries.len() as u32;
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
        #[allow(clippy::cast_possible_truncation)]
        let k_len = entry.key.len() as u32;
        buf.extend_from_slice(&k_len.to_le_bytes());
        buf.extend_from_slice(&entry.key);
        #[allow(clippy::cast_possible_truncation)]
        let v_len = entry.value.len() as u32;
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

const V1_RECORD_OFFSET: u64 = (WAL_VERSION_HEADER_SIZE + ENCRYPTION_HEADER_SIZE) as u64;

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
    enc_header: EncryptionHeader,
    record_counter: u64,
}

pub(crate) struct GroupSlot {
    plaintext: Vec<u8>,
    ticket: u64,
}

pub(crate) enum WalDurabilityHandle {
    Immediate,
    Pending { am_leader: bool, ticket: u64 },
}

const MAX_LEADER_BATCHES: usize = 16;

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

struct LeaderGuard<'a> {
    group: &'a Mutex<GroupState>,
    signal: &'a (Mutex<CommitSignal>, Condvar),
    in_flight_from: Option<u64>,
    disarmed: bool,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let (highest_issued, first_queued) = {
            let mut gs = self.group.lock().unwrap_or_else(|e| e.into_inner());
            gs.leader_active = false;
            let first_queued = gs.pending.front().map(|slot| slot.ticket);
            gs.pending.clear();
            (gs.next_ticket.saturating_sub(1), first_queued)
        };

        let failed_from = self.in_flight_from.or(first_queued);

        let (lock, cv) = self.signal;
        {
            let mut sig = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(from) = failed_from {
                if sig.failed_from.is_none() {
                    sig.failed_from = Some((
                        from,
                        "WAL leader exited unexpectedly; write failed".to_string(),
                    ));
                }
            }
            sig.completed = sig.completed.max(highest_issued);
        }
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

pub struct Wal {
    file: Mutex<Box<dyn FsFile>>,
    path: PathBuf,
    config: WalConfig,
    rotation: Mutex<RotationState>,
    #[allow(dead_code)]
    kek: encryption::KeyEncryptionKey,
    #[allow(dead_code)]
    kek_id: KekId,
    #[allow(dead_code)]
    fs: Arc<dyn Fs>,
    record_start: u64,
    pre_rotate_fn: Option<Arc<dyn Fn() -> Result<(), StorageError> + Send + Sync>>,
    group: Mutex<GroupState>,
    commit_signal: (Mutex<CommitSignal>, Condvar),
    sync_count: AtomicU64,
    commit_profile: CommitProfile,
    fenced: AtomicBool,
    segment_len: AtomicU64,
    early_flush_claimed: AtomicBool,
    #[cfg(feature = "test-hooks")]
    pub commit_barrier: Option<Arc<std::sync::Barrier>>,
}

struct RecordScan {
    entries: Vec<WalEntry>,
    count: u64,
    valid_len: usize,
}

const SURVIVOR_PROBE_RECORD_WINDOW: u64 = 32;

fn probe_survivors(
    region: &[u8],
    from: usize,
    next_record_num: u64,
    dek: &DataEncryptionKey,
) -> Option<usize> {
    const MIN_FRAME: usize = 4 + 16 + 4;

    let mut off = from;
    while off + MIN_FRAME <= region.len() {
        let len_bytes: [u8; 4] = match region[off..off + 4].try_into() {
            Ok(b) => b,
            Err(_) => return None,
        };
        let len = u32::from_le_bytes(len_bytes) as usize;
        if len < 16 || off + 4 + len + 4 > region.len() {
            off += 1;
            continue;
        }
        let ciphertext = &region[off + 4..off + 4 + len];
        let crc_bytes: [u8; 4] = match region[off + 4 + len..off + 4 + len + 4].try_into() {
            Ok(b) => b,
            Err(_) => return None,
        };
        if u32::from_le_bytes(crc_bytes) != crc32fast::hash(ciphertext) {
            off += 1;
            continue;
        }
        for record_num in next_record_num..next_record_num + SURVIVOR_PROBE_RECORD_WINDOW {
            let nonce = counter_nonce(record_num);
            let aad = record_num.to_le_bytes();
            if encryption::decrypt_section(ciphertext, dek, &nonce, &aad).is_ok() {
                return Some(off);
            }
        }
        off += 1;
    }
    None
}

fn refuse_if_survivors(
    region: &[u8],
    corrupt_start: usize,
    recovered_records: u64,
    dek: &DataEncryptionKey,
) -> Result<(), StorageError> {
    match probe_survivors(region, corrupt_start + 1, recovered_records + 1, dek) {
        Some(survivor_off) => Err(StorageError::WalMidSegmentCorruption {
            corrupt_offset: V1_RECORD_OFFSET + corrupt_start as u64,
            survivor_offset: V1_RECORD_OFFSET + survivor_off as u64,
            recovered_records,
        }),
        None => Ok(()),
    }
}

fn scan_records(region: &[u8], dek: &DataEncryptionKey) -> Result<RecordScan, StorageError> {
    let mut entries = Vec::new();
    let mut pos: usize = 0;
    let mut valid_len: usize = 0;
    let mut record_num: u64 = 0;

    while pos + 4 <= region.len() {
        let record_start = pos;

        let len_bytes: [u8; 4] = match region[pos..pos + 4].try_into() {
            Ok(b) => b,
            Err(_) => break,
        };
        let payload_len = u32::from_le_bytes(len_bytes) as usize;
        pos += 4;

        if pos + payload_len + 4 > region.len() {
            refuse_if_survivors(region, record_start, record_num, dek)?;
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
            refuse_if_survivors(region, record_start, record_num, dek)?;

            if pos < region.len() {
                tracing::warn!(
                    offset = record_start,
                    "WAL replay: CRC mismatch with trailing data but no \
                     surviving records — truncating to last good record \
                     (torn write from an unclean shutdown)"
                );
            }
            break;
        }

        let nonce = counter_nonce(record_num);
        let aad = record_num.to_le_bytes();
        let plaintext = encryption::decrypt_section(ciphertext, dek, &nonce, &aad)?;

        match WalEntry::deserialize(&plaintext) {
            Ok(entry) => entries.push(entry),
            Err(e) => {
                return Err(StorageError::DeserializationFailed {
                    reason: format!(
                        "WAL record {record_num} at offset {} authenticated but does not \
                         decode ({e}); refusing to open rather than discard it and every \
                         record after it — was this segment written by a newer binary?",
                        V1_RECORD_OFFSET + record_start as u64
                    ),
                });
            }
        }

        record_num += 1;
        valid_len = pos;
    }

    Ok(RecordScan {
        entries,
        count: record_num,
        valid_len,
    })
}

fn rebuild_truncated_segment(
    path: &Path,
    fs: &dyn Fs,
    kek: &encryption::KeyEncryptionKey,
    kek_id: KekId,
    entries: &[WalEntry],
    size_hint: usize,
) -> Result<(DataEncryptionKey, EncryptionHeader), StorageError> {
    let new_dek = encryption::generate_dek()?;
    let new_header = encryption::wrap_dek(&new_dek, kek, kek_id)?;

    let mut rebuilt = Vec::with_capacity(size_hint);
    rebuilt.extend_from_slice(&WAL_MAGIC);
    rebuilt.extend_from_slice(&WAL_VERSION_CURRENT.to_le_bytes());
    rebuilt.extend_from_slice(&new_header.to_bytes());

    for (i, entry) in entries.iter().enumerate() {
        let record_num = u64::try_from(i).map_err(|_| StorageError::Crypto {
            reason: "WAL record count exceeds u64".to_string(),
        })?;
        let plaintext = entry.serialize();
        let nonce = counter_nonce(record_num);
        let aad = record_num.to_le_bytes();
        let ciphertext = encryption::encrypt_section(&plaintext, &new_dek, &nonce, &aad)?;
        #[allow(clippy::cast_possible_truncation)]
        let payload_len = ciphertext.len() as u32;
        rebuilt.extend_from_slice(&payload_len.to_le_bytes());
        rebuilt.extend_from_slice(&ciphertext);
        rebuilt.extend_from_slice(&crc32fast::hash(&ciphertext).to_le_bytes());
    }

    let staging = path.with_extension("wal-recovering");
    {
        let mut staged = fs.create(&staging)?;
        staged.write_all(&rebuilt)?;
        staged.sync_all()?;
    }
    fs.rename(&staging, path)?;
    if let Some(parent) = path.parent() {
        fs.sync_dir(parent)?;
    }

    Ok((new_dek, new_header))
}

fn write_fresh_header(
    path: &Path,
    file: &mut dyn FsFile,
    fs: &dyn Fs,
    kek: &encryption::KeyEncryptionKey,
    kek_id: KekId,
) -> Result<(DataEncryptionKey, EncryptionHeader), StorageError> {
    let dek = encryption::generate_dek()?;
    let enc_header = encryption::wrap_dek(&dek, kek, kek_id)?;

    let mut header = Vec::with_capacity(V1_RECORD_OFFSET as usize);
    header.extend_from_slice(&WAL_MAGIC);
    header.extend_from_slice(&WAL_VERSION_CURRENT.to_le_bytes());
    header.extend_from_slice(&enc_header.to_bytes());
    file.write_all(&header)?;
    file.sync_all()?;

    if let Some(parent) = path.parent() {
        fs.sync_dir(parent)?;
    }

    Ok((dek, enc_header))
}

fn repair_partial_header(
    path: &Path,
    file: &mut dyn FsFile,
    file_size: u64,
) -> Result<u64, StorageError> {
    if file_size == 0 || file_size >= V1_RECORD_OFFSET {
        return Ok(file_size);
    }

    let mut head = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    file.read_to_end(&mut head)?;

    let partial_v1 = head.starts_with(&WAL_MAGIC);
    let partial_v0 = !partial_v1 && head.len() < ENCRYPTION_HEADER_SIZE;
    if !(partial_v1 || partial_v0) {
        file.seek(SeekFrom::Start(0))?;
        return Ok(file_size);
    }

    tracing::warn!(
        path = %path.display(),
        header_bytes = file_size,
        "WAL recovery: header is shorter than one complete header (write fault \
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
        fs: Arc<dyn Fs>,
        kek: &encryption::KeyEncryptionKey,
        kek_id: KekId,
    ) -> Result<Self, StorageError> {
        let mut file = fs.open_append(path)?;
        let file_size = file.seek(SeekFrom::End(0))?;

        let file_size = repair_partial_header(path, &mut *file, file_size)?;

        let (dek, enc_header, record_count) = if file_size == 0 {
            let (dek, enc_header) = write_fresh_header(path, &mut *file, fs.as_ref(), kek, kek_id)?;
            (dek, enc_header, 0u64)
        } else {
            let mut all_data = Vec::new();
            file.seek(SeekFrom::Start(0))?;
            file.read_to_end(&mut all_data)?;

            let (all_data, persist_migration) = if all_data.starts_with(&WAL_MAGIC) {
                if all_data.len() < WAL_VERSION_HEADER_SIZE {
                    return Err(StorageError::Crypto {
                        reason: "WAL version header is truncated".to_string(),
                    });
                }
                let version = u16::from_le_bytes([all_data[4], all_data[5]]);
                if version > WAL_VERSION_CURRENT {
                    return Err(StorageError::UnsupportedWalVersion { found: version });
                }
                (all_data, false)
            } else {
                let migrated = migrations::apply_migrations(&all_data, 0, WAL_VERSION_CURRENT)?;
                (migrated, true)
            };

            let enc_start = WAL_VERSION_HEADER_SIZE;
            let enc_end = enc_start + ENCRYPTION_HEADER_SIZE;

            if all_data.len() < enc_end {
                return Err(StorageError::Crypto {
                    reason: format!("WAL file too small for headers: {} bytes", all_data.len()),
                });
            }

            let header_arr: [u8; ENCRYPTION_HEADER_SIZE] = all_data[enc_start..enc_end]
                .try_into()
                .map_err(|_| StorageError::Crypto {
                    reason: "failed to read WAL encryption header".to_string(),
                })?;

            let enc_header = EncryptionHeader::from_bytes(&header_arr);
            let dek = encryption::unwrap_dek(&enc_header, kek)?;

            let record_data = &all_data[enc_end..];
            let scan = scan_records(record_data, &dek)?;

            if scan.valid_len == record_data.len() {
                if persist_migration {
                    file.set_len(0)?;
                    file.seek(SeekFrom::Start(0))?;
                    file.write_all(&all_data)?;
                    file.sync_all()?;
                }
                file.seek(SeekFrom::End(0))?;
                (dek, enc_header, scan.count)
            } else {
                tracing::warn!(
                    discarded_bytes = record_data.len() - scan.valid_len,
                    recovered_records = scan.count,
                    "WAL recovery: truncating corrupt tail and re-keying segment"
                );

                let (new_dek, new_header) = rebuild_truncated_segment(
                    path,
                    fs.as_ref(),
                    kek,
                    kek_id,
                    &scan.entries,
                    enc_end + scan.valid_len,
                )?;

                file = fs.open_append(path)?;
                file.seek(SeekFrom::End(0))?;
                (new_dek, new_header, scan.count)
            }
        };

        Ok(Self {
            file: Mutex::new(file),
            path: path.to_path_buf(),
            config,
            rotation: Mutex::new(RotationState {
                dek,
                enc_header,
                record_counter: record_count,
            }),
            pre_rotate_fn: None,
            kek: kek.clone_key(),
            kek_id,
            fs,
            record_start: V1_RECORD_OFFSET,
            commit_signal: (Mutex::new(CommitSignal::default()), Condvar::new()),
            group: Mutex::new(GroupState {
                pending: VecDeque::new(),
                leader_active: false,
                next_ticket: 1,
            }),
            sync_count: AtomicU64::new(0),
            commit_profile: CommitProfile::default(),
            fenced: AtomicBool::new(false),
            segment_len: AtomicU64::new(0),
            early_flush_claimed: AtomicBool::new(false),
            #[cfg(feature = "test-hooks")]
            commit_barrier: None,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn enc_header(&self) -> EncryptionHeader {
        self.rotation
            .lock()
            .expect("rotation mutex poisoned")
            .enc_header
            .clone()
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
             life of this process; restart to clear it. /readyz reports not-ready."
        );
        crate::metrics::metrics().mark_wal_write_fenced(reason);
    }

    pub fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::Acquire)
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
        if self.fenced.load(Ordering::Acquire) {
            return Err(StorageError::Io(std::io::Error::other(
                "WAL fenced after write fault — all subsequent writes rejected",
            )));
        }

        let plaintext = entry.serialize();

        if self.config.sync_mode != SyncMode::EveryWrite {
            return self
                .write_entry_no_sync(plaintext, apply, pre_rotate)
                .map(|()| WalDurabilityHandle::Immediate);
        }

        drop(pre_rotate);

        let (am_leader, ticket) = self.enqueue_slot(plaintext, apply)?;
        Ok(WalDurabilityHandle::Pending { am_leader, ticket })
    }

    fn enqueue_slot<A>(&self, plaintext: Vec<u8>, apply: A) -> Result<(bool, u64), StorageError>
    where
        A: FnOnce() -> Result<(), StorageError>,
    {
        let mut gs = self
            .group
            .lock()
            .map_err(|_| StorageError::Io(std::io::Error::other("WAL group mutex poisoned")))?;
        apply()?;
        let ticket = gs.next_ticket;
        gs.next_ticket += 1;
        gs.pending.push_back(GroupSlot { plaintext, ticket });
        let am_leader = !gs.leader_active;
        gs.leader_active = true;
        Ok((am_leader, ticket))
    }

    pub(crate) fn await_entry_durable<F>(
        &self,
        handle: WalDurabilityHandle,
        pre_rotate: F,
    ) -> Result<(), StorageError>
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        let (am_leader, ticket) = match handle {
            WalDurabilityHandle::Immediate => return Ok(()),
            WalDurabilityHandle::Pending { am_leader, ticket } => (am_leader, ticket),
        };

        #[cfg(feature = "test-hooks")]
        if let Some(ref b) = self.commit_barrier {
            b.wait();
        }

        let mut pre_rotate = Some(pre_rotate);
        if am_leader {
            self.lead_group_commit(pre_rotate.take())?;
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
        if self.fenced.load(Ordering::Acquire) {
            return Err(StorageError::Io(std::io::Error::other(
                "WAL fenced after write fault — all subsequent writes rejected",
            )));
        }

        let plaintext = entry.serialize();

        if self.config.sync_mode != SyncMode::EveryWrite {
            return self.write_entry_no_sync(plaintext, apply, pre_rotate);
        }

        let (am_leader, ticket) = self.enqueue_slot(plaintext, apply)?;

        #[cfg(feature = "test-hooks")]
        if let Some(ref b) = self.commit_barrier {
            b.wait();
        }

        let mut pre_rotate = Some(pre_rotate);
        if am_leader {
            self.lead_group_commit(pre_rotate.take())?;
        }

        self.await_ticket_or_lead(ticket, &mut pre_rotate)
    }

    pub(crate) fn await_applied_durable<F>(&self, pre_rotate: F) -> Result<(), StorageError>
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        if self.config.sync_mode != SyncMode::EveryWrite {
            return Ok(());
        }
        let newest = {
            let gs = self
                .group
                .lock()
                .map_err(|_| StorageError::Io(std::io::Error::other("WAL group mutex poisoned")))?;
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
        let (lock, cv) = &self.commit_signal;
        loop {
            {
                let mut sig = lock.lock().map_err(|_| {
                    StorageError::Io(std::io::Error::other("WAL commit mutex poisoned"))
                })?;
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
                let mut gs = self.group.lock().map_err(|_| {
                    StorageError::Io(std::io::Error::other("WAL group mutex poisoned"))
                })?;
                if gs.leader_active || gs.pending.is_empty() {
                    false
                } else {
                    gs.leader_active = true;
                    true
                }
            };
            if claimed {
                self.lead_group_commit(pre_rotate.take())?;
            }
        }
    }

    fn write_entry_no_sync<A, F>(
        &self,
        plaintext: Vec<u8>,
        apply: A,
        pre_rotate: F,
    ) -> Result<(), StorageError>
    where
        A: FnOnce() -> Result<(), StorageError>,
        F: FnOnce() -> Result<(), StorageError>,
    {
        let mut file = self
            .file
            .lock()
            .map_err(|_| StorageError::Io(std::io::Error::other("WAL mutex poisoned")))?;

        let file_size = file.seek(SeekFrom::End(0))?;
        #[allow(clippy::cast_possible_truncation)]
        let approx_record_size = 4 + plaintext.len() as u64 + encryption::TAG_SIZE as u64 + 4;
        let rotated =
            if self.config.max_size > 0 && file_size + approx_record_size > self.config.max_size {
                pre_rotate()?;
                self.rotate_locked(&mut **file)?;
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

        // INVARIANT: every mutation of `rotation.record_counter` — here, in
        // `commit_batch`, and in `rotate_locked` — happens while this same file
        // mutex is held.  No other writer can take a record number between the
        // reservation below and the rollback, so releasing it is race-free.
        let (record_num, nonce, aad, dek) = {
            let mut rot = self
                .rotation
                .lock()
                .map_err(|_| StorageError::Io(std::io::Error::other("rotation mutex poisoned")))?;
            let record_num = rot.record_counter;
            rot.record_counter += 1;
            let nonce = counter_nonce(record_num);
            let aad = record_num.to_le_bytes();
            let mut dek_bytes = [0u8; 32];
            dek_bytes.copy_from_slice(rot.dek.as_bytes());
            (
                record_num,
                nonce,
                aad,
                DataEncryptionKey::from_bytes(dek_bytes),
            )
        };

        let write_result: Result<(), StorageError> = (|| {
            let ciphertext = encryption::encrypt_section(&plaintext, &dek, &nonce, &aad)?;
            let crc = crc32fast::hash(&ciphertext);

            #[allow(clippy::cast_possible_truncation)]
            let payload_len = ciphertext.len() as u32;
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
                    if let Ok(mut rot) = self.rotation.lock() {
                        rot.record_counter = record_num;
                    } else {
                        self.engage_fence("record_counter_unreleasable");
                    }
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

        Ok(())
    }

    fn lead_group_commit<F>(&self, pre_rotate: Option<F>) -> Result<(), StorageError>
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        let mut guard = LeaderGuard {
            group: &self.group,
            signal: &self.commit_signal,
            in_flight_from: None,
            disarmed: false,
        };

        let mut pre_rotate_opt = pre_rotate;
        let mut batch: Vec<GroupSlot>;
        let mut committed: usize = 0;

        loop {
            {
                let mut gs = self.group.lock().map_err(|_| {
                    StorageError::Io(std::io::Error::other("WAL group mutex poisoned"))
                })?;
                if gs.pending.is_empty() {
                    gs.leader_active = false;
                    guard.disarmed = true;
                    return Ok(());
                }
                if committed >= MAX_LEADER_BATCHES {
                    gs.leader_active = false;
                    guard.disarmed = true;
                    drop(gs);
                    self.announce_leader_vacancy();
                    return Ok(());
                }
                batch = gs.pending.drain(..).collect();
                guard.in_flight_from = Some(batch[0].ticket);
            }

            self.commit_batch(&batch, pre_rotate_opt.take())?;
            guard.in_flight_from = None;
            committed += 1;
        }
    }

    fn announce_leader_vacancy(&self) {
        let (lock, cv) = &self.commit_signal;
        lock.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .leader_vacant = true;
        cv.notify_all();
    }

    fn commit_batch<F>(
        &self,
        batch: &[GroupSlot],
        pre_rotate: Option<F>,
    ) -> Result<(), StorageError>
    where
        F: FnOnce() -> Result<(), StorageError>,
    {
        let commit_result: Result<(), StorageError> = (|| {
            let mut file = self
                .file
                .lock()
                .map_err(|_| StorageError::Io(std::io::Error::other("WAL file mutex poisoned")))?;

            let file_size = file.seek(SeekFrom::End(0))?;
            #[allow(clippy::cast_possible_truncation)]
            let approx_total: u64 = batch
                .iter()
                .map(|s| 4 + s.plaintext.len() as u64 + encryption::TAG_SIZE as u64 + 4)
                .sum();

            let mut segment_start = file_size;
            if self.config.max_size > 0 && file_size + approx_total > self.config.max_size {
                if let Some(f) = pre_rotate {
                    f()?;
                }
                self.rotate_locked(&mut **file)?;
                segment_start = self.record_start;
            }
            self.segment_len
                .store(segment_start + approx_total, Ordering::Relaxed);

            let t_encrypt = Instant::now();
            let (first_record_num, dek) = {
                let mut rot = self.rotation.lock().map_err(|_| {
                    StorageError::Io(std::io::Error::other("rotation mutex poisoned"))
                })?;
                let first = rot.record_counter;
                rot.record_counter += batch.len() as u64;
                let mut dek_bytes = [0u8; 32];
                dek_bytes.copy_from_slice(rot.dek.as_bytes());
                (first, DataEncryptionKey::from_bytes(dek_bytes))
            };

            let cipher = encryption::SectionCipher::new(&dek)?;

            let mut buf: Vec<u8> = Vec::with_capacity(approx_total as usize);
            for (i, slot) in batch.iter().enumerate() {
                let record_num = first_record_num + i as u64;
                let nonce = counter_nonce(record_num);
                let aad = record_num.to_le_bytes();

                #[allow(clippy::cast_possible_truncation)]
                let payload_len = (slot.plaintext.len() + encryption::TAG_SIZE) as u32;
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

        let err_msg = commit_result.as_ref().err().map(|e| e.to_string());
        let t_signal = Instant::now();

        if let Some(last) = batch.last() {
            let (lock, cv) = &self.commit_signal;
            {
                let mut sig = lock.lock().unwrap_or_else(|e| e.into_inner());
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

        Ok(())
    }

    pub fn read_all(&self) -> Result<Vec<WalEntry>, StorageError> {
        let mut file = self
            .file
            .lock()
            .map_err(|_| StorageError::Io(std::io::Error::other("WAL mutex poisoned")))?;

        let dek = {
            let rot = self
                .rotation
                .lock()
                .map_err(|_| StorageError::Io(std::io::Error::other("rotation mutex poisoned")))?;
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(rot.dek.as_bytes());
            DataEncryptionKey::from_bytes(bytes)
        };

        let file_size = file.seek(SeekFrom::End(0))?;
        if file_size <= self.record_start {
            return Ok(Vec::new());
        }

        let mut all_data = Vec::new();
        file.seek(SeekFrom::Start(self.record_start))?;
        file.read_to_end(&mut all_data)?;

        Ok(scan_records(&all_data, &dek)?.entries)
    }

    pub fn sync(&self) -> Result<(), StorageError> {
        let file = self
            .file
            .lock()
            .map_err(|_| StorageError::Io(std::io::Error::other("WAL mutex poisoned")))?;
        file.sync_all()?;
        Ok(())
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

    pub(crate) fn claim_early_flush(&self) -> bool {
        let max = self.config.max_size;
        max > 0
            && self.segment_len.load(Ordering::Relaxed) >= max - max / 32
            && !self.early_flush_claimed.swap(true, Ordering::AcqRel)
    }

    pub(crate) fn release_early_flush(&self) {
        self.early_flush_claimed.store(false, Ordering::Release);
    }

    pub(crate) fn set_pre_rotate_fn(
        &mut self,
        f: impl Fn() -> Result<(), StorageError> + Send + Sync + 'static,
    ) {
        self.pre_rotate_fn = Some(Arc::new(f));
    }

    #[cfg(test)]
    pub(crate) fn run_pre_rotate_fn(&self) -> Result<(), StorageError> {
        match self.pre_rotate_fn {
            Some(ref flush) => flush(),
            None => Ok(()),
        }
    }

    fn rotate_locked(&self, file: &mut dyn FsFile) -> Result<(), StorageError> {
        let new_dek = encryption::generate_dek()?;
        let mut kek_bytes = [0u8; 32];
        kek_bytes.copy_from_slice(self.kek.as_bytes());
        let kek = encryption::KeyEncryptionKey::from_bytes(kek_bytes);
        let new_enc_header = encryption::wrap_dek(&new_dek, &kek, self.kek_id)?;

        if let Some(ref flush) = self.pre_rotate_fn {
            flush()?;
        }
        self.early_flush_claimed.store(false, Ordering::Release);

        let rotate_result: Result<(), StorageError> = (|| {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;

            let mut header = Vec::with_capacity(V1_RECORD_OFFSET as usize);
            header.extend_from_slice(&WAL_MAGIC);
            header.extend_from_slice(&WAL_VERSION_CURRENT.to_le_bytes());
            header.extend_from_slice(&new_enc_header.to_bytes());
            file.write_all(&header)?;

            if self.config.sync_mode == SyncMode::EveryWrite {
                file.sync_all()?;
            }
            Ok(())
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

        {
            let mut rot = self
                .rotation
                .lock()
                .map_err(|_| StorageError::Io(std::io::Error::other("rotation mutex poisoned")))?;
            rot.dek = new_dek;
            rot.enc_header = new_enc_header;
            rot.record_counter = 0;
        }

        Ok(())
    }
}

impl std::fmt::Debug for Wal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let record_counter = self
            .rotation
            .try_lock()
            .map(|r| r.record_counter)
            .unwrap_or(0);
        f.debug_struct("Wal")
            .field("path", &self.path)
            .field("config", &self.config)
            .field("record_counter", &record_counter)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::RealmId;
    use crate::storage::encryption::KEK_ID_SIZE;
    use crate::storage::fs::RealFs;
    use proptest::prelude::*;
    use std::io::Write;

    fn test_kek() -> (encryption::KeyEncryptionKey, KekId) {
        let mut kek_bytes = [0u8; 32];
        for i in 0..32 {
            kek_bytes[i] = (i * 13 + 7) as u8;
        }
        let kek = encryption::KeyEncryptionKey::from_bytes(kek_bytes);
        let kek_id = [0x42u8; KEK_ID_SIZE];
        (kek, kek_id)
    }

    fn open_test_wal(path: &Path, config: WalConfig) -> Wal {
        let (kek, kek_id) = test_kek();
        Wal::open_with_fs(path, config, Arc::new(RealFs), &kek, kek_id).expect("open wal")
    }

    fn make_entry(key: &[u8], value: &[u8], op: WalOperation) -> WalEntry {
        WalEntry {
            timestamp: Timestamp::from_micros(1_700_000_000_000_000),
            realm_id: RealmId::new(Uuid::new_v4()),
            operation: op,
            key: key.to_vec(),
            value: value.to_vec(),
        }
    }

    #[test]
    fn new_wal_file_has_hwal_version_header() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let wal = open_test_wal(
            &wal_path,
            WalConfig {
                max_size: 0,
                sync_mode: SyncMode::None,
            },
        );
        drop(wal);

        let data = std::fs::read(&wal_path).expect("read wal file");
        assert!(
            data.starts_with(b"HWAL"),
            "new WAL should start with HWAL magic, got: {:?}",
            &data[..4.min(data.len())]
        );
        assert_eq!(
            u16::from_le_bytes([data[4], data[5]]),
            1,
            "expected format version 1"
        );
        assert_eq!(
            data.len(),
            V1_RECORD_OFFSET as usize,
            "new empty WAL should be exactly {} bytes",
            V1_RECORD_OFFSET
        );
    }

    #[test]
    fn write_fence_is_reported_and_metered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let wal = open_test_wal(
            &wal_path,
            WalConfig {
                max_size: 0,
                sync_mode: SyncMode::None,
            },
        );

        assert!(!wal.is_fenced(), "a healthy WAL must not report a fence");
        assert!(
            !crate::metrics::metrics()
                .render()
                .contains("hearth_wal_write_fenced"),
            "the fence time series must be absent until a fence engages"
        );

        wal.engage_fence("test_fault");

        assert!(wal.is_fenced(), "the fence must be reported once engaged");
        wal.append(&make_entry(b"after-fence", b"v", WalOperation::Put))
            .expect_err("a fenced WAL must refuse every write");

        let rendered = crate::metrics::metrics().render();
        assert!(
            rendered.contains("hearth_wal_write_fenced{reason=\"test_fault\"} 1"),
            "the fence must raise its metric; got: {rendered}"
        );
    }

    #[test]
    fn legacy_v0_wal_with_records_migrated_and_persisted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("legacy-records.wal");
        let config = WalConfig {
            max_size: 0,
            sync_mode: SyncMode::None,
        };

        let entry1 = make_entry(b"v0-key-1", b"v0-val-1", WalOperation::Put);
        let entry2 = make_entry(b"v0-key-2", b"v0-val-2", WalOperation::Put);

        {
            let wal = open_test_wal(&wal_path, config.clone());
            wal.append(&entry1).expect("append 1");
            wal.append(&entry2).expect("append 2");
        }
        let v1_bytes = std::fs::read(&wal_path).expect("read v1");
        std::fs::write(&wal_path, &v1_bytes[WAL_VERSION_HEADER_SIZE..]).expect("write v0");

        {
            let wal = open_test_wal(&wal_path, config.clone());
            assert_eq!(
                wal.read_all().expect("read migrated"),
                vec![entry1.clone(), entry2.clone()],
                "a v0 segment's records must survive the migration"
            );
        }

        let migrated = std::fs::read(&wal_path).expect("re-read");
        assert_eq!(
            migrated, v1_bytes,
            "the migrated form must be written back to disk"
        );

        let wal = open_test_wal(&wal_path, config);
        assert_eq!(
            wal.read_all().expect("read after restart"),
            vec![entry1, entry2],
            "the persisted migration must reopen as a v1 segment"
        );
    }

    #[test]
    fn corrupt_magic_does_not_rewrite_the_segment() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let config = WalConfig {
            max_size: 0,
            sync_mode: SyncMode::None,
        };

        {
            let wal = open_test_wal(&wal_path, config.clone());
            wal.append(&make_entry(b"key-1", b"value-1", WalOperation::Put))
                .expect("append 1");
            wal.append(&make_entry(b"key-2", b"value-2", WalOperation::Put))
                .expect("append 2");
        }

        let mut bytes = std::fs::read(&wal_path).expect("read wal");
        bytes[0] = b'X';
        std::fs::write(&wal_path, &bytes).expect("write corrupted wal");

        let (kek, kek_id) = test_kek();
        let result = Wal::open_with_fs(&wal_path, config, Arc::new(RealFs), &kek, kek_id);
        assert!(
            result.is_err(),
            "a corrupt magic must not open as a legacy v0 segment"
        );

        assert_eq!(
            std::fs::read(&wal_path).expect("re-read wal"),
            bytes,
            "a failed open must leave the segment byte-identical, so the \
             operator can still repair or copy it"
        );
    }

    #[test]
    fn partial_wal_header_reinitialised_rather_than_refused() {
        for truncate_to in [1u64, 3, 5, 40, 81] {
            let dir = tempfile::tempdir().expect("tempdir");
            let wal_path = dir.path().join("test.wal");
            let config = WalConfig {
                max_size: 0,
                sync_mode: SyncMode::None,
            };

            let entry = make_entry(b"after-repair", b"value", WalOperation::Put);

            {
                let wal = open_test_wal(&wal_path, config.clone());
                drop(wal);
            }
            {
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&wal_path)
                    .expect("open for truncation");
                file.set_len(truncate_to).expect("truncate header");
            }

            {
                let wal = open_test_wal(&wal_path, config.clone());
                assert_eq!(
                    wal.read_all().expect("read after repair"),
                    vec![],
                    "a {truncate_to}-byte header holds no record"
                );
                wal.append(&entry).expect("append after repair");
            }

            let wal = open_test_wal(&wal_path, config);
            assert_eq!(
                wal.read_all().expect("read after restart"),
                vec![entry],
                "the record written after repair must replay (truncate_to={truncate_to})"
            );
        }
    }

    #[test]
    fn legacy_v0_wal_migrated_to_v1_on_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("legacy.wal");
        let (kek, kek_id) = test_kek();

        {
            let dek = encryption::generate_dek().expect("generate dek");
            let enc_header = encryption::wrap_dek(&dek, &kek, kek_id).expect("wrap dek");
            std::fs::write(&wal_path, enc_header.to_bytes()).expect("write v0 wal");
        }

        let wal = Wal::open_with_fs(
            &wal_path,
            WalConfig::default(),
            Arc::new(RealFs),
            &kek,
            kek_id,
        )
        .expect("open migrated wal");
        let entries = wal.read_all().expect("read migrated wal");
        assert!(
            entries.is_empty(),
            "migrated empty WAL should have no records"
        );
        drop(wal);

        let data = std::fs::read(&wal_path).expect("read migrated file");
        assert!(
            data.starts_with(b"HWAL"),
            "v0 file should have been migrated to v1 on open"
        );
        assert_eq!(
            u16::from_le_bytes([data[4], data[5]]),
            1,
            "migrated file should be at version 1"
        );
    }

    #[test]
    fn v1_wal_entries_survive_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let entry = make_entry(b"persist-key", b"persist-val", WalOperation::Put);

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            wal.append(&entry).expect("append");
        }
        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            let entries = wal.read_all().expect("read all");
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].key, b"persist-key");
            assert_eq!(entries[0].value, b"persist-val");
        }
    }

    #[test]
    fn wal_entry_put_serde_round_trip() {
        let entry = make_entry(b"users/alice", b"data-here", WalOperation::Put);
        let bytes = entry.serialize();
        let decoded = WalEntry::deserialize(&bytes).expect("deserialize");
        assert_eq!(entry, decoded);
    }

    #[test]
    fn wal_entry_delete_serde_round_trip() {
        let entry = make_entry(b"users/bob", b"", WalOperation::Delete);
        let bytes = entry.serialize();
        let decoded = WalEntry::deserialize(&bytes).expect("deserialize");
        assert_eq!(entry, decoded);
    }

    #[test]
    fn empty_wal_returns_no_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let wal = open_test_wal(&wal_path, WalConfig::default());
        let entries = wal.read_all().expect("read");
        assert_eq!(entries, [] as [crate::storage::wal::WalEntry; 0]);
    }

    #[test]
    fn append_single_entry_and_read_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let wal = open_test_wal(&wal_path, WalConfig::default());

        let entry = make_entry(b"key1", b"value1", WalOperation::Put);
        wal.append(&entry).expect("append");

        let entries = wal.read_all().expect("read");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], entry);
    }

    #[test]
    fn append_multiple_preserves_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let wal = open_test_wal(&wal_path, WalConfig::default());

        let mut expected = Vec::new();
        for i in 0..10 {
            let entry = make_entry(
                format!("key{i}").as_bytes(),
                format!("val{i}").as_bytes(),
                WalOperation::Put,
            );
            wal.append(&entry).expect("append");
            expected.push(entry);
        }

        let entries = wal.read_all().expect("read");
        assert_eq!(entries.len(), 10);
        assert_eq!(entries, expected);
    }

    #[test]
    fn wal_data_persists_across_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");

        let entry = make_entry(b"durable-key", b"durable-val", WalOperation::Put);

        {
            let wal = open_test_wal(
                &wal_path,
                WalConfig {
                    sync_mode: SyncMode::EveryWrite,
                    ..WalConfig::default()
                },
            );
            wal.append(&entry).expect("append");
        }

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            let entries = wal.read_all().expect("read");
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0], entry);
        }
    }

    #[test]
    fn wal_recovery_stops_at_corruption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");

        let entry1 = make_entry(b"good1", b"val1", WalOperation::Put);
        let entry2 = make_entry(b"good2", b"val2", WalOperation::Put);

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            wal.append(&entry1).expect("append 1");
            wal.append(&entry2).expect("append 2");
        }

        {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .expect("open for corruption");
            file.write_all(b"GARBAGE_CORRUPT_DATA_HERE")
                .expect("write garbage");
            file.sync_all().expect("sync");
        }

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            let entries = wal.read_all().expect("read");
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0], entry1);
            assert_eq!(entries[1], entry2);
        }
    }

    #[test]
    fn corrupt_tail_truncated_so_post_recovery_appends_survive_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");

        let entry1 = make_entry(b"good1", b"val1", WalOperation::Put);
        let entry2 = make_entry(b"good2", b"val2", WalOperation::Put);
        let post = make_entry(b"post-recovery", b"must-survive", WalOperation::Put);

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            wal.append(&entry1).expect("append 1");
            wal.append(&entry2).expect("append 2");
        }

        let original = std::fs::read(&wal_path).expect("read wal file");
        let original_header: Vec<u8> = original
            [WAL_VERSION_HEADER_SIZE..WAL_VERSION_HEADER_SIZE + ENCRYPTION_HEADER_SIZE]
            .to_vec();

        const GARBAGE: &[u8] = b"POWER_LOSS_GARBAGE_PARTIAL_RECORD";
        {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .expect("open for corruption");
            file.write_all(GARBAGE).expect("write garbage");
            file.sync_all().expect("sync");
        }

        let corrupt_size = std::fs::metadata(&wal_path).expect("stat").len();

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            let entries = wal.read_all().expect("read after recovery");
            assert_eq!(entries, vec![entry1.clone(), entry2.clone()]);
        }

        let recovered = std::fs::read(&wal_path).expect("read wal file");
        assert!(
            (recovered.len() as u64) < corrupt_size,
            "corrupt tail must be truncated on recovery: {corrupt_size} -> {} bytes",
            recovered.len()
        );
        assert!(
            !recovered.windows(GARBAGE.len()).any(|w| w == GARBAGE),
            "the corrupt tail bytes must not remain in the recovered segment"
        );
        assert_ne!(
            &recovered[WAL_VERSION_HEADER_SIZE..WAL_VERSION_HEADER_SIZE + ENCRYPTION_HEADER_SIZE],
            &original_header[..],
            "recovery must install a fresh wrapped DEK"
        );

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            wal.append(&post).expect("append after recovery");
        }

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            let entries = wal.read_all().expect("read after second open");
            assert_eq!(
                entries,
                vec![entry1, entry2, post],
                "post-recovery append must survive the next restart"
            );
        }
    }

    fn frame_offset(data: &[u8], index: usize) -> usize {
        #[allow(clippy::cast_possible_truncation)]
        let mut pos = V1_RECORD_OFFSET as usize;
        for _ in 0..index {
            let len =
                u32::from_le_bytes(data[pos..pos + 4].try_into().expect("len bytes")) as usize;
            pos += 4 + len + 4;
        }
        pos
    }

    #[test]
    fn open_refuses_mid_segment_corruption_and_preserves_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");

        let entries: Vec<WalEntry> = (0..4)
            .map(|i| make_entry(format!("key-{i}").as_bytes(), b"val", WalOperation::Put))
            .collect();
        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            for e in &entries {
                wal.append(e).expect("append");
            }
        }

        let mut data = std::fs::read(&wal_path).expect("read wal");
        let target = frame_offset(&data, 1) + 4;
        data[target] ^= 0x01;
        std::fs::write(&wal_path, &data).expect("write corrupted wal");

        let (kek, kek_id) = test_kek();
        let result = Wal::open_with_fs(
            &wal_path,
            WalConfig::default(),
            Arc::new(RealFs),
            &kek,
            kek_id,
        );
        match result {
            Err(StorageError::WalMidSegmentCorruption {
                recovered_records, ..
            }) => {
                assert_eq!(
                    recovered_records, 1,
                    "one record replays before the corruption"
                );
            }
            Err(other) => panic!("expected WalMidSegmentCorruption, got: {other}"),
            Ok(_) => {
                panic!("open must refuse a mid-segment corruption with valid records after it")
            }
        }

        let after = std::fs::read(&wal_path).expect("read wal after refused open");
        assert_eq!(after, data, "a refused open must not rewrite the segment");
    }

    #[test]
    fn open_refuses_corrupt_length_field_hiding_survivors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");

        let entries: Vec<WalEntry> = (0..4)
            .map(|i| make_entry(format!("key-{i}").as_bytes(), b"val", WalOperation::Put))
            .collect();
        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            for e in &entries {
                wal.append(e).expect("append");
            }
        }

        let mut data = std::fs::read(&wal_path).expect("read wal");
        let len_field = frame_offset(&data, 1);
        data[len_field..len_field + 4].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        std::fs::write(&wal_path, &data).expect("write corrupted wal");

        let (kek, kek_id) = test_kek();
        let result = Wal::open_with_fs(
            &wal_path,
            WalConfig::default(),
            Arc::new(RealFs),
            &kek,
            kek_id,
        );
        match result {
            Err(StorageError::WalMidSegmentCorruption { .. }) => {}
            Err(other) => panic!("expected WalMidSegmentCorruption, got: {other}"),
            Ok(_) => panic!("open must refuse a corrupt length field that hides survivors"),
        }

        let after = std::fs::read(&wal_path).expect("read wal after refused open");
        assert_eq!(after, data, "a refused open must not rewrite the segment");
    }

    #[test]
    fn open_refuses_an_authenticated_record_that_does_not_decode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let config = WalConfig {
            max_size: 0,
            sync_mode: SyncMode::None,
        };

        {
            let wal = open_test_wal(&wal_path, config.clone());
            wal.append(&make_entry(b"before", b"v", WalOperation::Put))
                .expect("append");
            let mut undecodable = make_entry(b"future", b"v", WalOperation::Put).serialize();
            undecodable[24] = 0x7F;
            assert!(WalEntry::deserialize(&undecodable).is_err());
            wal.write_entry_no_sync(undecodable, || Ok(()), || Ok(()))
                .expect("write the undecodable record");
            wal.append(&make_entry(b"after-1", b"v", WalOperation::Put))
                .expect("append");
            wal.append(&make_entry(b"after-2", b"v", WalOperation::Put))
                .expect("append");
        }
        let before = std::fs::read(&wal_path).expect("read wal");

        let (kek, kek_id) = test_kek();
        let result = Wal::open_with_fs(&wal_path, config, Arc::new(RealFs), &kek, kek_id);
        match result {
            Err(StorageError::DeserializationFailed { reason }) => {
                assert!(
                    reason.contains("record 1"),
                    "the error must name the undecodable record: {reason}"
                );
            }
            Err(other) => panic!("expected DeserializationFailed, got: {other}"),
            Ok(wal) => panic!(
                "open must refuse an authenticated record that does not decode; it replayed {} \
                 record(s) and truncated the rest",
                wal.read_all().map(|e| e.len()).unwrap_or_default()
            ),
        }

        let after = std::fs::read(&wal_path).expect("read wal after refused open");
        assert_eq!(after, before, "a refused open must not rewrite the segment");
    }

    #[test]
    fn wal_rotation_at_size_threshold() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");

        let config = WalConfig {
            max_size: 500,
            sync_mode: SyncMode::None,
        };
        let wal = open_test_wal(&wal_path, config);

        for i in 0..20 {
            let entry = make_entry(
                format!("key-{i}").as_bytes(),
                format!("value-{i}").as_bytes(),
                WalOperation::Put,
            );
            wal.append(&entry).expect("append");
        }

        let entries = wal.read_all().expect("read");
        assert!(
            entries.len() < 20,
            "expected rotation to truncate, got {} entries",
            entries.len()
        );
    }

    #[test]
    fn wal_reads_across_rotation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");

        let config = WalConfig {
            max_size: 500,
            sync_mode: SyncMode::None,
        };
        let wal = open_test_wal(&wal_path, config);

        for i in 0..30 {
            let entry = make_entry(
                format!("burst-{i}").as_bytes(),
                format!("val-{i}").as_bytes(),
                WalOperation::Put,
            );
            wal.append(&entry).expect("append");
        }

        let post_entry = make_entry(b"post-rotate", b"survives", WalOperation::Put);
        wal.append(&post_entry).expect("append post");

        let entries = wal.read_all().expect("read");
        assert!(
            entries.iter().any(|e| e.key == b"post-rotate"),
            "post-rotation entry should be readable"
        );
    }

    #[test]
    fn rotation_counter_resets_atomically_with_dek() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("rot_atomic.wal");

        let config = WalConfig {
            max_size: 600,
            sync_mode: SyncMode::EveryWrite,
        };

        let post1 = make_entry(b"post-rotate-1", b"val-1", WalOperation::Put);
        let post2 = make_entry(b"post-rotate-2", b"val-2", WalOperation::Put);
        let post3 = make_entry(b"post-rotate-3", b"val-3", WalOperation::Put);

        {
            let wal = open_test_wal(&wal_path, config.clone());
            for i in 0..10u8 {
                wal.append(&make_entry(
                    format!("fill-{i}").as_bytes(),
                    b"filler",
                    WalOperation::Put,
                ))
                .expect("fill");
            }
            wal.append(&post1).expect("post1");
            wal.append(&post2).expect("post2");
            wal.append(&post3).expect("post3");

            let entries = wal.read_all().expect("read live");
            assert!(
                entries.iter().any(|e| e.key == b"post-rotate-1"),
                "post1 must be readable after rotation"
            );
            assert!(
                entries.iter().any(|e| e.key == b"post-rotate-2"),
                "post2 must be readable after rotation"
            );
            assert!(
                entries.iter().any(|e| e.key == b"post-rotate-3"),
                "post3 must be readable after rotation"
            );
        }

        {
            let wal = open_test_wal(&wal_path, config);
            assert!(
                wal.read_all()
                    .expect("read after reopen")
                    .iter()
                    .any(|e| e.key == b"post-rotate-1"),
                "post1 must survive WAL reopen"
            );
            wal.append(&make_entry(b"after-reopen", b"ok", WalOperation::Put))
                .expect("append after reopen");
            assert!(
                wal.read_all()
                    .expect("read after extra append")
                    .iter()
                    .any(|e| e.key == b"after-reopen"),
                "entry written after reopen must be readable"
            );
        }
    }

    #[test]
    fn counter_reconstructed_from_disk_on_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("counter_reopen.wal");
        const N: usize = 5;

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            for i in 0..N {
                wal.append(&make_entry(
                    format!("k{i}").as_bytes(),
                    format!("v{i}").as_bytes(),
                    WalOperation::Put,
                ))
                .expect("write");
            }
        }

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            assert_eq!(
                wal.read_all().expect("read before extra").len(),
                N,
                "expected {N} entries before extra write"
            );
            wal.append(&make_entry(b"extra", b"e", WalOperation::Put))
                .expect("extra write");
            let after = wal.read_all().expect("read after extra");
            assert_eq!(after.len(), N + 1, "expected {} entries", N + 1);
            assert_eq!(after.last().expect("last").key, b"extra");
        }
    }

    #[test]
    fn wal_tampered_gcm_ciphertext_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");

        let entry1 = make_entry(b"good1", b"val1", WalOperation::Put);
        let entry2 = make_entry(b"good2", b"val2", WalOperation::Put);

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            wal.append(&entry1).expect("append 1");
            wal.append(&entry2).expect("append 2");
        }

        {
            let mut data = std::fs::read(&wal_path).expect("read wal");
            let mut pos = V1_RECORD_OFFSET as usize;

            if pos + 4 <= data.len() {
                let len0 = u32::from_le_bytes(data[pos..pos + 4].try_into().expect("4-byte slice"))
                    as usize;
                pos += 4 + len0 + 4;
            }
            if pos + 4 <= data.len() {
                let len1 = u32::from_le_bytes(data[pos..pos + 4].try_into().expect("4-byte slice"))
                    as usize;
                let tag_pos = pos + 4 + len1 - 1;
                data[tag_pos] ^= 0xFF;
            }

            std::fs::write(&wal_path, &data).expect("write tampered wal");
        }

        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            let entries = wal.read_all().expect("read");
            assert_eq!(
                entries.len(),
                1,
                "only first record should survive tampering"
            );
            assert_eq!(entries[0], entry1);
        }
    }

    fn arb_wal_entry() -> impl Strategy<Value = WalEntry> {
        (
            any::<i64>(),
            any::<[u8; 16]>(),
            prop_oneof![Just(0u8), Just(1u8)],
            prop::collection::vec(any::<u8>(), 0..256),
            prop::collection::vec(any::<u8>(), 0..256),
        )
            .prop_map(|(ts, uuid_bytes, op_byte, key, value)| {
                let operation = if op_byte == 0 {
                    WalOperation::Put
                } else {
                    WalOperation::Delete
                };
                WalEntry {
                    timestamp: Timestamp::from_micros(ts),
                    realm_id: RealmId::new(Uuid::from_bytes(uuid_bytes)),
                    operation,
                    key,
                    value,
                }
            })
    }

    #[test]
    fn decode_batch_payload_oversized_count_does_not_over_allocate() {
        let mut data = vec![0u8; 4];
        data[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let result = decode_batch_payload(&data).expect("capped count → empty Ok, not OOM");
        assert!(result.is_empty(), "no sub-entry bytes → no entries decoded");
    }

    proptest! {
        #[test]
        fn proptest_entry_serde_round_trip(entry in arb_wal_entry()) {
            let bytes = entry.serialize();
            let decoded = WalEntry::deserialize(&bytes).expect("deserialize");
            prop_assert_eq!(entry, decoded);
        }

        #[test]
        fn proptest_random_writes_maintain_order(
            entries in prop::collection::vec(arb_wal_entry(), 1..50)
        ) {
            let dir = tempfile::tempdir().expect("tempdir");
            let wal_path = dir.path().join("test.wal");
            let config = WalConfig {
                max_size: u64::MAX,
                sync_mode: SyncMode::None,
            };
            let wal = open_test_wal(&wal_path, config);

            for entry in &entries {
                wal.append(entry).expect("append");
            }

            let read_back = wal.read_all().expect("read");
            prop_assert_eq!(entries, read_back);
        }

        #[test]
        fn proptest_wal_replay_prefix_consistency(
            entries in prop::collection::vec(arb_wal_entry(), 1..30)
        ) {
            let dir = tempfile::tempdir().expect("tempdir");
            let wal_path = dir.path().join("test.wal");
            let config = WalConfig {
                max_size: u64::MAX,
                sync_mode: SyncMode::None,
            };

            {
                let wal = open_test_wal(&wal_path, config.clone());
                for entry in &entries {
                    wal.append(entry).expect("append");
                }
            }

            {
                let wal = open_test_wal(&wal_path, config);
                let read_back = wal.read_all().expect("read");
                prop_assert_eq!(entries, read_back);
            }
        }
    }

    fn test_signal() -> (Mutex<CommitSignal>, Condvar) {
        (Mutex::new(CommitSignal::default()), Condvar::new())
    }

    #[test]
    fn leader_guard_drop_does_not_fail_committed_writer() {
        let signal = test_signal();
        signal.0.lock().expect("fresh mutex").completed = 3;

        let group = Mutex::new(GroupState {
            pending: VecDeque::new(),
            leader_active: true,
            next_ticket: 4,
        });

        let guard = LeaderGuard {
            group: &group,
            signal: &signal,
            in_flight_from: None,
            disarmed: false,
        };
        drop(guard);

        let sig = signal.0.lock().expect("signal mutex must not be poisoned");
        assert_eq!(
            sig.completed, 3,
            "watermark must not regress on an armed drop"
        );
        match &sig.failed_from {
            None => {}
            Some((from, msg)) => panic!(
                "committed writers must not be retroactively failed; \
                 got failed_from=({from}, {msg})"
            ),
        }
    }

    #[test]
    fn leader_guard_drop_on_poisoned_group_mutex_releases_in_flight() {
        let signal = test_signal();
        let group = Arc::new(Mutex::new(GroupState {
            pending: VecDeque::new(),
            leader_active: true,
            next_ticket: 3,
        }));

        {
            let g = Arc::clone(&group);
            std::thread::spawn(move || {
                let _lock = g.lock().expect("fresh mutex should not be poisoned");
                panic!("poison the group mutex for R2 test");
            })
            .join()
            .expect_err("spawned thread must have panicked");
        }
        assert!(
            group.lock().is_err(),
            "group mutex must be poisoned after thread panic"
        );

        let guard = LeaderGuard {
            group: &group,
            signal: &signal,
            in_flight_from: Some(1),
            disarmed: false,
        };
        drop(guard);

        let sig = signal.0.lock().expect("signal mutex must not be poisoned");
        assert_eq!(
            sig.completed, 2,
            "watermark must cover every issued ticket so no writer waits forever"
        );
        let (from, msg) = sig
            .failed_from
            .as_ref()
            .expect("in-flight writer must receive an error on the drop path");
        assert_eq!(*from, 1, "failure must start at the in-flight batch");
        assert!(!msg.is_empty(), "error message must be populated");
    }

    #[test]
    fn earlier_tickets_keep_their_ack_when_a_later_batch_fails() {
        let signal = test_signal();
        {
            let mut sig = signal.0.lock().expect("fresh mutex");
            sig.completed = 10;
            sig.failed_from = Some((6, "write fault".to_string()));
        }
        let sig = signal.0.lock().expect("mutex");
        for t in 1..=5u64 {
            let failed = matches!(&sig.failed_from, Some((from, _)) if t >= *from);
            assert!(
                !failed,
                "ticket {t} committed before the fault must stay OK"
            );
        }
        for t in 6..=10u64 {
            let failed = matches!(&sig.failed_from, Some((from, _)) if t >= *from);
            assert!(
                failed,
                "ticket {t} at or after the fault must report failure"
            );
        }
    }

    struct PacedSyncFs {
        gate: Arc<(Mutex<bool>, Condvar)>,
        entered: Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
        delay: std::time::Duration,
    }

    struct PacedSyncFile {
        inner: Box<dyn FsFile>,
        gate: Arc<(Mutex<bool>, Condvar)>,
        entered: Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
        delay: std::time::Duration,
    }

    impl FsFile for PacedSyncFile {
        fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
            self.inner.write_all(buf)
        }
        fn read_to_end(&mut self, buf: &mut Vec<u8>) -> std::io::Result<usize> {
            self.inner.read_to_end(buf)
        }
        fn sync_all(&self) -> std::io::Result<()> {
            self.inner.sync_all()
        }
        fn sync_data(&self) -> std::io::Result<()> {
            if let Some(tx) = self.entered.lock().expect("entered").take() {
                let _ = tx.send(());
                let (lock, cv) = &*self.gate;
                let mut closed = lock.lock().expect("gate");
                while *closed {
                    closed = cv.wait(closed).expect("gate wait");
                }
            } else {
                std::thread::sleep(self.delay);
            }
            self.inner.sync_data()
        }
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
        fn set_len(&self, size: u64) -> std::io::Result<()> {
            self.inner.set_len(size)
        }
    }

    impl Fs for PacedSyncFs {
        fn open_append(&self, path: &Path) -> std::io::Result<Box<dyn FsFile>> {
            Ok(Box::new(PacedSyncFile {
                inner: RealFs.open_append(path)?,
                gate: Arc::clone(&self.gate),
                entered: Arc::clone(&self.entered),
                delay: self.delay,
            }))
        }
        fn create(&self, path: &Path) -> std::io::Result<Box<dyn FsFile>> {
            Ok(Box::new(PacedSyncFile {
                inner: RealFs.create(path)?,
                gate: Arc::clone(&self.gate),
                entered: Arc::clone(&self.entered),
                delay: self.delay,
            }))
        }
        fn open_read(&self, path: &Path) -> std::io::Result<Box<dyn FsFile>> {
            RealFs.open_read(path)
        }
        fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
            RealFs.read(path)
        }
        fn write(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
            RealFs.write(path, data)
        }
        fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
            RealFs.create_dir_all(path)
        }
        fn read_dir(&self, path: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
            RealFs.read_dir(path)
        }
        fn remove_file(&self, path: &Path) -> std::io::Result<()> {
            RealFs.remove_file(path)
        }
        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            RealFs.rename(from, to)
        }
        fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
            RealFs.sync_dir(dir)
        }
    }

    #[test]
    fn a_group_commit_leader_returns_while_writers_keep_the_queue_busy() {
        const LEADER_BOUND: u64 = 32;
        const GIVE_UP_AT: u64 = 400;

        let dir = tempfile::tempdir().expect("tempdir");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let gate = Arc::new((Mutex::new(true), Condvar::new()));
        let fs = Arc::new(PacedSyncFs {
            gate: Arc::clone(&gate),
            entered: Arc::new(Mutex::new(Some(entered_tx))),
            delay: std::time::Duration::from_millis(2),
        });
        let (kek, kek_id) = test_kek();
        let wal = Arc::new(
            Wal::open_with_fs(
                &dir.path().join("test.wal"),
                WalConfig::default(),
                fs,
                &kek,
                kek_id,
            )
            .expect("open wal"),
        );

        let probe = {
            let wal = Arc::clone(&wal);
            std::thread::spawn(move || {
                wal.append(&make_entry(b"probe", b"v", WalOperation::Put))
                    .expect("probe append");
                wal.commit_profile().batches
            })
        };
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the probe never reached its fsync");

        let stop = Arc::new(AtomicBool::new(false));
        let writers: Vec<_> = (0..8)
            .map(|w| {
                let wal = Arc::clone(&wal);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut n = 0u64;
                    while !stop.load(Ordering::SeqCst) && wal.commit_profile().batches < GIVE_UP_AT
                    {
                        wal.append(&make_entry(
                            format!("w{w}-{n}").as_bytes(),
                            b"v",
                            WalOperation::Put,
                        ))
                        .expect("writer append");
                        n += 1;
                    }
                    n
                })
            })
            .collect();

        {
            let (lock, cv) = &*gate;
            *lock.lock().expect("gate") = false;
            cv.notify_all();
        }
        let batches_when_probe_returned = probe.join().expect("probe");
        stop.store(true, Ordering::SeqCst);
        let written: u64 = writers.into_iter().map(|w| w.join().expect("writer")).sum();

        assert!(
            batches_when_probe_returned <= LEADER_BOUND,
            "the leader's own write returned only after {batches_when_probe_returned} batches: \
             it kept leading while other writers kept the queue non-empty"
        );
        let replayed = wal.read_all().expect("read back").len() as u64;
        assert_eq!(
            replayed,
            written + 1,
            "every acknowledged append is in the WAL"
        );
    }
}
