use crate::core::LockUnpoisoned;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::storage::encryption::{
    decrypt_kek, encrypt_kek, generate_host_key, generate_kek, HostKey, KekId, KeyEncryptionKey,
    KEK_ID_SIZE,
};
use crate::storage::error::{u32_len, StorageError};
use crate::storage::fs::Fs;
#[cfg(test)]
use crate::storage::fs::RealFs;

const KEY_FILE_VERSION: u16 = 0x0002;
const ONE_KEY_FILE_VERSION: u16 = 0x0001;
const KEY_FILE_VERSION_SIZE: usize = 2;

const KEY_OF_A_ONE_KEY_FILE: KekId = uuid::Uuid::from_u128(1).into_bytes();

const HOST_KEY_MAGIC: &[u8; 8] = b"HRTHHKY1";
const HOST_KEY_FILE_SIZE: usize = 8 + 32 + 32;
const HOST_KEY_HMAC_CONTEXT: &[u8] = b"hearth:host-key-file:integrity:v1";

type Keks = Vec<(KekId, KeyEncryptionKey)>;

pub(crate) struct KeyRegistry {
    host_key: HostKey,
    keks: Mutex<Keks>,
    needs: Needs,
    key_file_path: PathBuf,
    fs: Arc<dyn Fs>,
    raft_log_may_need_old_keks: AtomicBool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Needs {
    Nothing,
    ItsFileWritten,
    FirstKey,
    NewKey,
}

impl KeyRegistry {
    #[cfg(test)]
    pub(crate) fn load(data_dir: &Path, dev_mode: bool) -> Result<Self, StorageError> {
        Self::load_with_fs(data_dir, Arc::new(RealFs), dev_mode)
    }

    pub(crate) fn load_with_fs(
        data_dir: &Path,
        fs: Arc<dyn Fs>,
        dev_mode: bool,
    ) -> Result<Self, StorageError> {
        fs.create_dir_all(data_dir)?;
        let host_key = load_or_create_host_key(data_dir, &*fs, dev_mode)?;
        let prev_host_key = load_previous_host_key()?;
        Self::load_with_keys(data_dir, fs, host_key, prev_host_key.as_ref())
    }

    pub(crate) fn load_with_keys(
        data_dir: &Path,
        fs: Arc<dyn Fs>,
        host_key: HostKey,
        prev_host_key: Option<&HostKey>,
    ) -> Result<Self, StorageError> {
        let key_file_path = data_dir.join("hearth.keys");
        let (keks, needs) = if key_file_path.exists() {
            load_keks_from_file(&key_file_path, &host_key, prev_host_key, &*fs)?
        } else {
            (Keks::new(), Needs::FirstKey)
        };
        Ok(Self {
            host_key,
            keks: Mutex::new(keks),
            needs,
            key_file_path,
            fs,
            raft_log_may_need_old_keks: AtomicBool::new(data_dir.join("raft.db").exists()),
        })
    }

    pub(crate) fn has_a_key_for_new_files(&self) -> bool {
        self.needs != Needs::FirstKey
    }

    pub(crate) fn write_what_the_load_found(&mut self) -> Result<(), StorageError> {
        let mut keks = self.copy_of_keks();
        match self.needs {
            Needs::Nothing => {}
            Needs::ItsFileWritten => self.write(&keks)?,
            Needs::FirstKey | Needs::NewKey => {
                keks.push((uuid::Uuid::new_v4().into_bytes(), generate_kek()?));
                self.write(&keks)?;
            }
        }
        if self.needs == Needs::NewKey {
            tracing::info!(
                "the master key changed: hearth.keys has a new storage key, and every new file \
                 uses it. The old storage key goes when no file needs it any more"
            );
        }
        self.needs = Needs::Nothing;
        self.keep(keks);
        Ok(())
    }

    fn write(&self, keks: &Keks) -> Result<(), StorageError> {
        write_keys_file(&self.key_file_path, keks, &self.host_key, &*self.fs)
    }

    fn copy_of_keks(&self) -> Keks {
        let keks = self.keks.lock_unpoisoned();
        keks.iter()
            .map(|(id, kek)| (*id, kek.clone_key()))
            .collect()
    }

    fn keep(&self, keks: Keks) {
        crate::metrics::metrics()
            .storage_old_keys
            .set(i64::try_from(keks.len().saturating_sub(1)).unwrap_or(i64::MAX));
        *self.keks.lock_unpoisoned() = keks;
    }

    pub(crate) fn kek_of(&self, wanted: &KekId) -> Option<KeyEncryptionKey> {
        let keks = self.keks.lock_unpoisoned();
        let found = keks.iter().find(|(id, _)| id == wanted);
        found.map(|(_, kek)| kek.clone_key())
    }

    pub(crate) fn kek_for_new_files(&self) -> Result<(KekId, KeyEncryptionKey), StorageError> {
        let keks = self.keks.lock_unpoisoned();
        let newest = keks.last().map(|(id, kek)| (*id, kek.clone_key()));
        newest.ok_or_else(|| StorageError::Crypto {
            reason: "hearth.keys holds no storage key".to_string(),
        })
    }

    pub(crate) fn holds_old_keks(&self) -> bool {
        self.keks.lock_unpoisoned().len() > 1
    }

    pub(crate) fn drop_old_keks_except(&self, in_use: &[KekId]) -> Result<bool, StorageError> {
        let mut keks = self.copy_of_keks();
        let (before, newest) = (keks.len(), keks.last().map(|(id, _)| *id));
        keks.retain(|(id, _)| Some(*id) == newest || in_use.contains(id));
        if keks.len() == before {
            return Ok(false);
        }
        self.write(&keks)?;
        self.keep(keks);
        Ok(true)
    }

    pub(crate) fn raft_log_needs_no_old_kek(&self) {
        self.raft_log_may_need_old_keks
            .store(false, Ordering::Release);
    }

    pub(crate) fn old_keks_for_the_raft_log(&self) -> Vec<KekId> {
        if !self.raft_log_may_need_old_keks.load(Ordering::Acquire) {
            return Vec::new();
        }
        self.keks
            .lock_unpoisoned()
            .iter()
            .map(|(id, _)| *id)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn panic_under_its_keys(&self) {
        crate::core::panic_under(&self.keks);
    }
}

impl std::fmt::Debug for KeyRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.keks.lock_unpoisoned().len();
        f.debug_struct("KeyRegistry")
            .field("key_file_path", &self.key_file_path)
            .field("keys", &count)
            .finish_non_exhaustive()
    }
}

fn load_or_create_host_key(
    data_dir: &Path,
    fs: &dyn Fs,
    dev_mode: bool,
) -> Result<HostKey, StorageError> {
    if let Some(host_key) = host_key_from_env()? {
        return Ok(host_key);
    }

    let host_key_path = data_dir.join("hearth.host_key");
    if !dev_mode {
        let ignored_file = if host_key_path.exists() {
            format!(
                " '{}' exists but is ignored: production never reads a host key file.",
                host_key_path.display()
            )
        } else {
            String::new()
        };
        return Err(StorageError::Crypto {
            reason: format!(
                "HEARTH_MASTER_KEY is not set. Production takes the storage host key only from \
                 HEARTH_MASTER_KEY; set it to a 64-hex-char random key (e.g. openssl rand -hex \
                 32).{ignored_file}"
            ),
        });
    }

    if host_key_path.exists() {
        return read_host_key_file(&host_key_path, fs);
    }

    tracing::warn!(
        path = %host_key_path.display(),
        "auto-generating host key and persisting to disk (dev mode only) — \
         production requires HEARTH_MASTER_KEY"
    );

    let host_key = generate_host_key()?;
    write_host_key_private(&host_key_path, &host_key, fs)?;

    Ok(host_key)
}

fn host_key_from_env() -> Result<Option<HostKey>, StorageError> {
    let env_val = match std::env::var("HEARTH_MASTER_KEY") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(StorageError::Crypto {
                reason: "HEARTH_MASTER_KEY is set but is not valid UTF-8; it must be 64 hex \
                         chars (openssl rand -hex 32)"
                    .to_string(),
            });
        }
    };
    let env_val = env_val.trim();
    if env_val.len() != 64 {
        return Err(StorageError::Crypto {
            reason: "HEARTH_MASTER_KEY must be 64 hex chars".to_string(),
        });
    }
    let bytes = decode_hex(env_val).map_err(|()| StorageError::Crypto {
        reason: "HEARTH_MASTER_KEY is not valid hex".to_string(),
    })?;
    Ok(Some(HostKey::from_bytes(bytes)))
}

fn read_host_key_file(host_key_path: &Path, fs: &dyn Fs) -> Result<HostKey, StorageError> {
    #[cfg(not(unix))]
    tracing::warn!(
        path = %host_key_path.display(),
        "hearth.host_key file permissions cannot be enforced on this platform"
    );

    let data = fs.read(host_key_path)?;

    if data.len() != HOST_KEY_FILE_SIZE {
        return Err(StorageError::Crypto {
            reason: format!(
                "hearth.host_key has unexpected length: {} bytes \
                 (expected {HOST_KEY_FILE_SIZE} for magic+key+HMAC framing)",
                data.len()
            ),
        });
    }

    if &data[..8] != HOST_KEY_MAGIC {
        return Err(StorageError::Crypto {
            reason: "hearth.host_key has invalid magic header; \
                     file may be corrupted or is from an incompatible version"
                .to_string(),
        });
    }

    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&data[8..40]);

    if !verify_host_key_file_hmac(&key_bytes, &data[40..72]) {
        return Err(StorageError::Crypto {
            reason: "hearth.host_key: HMAC integrity check failed; \
                     file is corrupted — restore from backup or delete and restart"
                .to_string(),
        });
    }

    Ok(HostKey::from_bytes(key_bytes))
}

fn write_host_key_private(path: &Path, key: &HostKey, fs: &dyn Fs) -> Result<(), StorageError> {
    let hmac_tag = host_key_file_hmac(key.as_bytes());
    let mut content = Vec::with_capacity(HOST_KEY_FILE_SIZE);
    content.extend_from_slice(HOST_KEY_MAGIC);
    content.extend_from_slice(key.as_bytes());
    content.extend_from_slice(&hmac_tag);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    std::io::Write::write_all(&mut file, &content)?;
    file.sync_all()?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs.sync_dir(parent)?;
    Ok(())
}

fn host_key_file_hmac(key_bytes: &[u8; 32]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(HOST_KEY_HMAC_CONTEXT)
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(HOST_KEY_MAGIC);
    mac.update(key_bytes);
    mac.finalize().into_bytes().into()
}

fn verify_host_key_file_hmac(key_bytes: &[u8; 32], stored_tag: &[u8]) -> bool {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(HOST_KEY_HMAC_CONTEXT)
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(HOST_KEY_MAGIC);
    mac.update(key_bytes);
    mac.verify_slice(stored_tag).is_ok()
}

fn load_previous_host_key() -> Result<Option<HostKey>, StorageError> {
    let Ok(env_val) = std::env::var("HEARTH_PREVIOUS_MASTER_KEY") else {
        return Ok(None);
    };
    let env_val = env_val.trim().to_owned();
    if env_val.len() == 64 {
        let bytes = decode_hex(&env_val).map_err(|()| StorageError::Crypto {
            reason: "HEARTH_PREVIOUS_MASTER_KEY is not valid hex".to_string(),
        })?;
        return Ok(Some(HostKey::from_bytes(bytes)));
    }
    Err(StorageError::Crypto {
        reason: "HEARTH_PREVIOUS_MASTER_KEY must be 64 hex chars".to_string(),
    })
}

fn write_keys_file(
    path: &Path,
    keks: &Keks,
    host_key: &HostKey,
    fs: &dyn Fs,
) -> Result<(), StorageError> {
    let mut content = KEY_FILE_VERSION.to_le_bytes().to_vec();
    for (id, kek) in keks {
        let start = content.len();
        let encrypted = encrypt_kek(kek, host_key, *id)?;
        content.extend_from_slice(id);
        content.extend_from_slice(&u32_len(encrypted.len())?.to_le_bytes());
        content.extend_from_slice(&encrypted);
        let crc = crc32fast::hash(&content[start..]);
        content.extend_from_slice(&crc.to_le_bytes());
    }

    let parent = path.parent().unwrap_or(Path::new("."));
    let tmp_path = parent.join("hearth.keys.tmp");
    let mut tmp_file = fs.create(&tmp_path)?;
    tmp_file.write_all(&content)?;
    tmp_file.sync_all()?;
    drop(tmp_file);
    fs.rename(&tmp_path, path)?;
    fs.sync_dir(parent)?;
    Ok(())
}

fn next_entry<'a>(rest: &mut &'a [u8]) -> Option<(KekId, &'a [u8], bool)> {
    let (id, tail) = rest.split_first_chunk::<KEK_ID_SIZE>()?;
    let (len, tail) = tail.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_le_bytes(*len)).ok()?;
    let (encrypted, tail) = tail.split_at_checked(len)?;
    let (crc, tail) = tail.split_first_chunk::<4>()?;
    let entry = &rest[..KEK_ID_SIZE + 4 + len];
    let intact = u32::from_le_bytes(*crc) == crc32fast::hash(entry);
    *rest = tail;
    Some((*id, encrypted, intact))
}

fn load_keks_from_file(
    path: &Path,
    host_key: &HostKey,
    prev_host_key: Option<&HostKey>,
    fs: &dyn Fs,
) -> Result<(Keks, Needs), StorageError> {
    let data = fs.read(path)?;
    let Some((version, mut rest)) = data.split_first_chunk::<KEY_FILE_VERSION_SIZE>() else {
        return Ok((Keks::new(), Needs::FirstKey));
    };
    let version = u16::from_le_bytes(*version);
    if ![ONE_KEY_FILE_VERSION, KEY_FILE_VERSION].contains(&version) {
        return Err(StorageError::Crypto {
            reason: format!(
                "hearth.keys has version {version}, and this version of Hearth knows versions up \
                 to {KEY_FILE_VERSION}: a newer version of Hearth wrote this data directory"
            ),
        });
    }

    let (mut keks, mut corrupted, mut failed) = (Keks::new(), Vec::new(), Vec::new());
    let mut under_the_previous_host_key = false;
    while let Some((id, encrypted, intact)) = next_entry(&mut rest) {
        let name = uuid::Uuid::from_bytes(id).to_string();
        let previous = || prev_host_key.and_then(|key| decrypt_kek(encrypted, key, id).ok());
        if !intact {
            corrupted.push(name);
        } else if let Ok(kek) = decrypt_kek(encrypted, host_key, id) {
            keks.retain(|(held, _)| *held != id);
            keks.push((id, kek));
        } else if let Some(kek) = previous() {
            under_the_previous_host_key = true;
            keks.retain(|(held, _)| *held != id);
            keks.push((id, kek));
        } else {
            failed.push(name);
        }
    }
    if version == KEY_FILE_VERSION && !rest.is_empty() && !keks.is_empty() {
        corrupted.push("the last one, which is cut off".to_string());
    }
    if !corrupted.is_empty() {
        return Err(StorageError::CorruptedKeks { keys: corrupted });
    }
    if !failed.is_empty() {
        return Err(StorageError::HostKeyMismatch { keys: failed });
    }

    if version == ONE_KEY_FILE_VERSION {
        keks.sort_by_key(|(id, _)| *id == KEY_OF_A_ONE_KEY_FILE);
        if keks
            .last()
            .is_none_or(|(id, _)| *id != KEY_OF_A_ONE_KEY_FILE)
        {
            return Ok((keks, Needs::FirstKey));
        }
    }
    let needs = if keks.is_empty() {
        Needs::FirstKey
    } else if under_the_previous_host_key {
        Needs::NewKey
    } else if !rest.is_empty() {
        Needs::ItsFileWritten
    } else {
        Needs::Nothing
    };
    Ok((keks, needs))
}

fn decode_hex(s: &str) -> Result<[u8; 32], ()> {
    if s.len() != 64 {
        return Err(());
    }
    let mut bytes = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = hex_val(chunk.first().copied().unwrap_or(b'0'))?;
        let lo = hex_val(chunk.get(1).copied().unwrap_or(b'0'))?;
        bytes[i] = (hi << 4) | lo;
    }
    Ok(bytes)
}

fn hex_val(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests;
