use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::core::RealmId;
use crate::storage::encryption::{
    decrypt_kek, encrypt_kek, generate_host_key, generate_kek, HostKey, KekId, KeyEncryptionKey,
    KEK_ID_SIZE,
};
use crate::storage::error::StorageError;
use crate::storage::fs::{Fs, RealFs};

const KEY_FILE_VERSION: u16 = 0x0001;
const KEY_FILE_VERSION_SIZE: usize = 2;

const HOST_KEY_MAGIC: &[u8; 8] = b"HRTHHKY1";
const HOST_KEY_FILE_SIZE: usize = 8 + 32 + 32;
const HOST_KEY_HMAC_CONTEXT: &[u8] = b"hearth:host-key-file:integrity:v1";

type KekMap = HashMap<RealmId, KeyEncryptionKey>;

pub(crate) struct KeyRegistry {
    host_key: HostKey,
    keks: Mutex<KekMap>,
    key_file_path: PathBuf,
    key_file: Mutex<Option<Box<dyn crate::storage::fs::FsFile>>>,
    fs: Arc<dyn Fs>,
}

impl KeyRegistry {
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
        Self::load_with_keys(data_dir, fs, host_key, prev_host_key)
    }

    pub(crate) fn load_with_keys(
        data_dir: &Path,
        fs: Arc<dyn Fs>,
        host_key: HostKey,
        prev_host_key: Option<HostKey>,
    ) -> Result<Self, StorageError> {
        let key_file_path = data_dir.join("hearth.keys");

        let load_result = if key_file_path.exists() {
            load_keks_from_file(&key_file_path, &host_key, prev_host_key.as_ref(), &*fs)?
        } else {
            LoadKeksResult::empty()
        };

        if !load_result.corrupted.is_empty() {
            let affected_realms = load_result
                .corrupted
                .iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>();
            return Err(StorageError::CorruptedKeks { affected_realms });
        }

        if !load_result.failed.is_empty() {
            let affected_realms = load_result
                .failed
                .iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>();
            return Err(StorageError::HostKeyMismatch { affected_realms });
        }

        let keks = load_result.keks;

        let key_file: Option<Box<dyn crate::storage::fs::FsFile>> =
            if !load_result.needs_reencrypt.is_empty() {
                tracing::info!(
                    count = load_result.needs_reencrypt.len(),
                    "HEARTH_PREVIOUS_MASTER_KEY: re-encrypting realm KEKs under new master key"
                );
                Some(rewrite_keys_file(&key_file_path, &keks, &host_key, &*fs)?)
            } else if key_file_path.exists() {
                Some(fs.open_append(&key_file_path)?)
            } else {
                None
            };

        Ok(Self {
            host_key,
            keks: Mutex::new(keks),
            key_file_path,
            key_file: Mutex::new(key_file),
            fs,
        })
    }

    pub(crate) fn kek_id_for_realm(&self, realm_id: &RealmId) -> KekId {
        let mut id = [0u8; KEK_ID_SIZE];
        let uuid_bytes = realm_id.as_uuid().as_bytes();
        id.copy_from_slice(uuid_bytes);
        id
    }

    pub(crate) fn get_kek_for_realm(&self, realm_id: &RealmId) -> Option<KeyEncryptionKey> {
        let keks = self.keks.lock().ok()?;
        keks.get(realm_id).map(|k| k.clone_key())
    }

    #[allow(dead_code)]
    pub(crate) fn has_kek_for_realm(&self, realm_id: &RealmId) -> bool {
        self.keks
            .lock()
            .map(|k| k.contains_key(realm_id))
            .unwrap_or(false)
    }

    pub(crate) fn ensure_kek_for_realm(
        &self,
        realm_id: &RealmId,
    ) -> Result<KeyEncryptionKey, StorageError> {
        {
            let keks = self.keks.lock().map_err(|_| StorageError::Crypto {
                reason: "KEK map mutex poisoned".to_string(),
            })?;
            if let Some(kek) = keks.get(realm_id) {
                return Ok(kek.clone_key());
            }
        }

        let new_kek = generate_kek()?;
        let kek_id = self.kek_id_for_realm(realm_id);
        let encrypted = encrypt_kek(&new_kek, &self.host_key, kek_id)?;

        self.append_kek_entry(realm_id, &encrypted)?;

        {
            let mut keks = self.keks.lock().map_err(|_| StorageError::Crypto {
                reason: "KEK map mutex poisoned".to_string(),
            })?;
            keks.insert(realm_id.clone(), new_kek.clone_key());
        }

        Ok(new_kek)
    }

    #[allow(dead_code)]
    pub(crate) fn rotate_kek(
        &self,
        realm_id: &RealmId,
    ) -> Result<(KeyEncryptionKey, KeyEncryptionKey), StorageError> {
        let old_kek = {
            let keks = self.keks.lock().map_err(|_| StorageError::Crypto {
                reason: "KEK map mutex poisoned".to_string(),
            })?;
            keks.get(realm_id)
                .map(|k| k.clone_key())
                .ok_or_else(|| StorageError::Crypto {
                    reason: format!("no KEK for realm {realm_id}"),
                })?
        };

        let new_kek = generate_kek()?;
        let kek_id = self.kek_id_for_realm(realm_id);
        let encrypted = encrypt_kek(&new_kek, &self.host_key, kek_id)?;

        self.append_kek_entry(realm_id, &encrypted)?;

        {
            let mut keks = self.keks.lock().map_err(|_| StorageError::Crypto {
                reason: "KEK map mutex poisoned".to_string(),
            })?;
            keks.insert(realm_id.clone(), new_kek.clone_key());
        }

        Ok((old_kek, new_kek))
    }

    fn append_kek_entry(
        &self,
        realm_id: &RealmId,
        encrypted_kek: &[u8],
    ) -> Result<(), StorageError> {
        #[allow(clippy::cast_possible_truncation)]
        let entry_len = encrypted_kek.len() as u32;

        let mut entry = Vec::with_capacity(16 + 4 + encrypted_kek.len() + 4);
        entry.extend_from_slice(realm_id.as_uuid().as_bytes());
        entry.extend_from_slice(&entry_len.to_le_bytes());
        entry.extend_from_slice(encrypted_kek);

        let crc = crc32fast::hash(&entry);
        entry.extend_from_slice(&crc.to_le_bytes());

        let mut file_guard = self.key_file.lock().map_err(|_| StorageError::Crypto {
            reason: "key file mutex poisoned".to_string(),
        })?;

        let created = file_guard.is_none();
        if created {
            *file_guard = Some(self.fs.create(&self.key_file_path)?);
            let version_bytes = KEY_FILE_VERSION.to_le_bytes();
            file_guard
                .as_mut()
                .ok_or_else(|| StorageError::Crypto {
                    reason: "failed to create key file".to_string(),
                })?
                .write_all(&version_bytes)?;
        }

        let f = file_guard.as_mut().ok_or_else(|| StorageError::Crypto {
            reason: "key file handle lost".to_string(),
        })?;
        f.write_all(&entry)?;
        f.sync_all()?;

        if created {
            let parent = self
                .key_file_path
                .parent()
                .unwrap_or_else(|| Path::new("."));
            self.fs.sync_dir(parent)?;
        }

        Ok(())
    }
}

impl std::fmt::Debug for KeyRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.keks.lock().map(|k| k.len()).unwrap_or(0);
        f.debug_struct("KeyRegistry")
            .field("key_file_path", &self.key_file_path)
            .field("loaded_realms", &count)
            .finish_non_exhaustive()
    }
}

struct LoadKeksResult {
    keks: KekMap,
    needs_reencrypt: Vec<RealmId>,
    failed: Vec<RealmId>,
    corrupted: Vec<RealmId>,
}

impl LoadKeksResult {
    fn empty() -> Self {
        Self {
            keks: KekMap::new(),
            needs_reencrypt: Vec::new(),
            failed: Vec::new(),
            corrupted: Vec::new(),
        }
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
    let bytes = decode_hex(env_val).map_err(|_| StorageError::Crypto {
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
        let bytes = decode_hex(&env_val).map_err(|_| StorageError::Crypto {
            reason: "HEARTH_PREVIOUS_MASTER_KEY is not valid hex".to_string(),
        })?;
        return Ok(Some(HostKey::from_bytes(bytes)));
    }
    Err(StorageError::Crypto {
        reason: "HEARTH_PREVIOUS_MASTER_KEY must be 64 hex chars".to_string(),
    })
}

fn rewrite_keys_file(
    path: &Path,
    keks: &KekMap,
    host_key: &HostKey,
    fs: &dyn Fs,
) -> Result<Box<dyn crate::storage::fs::FsFile>, StorageError> {
    let mut content = Vec::new();
    content.extend_from_slice(&KEY_FILE_VERSION.to_le_bytes());

    for (realm_id, kek) in keks {
        let kek_id: KekId = {
            let mut id = [0u8; KEK_ID_SIZE];
            id.copy_from_slice(realm_id.as_uuid().as_bytes());
            id
        };
        let encrypted = encrypt_kek(kek, host_key, kek_id)?;
        #[allow(clippy::cast_possible_truncation)]
        let entry_len = encrypted.len() as u32;

        let mut entry = Vec::with_capacity(16 + 4 + encrypted.len() + 4);
        entry.extend_from_slice(realm_id.as_uuid().as_bytes());
        entry.extend_from_slice(&entry_len.to_le_bytes());
        entry.extend_from_slice(&encrypted);
        let crc = crc32fast::hash(&entry);
        entry.extend_from_slice(&crc.to_le_bytes());
        content.extend_from_slice(&entry);
    }

    let parent = path.parent().unwrap_or(Path::new("."));
    let tmp_path = parent.join("hearth.keys.tmp");

    {
        let mut tmp_file = fs.create(&tmp_path)?;
        tmp_file.write_all(&content)?;
        tmp_file.sync_all()?;
    }

    fs.rename(&tmp_path, path)?;
    fs.sync_dir(parent)?;
    Ok(fs.open_append(path)?)
}

#[allow(clippy::too_many_lines)]
fn load_keks_from_file(
    path: &Path,
    host_key: &HostKey,
    prev_host_key: Option<&HostKey>,
    fs: &dyn Fs,
) -> Result<LoadKeksResult, StorageError> {
    let data = fs.read(path)?;

    if data.len() < KEY_FILE_VERSION_SIZE {
        return Ok(LoadKeksResult::empty());
    }

    let version = u16::from_le_bytes(data[..KEY_FILE_VERSION_SIZE].try_into().map_err(|_| {
        StorageError::Crypto {
            reason: "truncated version in hearth.keys".to_string(),
        }
    })?);
    if version != KEY_FILE_VERSION {
        return Err(StorageError::Crypto {
            reason: format!("unsupported hearth.keys version: {version}"),
        });
    }

    let mut result = LoadKeksResult::empty();
    let mut pos = KEY_FILE_VERSION_SIZE;

    while pos + 20 + 4 <= data.len() {
        let entry_start = pos;

        let uuid_bytes: [u8; 16] =
            data[pos..pos + 16]
                .try_into()
                .map_err(|_| StorageError::Crypto {
                    reason: "truncated realm UUID in hearth.keys".to_string(),
                })?;
        let realm_id = RealmId::new(uuid::Uuid::from_bytes(uuid_bytes));
        pos += 16;

        if pos + 4 > data.len() {
            break;
        }
        let entry_len =
            u32::from_le_bytes(
                data[pos..pos + 4]
                    .try_into()
                    .map_err(|_| StorageError::Crypto {
                        reason: "invalid entry length in hearth.keys".to_string(),
                    })?,
            ) as usize;
        pos += 4;

        if pos + entry_len > data.len() {
            break;
        }
        pos += entry_len;

        if pos + 4 > data.len() {
            break;
        }
        let stored_crc = u32::from_le_bytes(data[pos..pos + 4].try_into().map_err(|_| {
            StorageError::Crypto {
                reason: "truncated CRC in hearth.keys".to_string(),
            }
        })?);
        pos += 4;

        let entry_bytes = &data[entry_start..pos - 4];
        let computed_crc = crc32fast::hash(entry_bytes);
        if stored_crc != computed_crc {
            tracing::error!(
                realm_id = %realm_id,
                "hearth.keys: CRC mismatch for entry; data integrity compromised — \
                 startup will be blocked; restore hearth.keys from backup"
            );
            result.corrupted.push(realm_id);
            continue;
        }

        let encrypted_kek = &data[entry_start + 16 + 4..entry_start + 16 + 4 + entry_len];
        let kek_id: KekId = {
            let mut id = [0u8; KEK_ID_SIZE];
            id.copy_from_slice(realm_id.as_uuid().as_bytes());
            id
        };
        match decrypt_kek(encrypted_kek, host_key, kek_id) {
            Ok(kek) => {
                result.keks.insert(realm_id, kek);
            }
            Err(_) => {
                if let Some(prev_key) = prev_host_key {
                    match decrypt_kek(encrypted_kek, prev_key, kek_id) {
                        Ok(kek) => {
                            tracing::info!(
                                realm_id = %realm_id,
                                "decrypted KEK with previous host key; will re-encrypt"
                            );
                            result.needs_reencrypt.push(realm_id.clone());
                            result.keks.insert(realm_id, kek);
                        }
                        Err(_) => {
                            tracing::error!(
                                realm_id = %realm_id,
                                "hearth.keys: KEK cannot be decrypted with current or previous key"
                            );
                            result.failed.push(realm_id);
                        }
                    }
                } else {
                    tracing::error!(
                        realm_id = %realm_id,
                        "hearth.keys: KEK cannot be decrypted with current key; \
                         set HEARTH_PREVIOUS_MASTER_KEY if you rotated the master key"
                    );
                    result.failed.push(realm_id);
                }
            }
        }
    }

    Ok(result)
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
mod tests {
    use super::*;
    use crate::core::RealmId;

    #[test]
    fn key_registry_ensure_kek_creates_and_retrieves() {
        let dir = tempfile::tempdir().expect("tempdir");
        let registry = KeyRegistry::load(dir.path(), true).expect("load");

        let realm = RealmId::generate();
        let kek = registry.ensure_kek_for_realm(&realm).expect("ensure kek");

        let retrieved = registry.get_kek_for_realm(&realm).expect("get kek");
        assert_eq!(kek.as_bytes(), retrieved.as_bytes());
    }

    #[test]
    fn key_registry_persists_across_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        {
            let registry = KeyRegistry::load(dir.path(), true).expect("load");
            let kek = registry.ensure_kek_for_realm(&realm).expect("ensure kek");
            let retrieved = registry.get_kek_for_realm(&realm).expect("get kek");
            assert_eq!(kek.as_bytes(), retrieved.as_bytes());
        }

        {
            let registry = KeyRegistry::load(dir.path(), true).expect("reload");
            let kek = registry
                .get_kek_for_realm(&realm)
                .expect("should have kek after reload");
            assert_eq!(kek.as_bytes().len(), 32);
        }
    }

    #[test]
    fn key_registry_rotate_kek_produces_new_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let registry = KeyRegistry::load(dir.path(), true).expect("load");
        let realm = RealmId::generate();

        let kek1 = registry.ensure_kek_for_realm(&realm).expect("ensure");

        let (old_kek, new_kek) = registry.rotate_kek(&realm).expect("rotate");

        assert_eq!(old_kek.as_bytes(), kek1.as_bytes());
        assert_ne!(new_kek.as_bytes(), kek1.as_bytes());

        let retrieved = registry
            .get_kek_for_realm(&realm)
            .expect("get after rotate");
        assert_eq!(retrieved.as_bytes(), new_kek.as_bytes());
    }

    #[test]
    fn key_registry_different_realms_have_different_keks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let registry = KeyRegistry::load(dir.path(), true).expect("load");

        let realm1 = RealmId::generate();
        let realm2 = RealmId::generate();

        let kek1 = registry.ensure_kek_for_realm(&realm1).expect("ensure 1");
        let kek2 = registry.ensure_kek_for_realm(&realm2).expect("ensure 2");

        assert_ne!(kek1.as_bytes(), kek2.as_bytes());
    }

    #[test]
    fn key_registry_kek_id_matches_realm_uuid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let registry = KeyRegistry::load(dir.path(), true).expect("load");
        let realm = RealmId::generate();

        let expected_kek_id: KekId = {
            let mut id = [0u8; KEK_ID_SIZE];
            id.copy_from_slice(realm.as_uuid().as_bytes());
            id
        };
        let actual_kek_id = registry.kek_id_for_realm(&realm);

        assert_eq!(expected_kek_id, actual_kek_id);
    }

    #[test]
    fn key_registry_crc_corruption_blocks_startup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        {
            let registry = KeyRegistry::load(dir.path(), true).expect("load");
            registry.ensure_kek_for_realm(&realm).expect("ensure");
        }

        {
            let key_file = dir.path().join("hearth.keys");
            let mut data = std::fs::read(&key_file).expect("read keys");
            let len = data.len();
            data[len - 1] ^= 0xFF;
            data[len - 2] ^= 0xFF;
            std::fs::write(&key_file, &data).expect("write corrupt");
        }

        let err = KeyRegistry::load(dir.path(), true)
            .expect_err("CRC-corrupt KEK entry must block startup");
        match err {
            StorageError::CorruptedKeks { affected_realms } => {
                assert!(
                    !affected_realms.is_empty(),
                    "affected_realms must name at least one realm"
                );
            }
            other => panic!("expected StorageError::CorruptedKeks, got: {other:?}"),
        }
    }

    #[test]
    fn key_registry_partial_write_is_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        {
            let registry = KeyRegistry::load(dir.path(), true).expect("load");
            registry.ensure_kek_for_realm(&realm).expect("ensure");
        }

        {
            let key_file = dir.path().join("hearth.keys");
            let data = std::fs::read(&key_file).expect("read keys");
            let truncated = &data[..data.len() - 2];
            std::fs::write(&key_file, truncated).expect("write truncated");
        }

        {
            let registry = KeyRegistry::load(dir.path(), true).expect("reload");
            assert!(
                registry.get_kek_for_realm(&realm).is_none(),
                "truncated entry should be skipped"
            );
        }
    }

    fn make_test_key_bytes() -> [u8; 32] {
        use crate::storage::encryption::generate_host_key;
        *generate_host_key().expect("generate host key").as_bytes()
    }

    fn mk(bytes: [u8; 32]) -> HostKey {
        HostKey::from_bytes(bytes)
    }

    fn load_with_two_keys(
        dir: &std::path::Path,
        current: [u8; 32],
        previous: Option<[u8; 32]>,
    ) -> Result<KeyRegistry, StorageError> {
        KeyRegistry::load_with_keys(
            dir,
            Arc::new(crate::storage::fs::RealFs),
            mk(current),
            previous.map(mk),
        )
    }

    struct RecordingFs {
        inner: crate::storage::fs::RealFs,
        dir_syncs: Arc<Mutex<Vec<std::path::PathBuf>>>,
    }

    impl RecordingFs {
        fn new() -> (Arc<Self>, Arc<Mutex<Vec<std::path::PathBuf>>>) {
            let dir_syncs = Arc::new(Mutex::new(Vec::new()));
            let fs = Arc::new(Self {
                inner: crate::storage::fs::RealFs,
                dir_syncs: Arc::clone(&dir_syncs),
            });
            (fs, dir_syncs)
        }
    }

    impl Fs for RecordingFs {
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
            self.inner.read(path)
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
            if let Ok(mut g) = self.dir_syncs.lock() {
                g.push(dir.to_path_buf());
            }
            self.inner.sync_dir(dir)
        }
    }

    #[test]
    fn host_key_write_fsyncs_parent_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (fs, dir_syncs) = RecordingFs::new();

        let registry = KeyRegistry::load_with_fs(dir.path(), fs, true).expect("load");

        let synced = dir_syncs.lock().expect("lock").clone();
        assert!(
            synced.iter().any(|p| p == dir.path()),
            "host-key write must fsync its parent directory (data_dir); recorded: {synced:?}"
        );

        let realm = RealmId::generate();
        registry.ensure_kek_for_realm(&realm).expect("ensure kek");
        drop(registry);

        let reopened = KeyRegistry::load(dir.path(), true).expect("reopen");
        assert!(
            reopened.get_kek_for_realm(&realm).is_some(),
            "KEK must decrypt after reopen against the durably-written host key"
        );
    }

    #[test]
    fn first_kek_append_fsyncs_parent_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (fs, dir_syncs) = RecordingFs::new();

        let registry = KeyRegistry::load_with_keys(dir.path(), fs, mk(make_test_key_bytes()), None)
            .expect("load");

        assert!(
            dir_syncs.lock().expect("lock").is_empty(),
            "load with no key file must not fsync the data dir yet"
        );

        let realm = RealmId::generate();
        registry.ensure_kek_for_realm(&realm).expect("ensure kek");

        let synced = dir_syncs.lock().expect("lock").clone();
        assert!(
            synced.iter().any(|p| p == dir.path()),
            "first KEK append (creates hearth.keys) must fsync its parent directory; \
             recorded: {synced:?}"
        );
    }

    #[test]
    fn rewrite_keys_file_fsyncs_parent_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let key1 = make_test_key_bytes();
        let key2 = make_test_key_bytes();

        {
            let r = load_with_two_keys(dir.path(), key1, None).expect("load k1");
            r.ensure_kek_for_realm(&realm).expect("ensure");
        }

        let (fs, dir_syncs) = RecordingFs::new();
        let registry = KeyRegistry::load_with_keys(dir.path(), fs, mk(key2), Some(mk(key1)))
            .expect("rewrite under new key");

        let synced = dir_syncs.lock().expect("lock").clone();
        assert!(
            synced.iter().any(|p| p == dir.path()),
            "rewrite path must fsync its parent directory after rename; recorded: {synced:?}"
        );

        assert!(registry.get_kek_for_realm(&realm).is_some());
        drop(registry);
        let reopened = load_with_two_keys(dir.path(), key2, None).expect("reopen k2 only");
        assert!(
            reopened.get_kek_for_realm(&realm).is_some(),
            "re-encrypted KEK must decrypt under the new key after reopen"
        );
    }

    #[test]
    fn host_key_rotation_re_encrypts_keks_and_new_key_works_standalone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let key1 = make_test_key_bytes();
        let key2 = make_test_key_bytes();

        let original_kek_bytes = {
            let registry = load_with_two_keys(dir.path(), key1, None).expect("load1");
            let kek = registry.ensure_kek_for_realm(&realm).expect("ensure");
            kek.as_bytes().to_vec()
        };

        {
            let registry =
                load_with_two_keys(dir.path(), key2, Some(key1)).expect("load with rotation");
            let kek = registry
                .get_kek_for_realm(&realm)
                .expect("kek accessible during rotation");
            assert_eq!(
                kek.as_bytes(),
                original_kek_bytes.as_slice(),
                "KEK value unchanged after re-encryption"
            );
        }

        {
            let registry = load_with_two_keys(dir.path(), key2, None).expect("load after rewrite");
            let kek = registry
                .get_kek_for_realm(&realm)
                .expect("kek accessible after re-encryption");
            assert_eq!(
                kek.as_bytes(),
                original_kek_bytes.as_slice(),
                "KEK value unchanged after standalone reload"
            );
        }
    }

    #[test]
    fn host_key_rotation_missing_previous_key_blocks_startup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let key1 = make_test_key_bytes();
        let key2 = make_test_key_bytes();

        {
            let registry = load_with_two_keys(dir.path(), key1, None).expect("load1");
            registry.ensure_kek_for_realm(&realm).expect("ensure");
        }

        let err = load_with_two_keys(dir.path(), key2, None)
            .expect_err("should block startup when previous key is missing");
        match err {
            StorageError::HostKeyMismatch { affected_realms } => {
                assert!(
                    !affected_realms.is_empty(),
                    "affected_realms must name at least one realm"
                );
            }
            other => panic!("expected HostKeyMismatch, got: {other:?}"),
        }
    }

    #[test]
    fn host_key_rotation_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let key1 = make_test_key_bytes();
        let key2 = make_test_key_bytes();

        {
            let registry = load_with_two_keys(dir.path(), key1, None).expect("load1");
            registry.ensure_kek_for_realm(&realm).expect("ensure");
        }

        let kek_after_first = {
            let registry = load_with_two_keys(dir.path(), key2, Some(key1)).expect("rotation 1");
            registry
                .get_kek_for_realm(&realm)
                .expect("kek after rotation 1")
                .as_bytes()
                .to_vec()
        };

        {
            let registry = load_with_two_keys(dir.path(), key2, None).expect("idempotent reload");
            let kek = registry
                .get_kek_for_realm(&realm)
                .expect("kek on second load");
            assert_eq!(
                kek.as_bytes(),
                kek_after_first.as_slice(),
                "KEK unchanged on second load"
            );
        }
    }

    #[test]
    fn host_key_rotation_crc_corrupt_entries_block_startup_not_host_key_mismatch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let key1 = make_test_key_bytes();
        let key2 = make_test_key_bytes();

        {
            let registry = load_with_two_keys(dir.path(), key1, None).expect("load");
            registry.ensure_kek_for_realm(&realm).expect("ensure");
        }

        {
            let key_file = dir.path().join("hearth.keys");
            let mut data = std::fs::read(&key_file).expect("read");
            let len = data.len();
            data[len - 1] ^= 0xFF;
            std::fs::write(&key_file, &data).expect("write corrupt");
        }

        let err = load_with_two_keys(dir.path(), key2, None)
            .expect_err("CRC-corrupt entry must block startup");
        match err {
            StorageError::CorruptedKeks { affected_realms } => {
                assert!(
                    !affected_realms.is_empty(),
                    "affected_realms must name at least one realm"
                );
            }
            StorageError::HostKeyMismatch { .. } => {
                panic!("CRC-corrupt entries must not be misreported as HostKeyMismatch")
            }
            other => panic!("expected StorageError::CorruptedKeks, got: {other:?}"),
        }
    }

    #[test]
    fn host_key_rotation_multi_realm_partial_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();
        let key1 = make_test_key_bytes();
        let key2 = make_test_key_bytes();
        let key3 = make_test_key_bytes();

        {
            let registry = load_with_two_keys(dir.path(), key1, None).expect("a");
            registry.ensure_kek_for_realm(&realm_a).expect("ensure a");
        }
        {
            let registry = load_with_two_keys(dir.path(), key2, Some(key1)).expect("b");
            registry.ensure_kek_for_realm(&realm_b).expect("ensure b");
        }

        let err = load_with_two_keys(dir.path(), key3, None).expect_err("both realms should fail");
        match err {
            StorageError::HostKeyMismatch { affected_realms } => {
                assert_eq!(affected_realms.len(), 2, "both realms should be reported");
            }
            other => panic!("expected HostKeyMismatch, got: {other:?}"),
        }
    }

    #[test]
    fn host_key_file_truncated_to_32_bytes_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");

        {
            let _r = KeyRegistry::load(dir.path(), true).expect("initial load");
        }

        {
            let hk_path = dir.path().join("hearth.host_key");
            let raw = [0xABu8; 32];
            std::fs::remove_file(&hk_path).expect("remove");
            std::fs::write(&hk_path, raw).expect("write truncated");
        }

        let err =
            KeyRegistry::load(dir.path(), true).expect_err("32-byte raw host key must be rejected");
        match err {
            StorageError::Crypto { reason } => {
                assert!(
                    reason.contains("unexpected length") || reason.contains("magic"),
                    "error should mention length or magic, got: {reason}"
                );
            }
            other => panic!("expected StorageError::Crypto, got: {other:?}"),
        }
    }

    #[test]
    fn host_key_file_corrupt_bytes_rejected_via_hmac() {
        let dir = tempfile::tempdir().expect("tempdir");

        {
            let _r = KeyRegistry::load(dir.path(), true).expect("initial load");
        }

        {
            let hk_path = dir.path().join("hearth.host_key");
            let mut data = std::fs::read(&hk_path).expect("read");
            data[10] ^= 0xFF;
            std::fs::write(&hk_path, &data).expect("write corrupt");
        }

        let err =
            KeyRegistry::load(dir.path(), true).expect_err("corrupted host key must be rejected");
        match err {
            StorageError::Crypto { reason } => {
                assert!(
                    reason.contains("HMAC"),
                    "error must mention HMAC integrity, got: {reason}"
                );
            }
            other => panic!("expected StorageError::Crypto, got: {other:?}"),
        }
    }

    #[test]
    fn host_key_file_wrong_magic_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");

        {
            let _r = KeyRegistry::load(dir.path(), true).expect("initial load");
        }

        {
            let hk_path = dir.path().join("hearth.host_key");
            let mut data = std::fs::read(&hk_path).expect("read");
            data[0] ^= 0xFF;
            std::fs::write(&hk_path, &data).expect("write corrupt");
        }

        let err = KeyRegistry::load(dir.path(), true).expect_err("wrong magic must be rejected");
        match err {
            StorageError::Crypto { reason } => {
                assert!(
                    reason.contains("magic"),
                    "error must mention magic header, got: {reason}"
                );
            }
            other => panic!("expected StorageError::Crypto, got: {other:?}"),
        }
    }

    #[test]
    fn crc_corrupt_kek_entry_blocks_startup_with_named_realm() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        {
            let registry = KeyRegistry::load(dir.path(), true).expect("load");
            registry.ensure_kek_for_realm(&realm).expect("ensure");
        }

        {
            let key_file = dir.path().join("hearth.keys");
            let mut data = std::fs::read(&key_file).expect("read keys");
            let len = data.len();
            data[len - 1] ^= 0xFF;
            std::fs::write(&key_file, &data).expect("write corrupt");
        }

        let err =
            KeyRegistry::load(dir.path(), true).expect_err("CRC-corrupt KEK must block startup");
        match err {
            StorageError::CorruptedKeks { affected_realms } => {
                assert_eq!(affected_realms.len(), 1, "exactly one realm is corrupt");
                assert!(
                    !affected_realms[0].is_empty(),
                    "affected realm must be identified"
                );
            }
            other => panic!("expected StorageError::CorruptedKeks, got: {other:?}"),
        }
    }

    #[test]
    #[cfg(unix)]
    fn host_key_file_written_with_0o600_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let _registry = KeyRegistry::load(dir.path(), true).expect("load in dev mode");
        let key_path = dir.path().join("hearth.host_key");
        assert!(
            key_path.exists(),
            "hearth.host_key must be created on auto-gen"
        );
        let mode = std::fs::metadata(&key_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "hearth.host_key must be 0o600, got 0o{mode:o}");
    }

    #[test]
    fn production_mode_refuses_autogenerated_host_key() {
        std::env::remove_var("HEARTH_MASTER_KEY");
        let dir = tempfile::tempdir().expect("tempdir");
        let err = KeyRegistry::load(dir.path(), false)
            .expect_err("production mode must refuse without HEARTH_MASTER_KEY");
        match err {
            StorageError::Crypto { reason } => {
                assert!(
                    reason.contains("HEARTH_MASTER_KEY"),
                    "error must mention HEARTH_MASTER_KEY, got: {reason}"
                );
            }
            other => panic!("expected StorageError::Crypto, got: {other:?}"),
        }
        assert!(
            !dir.path().join("hearth.host_key").exists(),
            "host_key file must NOT be written on refused production start-up"
        );
    }

    #[test]
    fn production_mode_ignores_an_existing_host_key_file() {
        std::env::remove_var("HEARTH_MASTER_KEY");
        let dir = tempfile::tempdir().expect("tempdir");
        let hk_path = dir.path().join("hearth.host_key");
        let file_key = generate_host_key().expect("generate");
        write_host_key_private(&hk_path, &file_key, &RealFs).expect("write host key file");

        let err = KeyRegistry::load(dir.path(), false)
            .expect_err("production must refuse a store whose only key is hearth.host_key");
        match err {
            StorageError::Crypto { reason } => {
                assert!(
                    reason.contains("HEARTH_MASTER_KEY"),
                    "error must name the variable that fixes it, got: {reason}"
                );
                assert!(
                    reason.contains("hearth.host_key") && reason.contains("ignored"),
                    "error must say the file present on disk was ignored, got: {reason}"
                );
            }
            other => panic!("expected StorageError::Crypto, got: {other:?}"),
        }
        let after = std::fs::read(&hk_path).expect("host key file still present");
        assert_eq!(
            after.len(),
            HOST_KEY_FILE_SIZE,
            "the refusal must not touch the file"
        );
    }

    #[test]
    fn production_mode_uses_hearth_master_key_not_the_host_key_file() {
        std::env::remove_var("HEARTH_MASTER_KEY");
        let dir = tempfile::tempdir().expect("tempdir");
        let realm_under_file_key = RealmId::generate();
        {
            let registry = KeyRegistry::load(dir.path(), true).expect("dev load");
            registry
                .ensure_kek_for_realm(&realm_under_file_key)
                .expect("ensure kek");
        }
        assert!(
            dir.path().join("hearth.host_key").exists(),
            "fixture: dev run wrote the file"
        );

        std::env::set_var("HEARTH_MASTER_KEY", "7e".repeat(32));
        let err = KeyRegistry::load(dir.path(), false)
            .expect_err("the file's KEK must not decrypt under HEARTH_MASTER_KEY");
        match err {
            StorageError::HostKeyMismatch { affected_realms } => {
                assert_eq!(affected_realms, vec![realm_under_file_key.to_string()]);
            }
            other => panic!("expected HostKeyMismatch, got: {other:?}"),
        }
    }

    #[test]
    fn production_mode_with_hearth_master_key_persists_across_reload() {
        std::env::set_var("HEARTH_MASTER_KEY", "5d".repeat(32));
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let kek = {
            let registry = KeyRegistry::load(dir.path(), false).expect("production load");
            registry.ensure_kek_for_realm(&realm).expect("ensure kek")
        };
        let reopened = KeyRegistry::load(dir.path(), false).expect("production reload");
        let again = reopened
            .get_kek_for_realm(&realm)
            .expect("kek after reload");
        assert_eq!(kek.as_bytes(), again.as_bytes());
        assert!(
            !dir.path().join("hearth.host_key").exists(),
            "production must never write a host key file"
        );
    }

    #[test]
    fn dev_mode_still_reuses_its_host_key_file() {
        std::env::remove_var("HEARTH_MASTER_KEY");
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let kek = {
            let registry = KeyRegistry::load(dir.path(), true).expect("dev load");
            registry.ensure_kek_for_realm(&realm).expect("ensure kek")
        };
        let reopened = KeyRegistry::load(dir.path(), true).expect("dev reload");
        let again = reopened
            .get_kek_for_realm(&realm)
            .expect("kek after reload");
        assert_eq!(kek.as_bytes(), again.as_bytes());
    }

    #[test]
    #[cfg(unix)]
    fn non_utf8_hearth_master_key_is_an_error_not_unset() {
        use std::os::unix::ffi::OsStrExt;
        std::env::set_var(
            "HEARTH_MASTER_KEY",
            std::ffi::OsStr::from_bytes(&[0xff, 0xfe, 0x41]),
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let err = KeyRegistry::load(dir.path(), true).expect_err("non-UTF-8 key must be refused");
        match err {
            StorageError::Crypto { reason } => {
                assert!(
                    reason.contains("HEARTH_MASTER_KEY") && reason.contains("UTF-8"),
                    "got: {reason}"
                );
            }
            other => panic!("expected StorageError::Crypto, got: {other:?}"),
        }
        assert!(
            !dir.path().join("hearth.host_key").exists(),
            "a malformed variable must not fall through to auto-generation"
        );
    }
}
