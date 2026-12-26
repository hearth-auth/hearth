use super::*;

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
    let previous = previous.map(mk);
    KeyRegistry::load_with_keys(
        dir,
        Arc::new(crate::storage::fs::RealFs),
        mk(current),
        previous.as_ref(),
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

    let err = KeyRegistry::load(dir.path(), true).expect_err("corrupted host key must be rejected");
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

fn ready(mut registry: KeyRegistry) -> KeyRegistry {
    registry
        .write_what_the_load_found()
        .expect("write hearth.keys");
    registry
}

fn newest(registry: &KeyRegistry) -> (KekId, Vec<u8>) {
    let (id, kek) = registry.kek_for_new_files().expect("a storage key");
    (id, kek.as_bytes().to_vec())
}

fn write_version_1(path: &Path, host_key: [u8; 32], ids: &[KekId]) -> Vec<Vec<u8>> {
    let keks: Keks = ids
        .iter()
        .map(|id| (*id, generate_kek().expect("kek")))
        .collect();
    write_keys_file(path, &keks, &mk(host_key), &RealFs).expect("write");
    let mut content = std::fs::read(path).expect("read");
    content[0] = 1;
    std::fs::write(path, content).expect("write version 1");
    keks.iter()
        .map(|(_, kek)| kek.as_bytes().to_vec())
        .collect()
}

fn failed_keys(result: Result<KeyRegistry, StorageError>) -> usize {
    match result {
        Err(StorageError::HostKeyMismatch { keys }) => keys.len(),
        other => panic!("expected HostKeyMismatch, got: {other:?}"),
    }
}

#[test]
fn a_new_store_gets_one_key_and_keeps_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = make_test_key_bytes();
    let first = load_with_two_keys(dir.path(), key, None).expect("load");
    assert!(!first.has_a_key_for_new_files());
    assert!(!dir.path().join("hearth.keys").exists());
    let first = newest(&ready(first));
    let again = ready(load_with_two_keys(dir.path(), key, None).expect("reload"));
    assert_eq!(newest(&again), first);
    assert!(!again.holds_old_keks());
}

#[test]
fn each_write_of_hearth_keys_fsyncs_its_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (fs, dir_syncs) = RecordingFs::new();
    let host_key = make_test_key_bytes();
    let registry = KeyRegistry::load_with_keys(dir.path(), fs, mk(host_key), None).expect("load");
    assert!(dir_syncs.lock().expect("lock").is_empty());
    ready(registry);
    assert_eq!(*dir_syncs.lock().expect("lock"), [dir.path()]);
}

#[test]
fn a_new_host_key_file_is_fsynced_with_its_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (fs, dir_syncs) = RecordingFs::new();
    KeyRegistry::load_with_fs(dir.path(), fs, true).expect("load");
    assert_eq!(*dir_syncs.lock().expect("lock"), [dir.path()]);
}

#[test]
fn a_new_master_key_brings_one_new_storage_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (old, new) = (make_test_key_bytes(), make_test_key_bytes());
    let first = newest(&ready(
        load_with_two_keys(dir.path(), old, None).expect("load"),
    ));

    let rotated = ready(load_with_two_keys(dir.path(), new, Some(old)).expect("rotate"));
    let second = newest(&rotated);
    assert_ne!(second.0, first.0);
    assert_ne!(second.1, first.1);
    let kept = rotated.kek_of(&first.0).expect("the old key stays");
    assert_eq!(kept.as_bytes().as_slice(), first.1);

    for previous in [Some(old), None] {
        let again = ready(load_with_two_keys(dir.path(), new, previous).expect("restart"));
        assert_eq!(newest(&again), second, "a restart makes no further key");
        assert!(again.holds_old_keks());
    }
    assert_eq!(failed_keys(load_with_two_keys(dir.path(), old, None)), 2);
}

#[test]
fn an_old_storage_key_goes_when_no_file_uses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (old, new) = (make_test_key_bytes(), make_test_key_bytes());
    let first = newest(&ready(
        load_with_two_keys(dir.path(), old, None).expect("load"),
    ))
    .0;
    let registry = ready(load_with_two_keys(dir.path(), new, Some(old)).expect("rotate"));
    let second = newest(&registry).0;

    assert!(!registry.drop_old_keks_except(&[first]).expect("in use"));
    assert!(registry.kek_of(&first).is_some());
    assert!(registry.drop_old_keks_except(&[]).expect("unused"));
    let again = ready(load_with_two_keys(dir.path(), new, None).expect("restart"));
    for registry in [&registry, &again] {
        assert!(registry.kek_of(&first).is_none());
        assert_eq!(newest(registry).0, second);
    }
}

#[test]
fn a_wrong_or_missing_previous_master_key_changes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let old = make_test_key_bytes();
    ready(load_with_two_keys(dir.path(), old, None).expect("load"));
    let file = dir.path().join("hearth.keys");
    let before = std::fs::read(&file).expect("read");
    for previous in [None, Some(make_test_key_bytes())] {
        let refused = load_with_two_keys(dir.path(), make_test_key_bytes(), previous);
        assert_eq!(failed_keys(refused), 1);
        assert_eq!(std::fs::read(&file).expect("read"), before);
    }
}

#[test]
fn a_version_1_file_keeps_its_key_until_the_master_key_changes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("hearth.keys");
    let (old, new) = (make_test_key_bytes(), make_test_key_bytes());
    let keys = write_version_1(&file, old, &[KEY_OF_A_ONE_KEY_FILE, [9; 16]]);
    let before = std::fs::read(&file).expect("read");

    let registry = ready(load_with_two_keys(dir.path(), old, None).expect("load"));
    assert_eq!(newest(&registry), (KEY_OF_A_ONE_KEY_FILE, keys[0].clone()));
    assert_eq!(std::fs::read(&file).expect("read"), before);

    let registry = ready(load_with_two_keys(dir.path(), new, Some(old)).expect("rotate"));
    assert_ne!(newest(&registry).0, KEY_OF_A_ONE_KEY_FILE);
    assert!(registry.kek_of(&KEY_OF_A_ONE_KEY_FILE).is_some());
    assert!(registry.kek_of(&[9; 16]).is_some());
}

#[test]
fn a_version_1_file_with_a_cut_last_entry_is_written_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("hearth.keys");
    let key = make_test_key_bytes();
    write_version_1(&file, key, &[KEY_OF_A_ONE_KEY_FILE, [9; 16]]);
    let intact = std::fs::read(&file).expect("read");
    std::fs::write(&file, &intact[..intact.len() - 2]).expect("cut");

    let registry = ready(load_with_two_keys(dir.path(), key, None).expect("load"));
    assert_eq!(newest(&registry).0, KEY_OF_A_ONE_KEY_FILE);
    assert!(registry.kek_of(&[9; 16]).is_none());
    assert_eq!(std::fs::read(&file).expect("read")[0], 2);
}

#[test]
fn a_damaged_key_or_a_lost_newest_key_is_refused_as_damaged() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("hearth.keys");
    let (old, new) = (make_test_key_bytes(), make_test_key_bytes());
    ready(load_with_two_keys(dir.path(), old, None).expect("load"));
    ready(load_with_two_keys(dir.path(), new, Some(old)).expect("rotate"));
    let intact = std::fs::read(&file).expect("read");
    let mut damaged = intact.clone();
    *damaged.last_mut().expect("bytes") ^= 0xFF;
    for content in [damaged, intact[..intact.len() - 2].to_vec()] {
        std::fs::write(&file, content).expect("write");
        match load_with_two_keys(dir.path(), new, None) {
            Err(StorageError::CorruptedKeks { keys }) => assert_eq!(keys.len(), 1),
            other => panic!("expected CorruptedKeks, got: {other:?}"),
        }
    }
}

#[test]
fn a_file_without_one_whole_key_has_no_key_for_new_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("hearth.keys");
    let key = make_test_key_bytes();
    ready(load_with_two_keys(dir.path(), key, None).expect("load"));
    let intact = std::fs::read(&file).expect("read");
    for length in [0, 1, 2, 7, intact.len() - 1] {
        std::fs::write(&file, &intact[..length]).expect("cut");
        let registry = load_with_two_keys(dir.path(), key, None).expect("load");
        assert!(!registry.has_a_key_for_new_files(), "{length} bytes");
    }
}

#[test]
fn a_file_of_a_newer_version_is_refused_by_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("hearth.keys"), [3, 0, 1, 2]).expect("write");
    let refused = load_with_two_keys(dir.path(), make_test_key_bytes(), None);
    let text = refused.expect_err("a newer file").to_string();
    assert!(text.contains("hearth.keys has version 3"), "{text}");
    assert!(text.contains("newer version of Hearth"), "{text}");
}

#[test]
fn production_mode_uses_hearth_master_key_not_the_host_key_file() {
    std::env::remove_var("HEARTH_MASTER_KEY");
    let dir = tempfile::tempdir().expect("tempdir");
    ready(KeyRegistry::load(dir.path(), true).expect("dev load"));
    assert!(dir.path().join("hearth.host_key").exists());

    std::env::set_var("HEARTH_MASTER_KEY", "7e".repeat(32));
    assert_eq!(failed_keys(KeyRegistry::load(dir.path(), false)), 1);
}

#[test]
fn production_mode_with_hearth_master_key_persists_across_reload() {
    std::env::set_var("HEARTH_MASTER_KEY", "5d".repeat(32));
    let dir = tempfile::tempdir().expect("tempdir");
    let first = newest(&ready(KeyRegistry::load(dir.path(), false).expect("load")));
    let again = ready(KeyRegistry::load(dir.path(), false).expect("reload"));
    assert_eq!(newest(&again), first);
    assert!(
        !dir.path().join("hearth.host_key").exists(),
        "production must never write a host key file"
    );
}

#[test]
fn dev_mode_still_reuses_its_host_key_file() {
    std::env::remove_var("HEARTH_MASTER_KEY");
    let dir = tempfile::tempdir().expect("tempdir");
    let first = newest(&ready(KeyRegistry::load(dir.path(), true).expect("load")));
    let again = ready(KeyRegistry::load(dir.path(), true).expect("reload"));
    assert_eq!(newest(&again), first);
}

#[test]
fn a_host_key_reads_the_same_in_capitals() {
    let bytes: [u8; 32] = std::array::from_fn(|i| u8::try_from(i * 8 + 3).expect("a byte"));
    let text = hex::encode(bytes);
    assert_eq!(decode_hex(&text), Ok(bytes));
    assert_eq!(decode_hex(&text.to_uppercase()), Ok(bytes));
    assert_eq!(decode_hex(&text.replace('b', "g")), Err(()));
}
