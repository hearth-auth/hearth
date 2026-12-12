use std::sync::Arc;

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn open_engine(dir: &std::path::Path) -> Arc<dyn StorageEngine> {
    Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.to_path_buf())).expect("open engine"),
    ) as Arc<dyn StorageEngine>
}

fn read_all_files(dir: &std::path::Path) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        let entries = std::fs::read_dir(&path).expect("read_dir");
        for entry in entries {
            let entry = entry.expect("dir entry");
            let ft = entry.file_type().expect("file type");
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                if let Ok(bytes) = std::fs::read(entry.path()) {
                    out.extend_from_slice(&bytes);
                }
            }
        }
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn realm_b_cannot_read_realm_a_data() {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = open_engine(dir.path());

    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    let secret = b"realm-a-only-secret-value";
    engine.put(&realm_a, b"shared-key", secret).expect("put a");

    assert_eq!(
        engine.get(&realm_a, b"shared-key").expect("get a"),
        Some(secret.to_vec()),
        "realm A must read its own key"
    );

    assert_eq!(
        engine.get(&realm_b, b"shared-key").expect("get b"),
        None,
        "realm B must NOT read realm A's key (cross-realm isolation breach)"
    );
}

#[test]
fn scan_does_not_leak_across_realms() {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = open_engine(dir.path());

    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    for i in 0..5u8 {
        let key = [b"user:", &[b'0' + i][..]].concat();
        engine.put(&realm_a, &key, b"a-value").expect("put realm a");
    }
    engine
        .put(&realm_b, b"user:9", b"b-value")
        .expect("put realm b");

    let b_entries = engine
        .scan(&realm_b, b"user:", b"user:~")
        .expect("scan realm b");

    assert_eq!(
        b_entries.len(),
        1,
        "realm B scan must return only realm B's entries, got {b_entries:?}"
    );
    assert_eq!(b_entries[0].key, b"user:9");
    assert_eq!(b_entries[0].value, b"b-value");
    assert!(
        b_entries.iter().all(|e| e.value != b"a-value"),
        "realm B scan leaked realm A values"
    );
}

#[test]
fn values_are_not_stored_as_plaintext_on_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let plaintext = b"PLAINTEXT-NEEDLE-8f3c1a9e-do-not-persist-in-the-clear";

    {
        let engine = open_engine(dir.path());
        let realm = RealmId::generate();
        engine.put(&realm, b"at-rest-key", plaintext).expect("put");
    }

    let on_disk = read_all_files(dir.path());
    assert!(
        !on_disk.is_empty(),
        "expected WAL/SST files to exist on disk after a write"
    );
    assert!(
        !contains_subslice(&on_disk, plaintext),
        "encryption-at-rest breach: plaintext value found verbatim in on-disk files"
    );
}

#[test]
fn encrypted_data_survives_crash_recovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let value = b"durable-encrypted-value-survives-restart";

    {
        let engine = open_engine(dir.path());
        engine.put(&realm, b"durable-key", value).expect("put");
        engine
            .put(&realm, b"second-key", b"second-value")
            .expect("put 2");
        engine.delete(&realm, b"second-key").expect("delete");
    }

    {
        let engine = open_engine(dir.path());
        assert_eq!(
            engine
                .get(&realm, b"durable-key")
                .expect("get after recovery"),
            Some(value.to_vec()),
            "encrypted value must survive crash recovery and decrypt correctly"
        );
        assert_eq!(
            engine
                .get(&realm, b"second-key")
                .expect("get deleted after recovery"),
            None,
            "deletion must also survive recovery (tombstone replayed)"
        );
    }
}
