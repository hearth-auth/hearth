use std::sync::Arc;

use uuid::Uuid;

use super::storage::{STORAGE_EAR_KEY_PREFIX, STORAGE_PEPPER_KEY};
use super::*;
use crate::core::RealmId;
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn random_realm() -> RealmId {
    RealmId::new(Uuid::new_v4())
}

fn open_storage() -> (EmbeddedStorageEngine, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let engine = EmbeddedStorageEngine::open(config).expect("open storage");
    (engine, dir)
}

#[test]
fn storage_backend_round_trips_signing_key_der() {
    let (storage, _dir) = open_storage();
    let storage = Arc::new(storage);
    let sys = RealmId::new(Uuid::nil());
    let backend = StorageSecretsBackend::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, sys);

    let realm = random_realm();
    let der = vec![1u8; 64];

    assert!(
        matches!(
            backend.signing_key_der(&realm),
            Err(SecretsError::NotFound { .. })
        ),
        "absent key must return NotFound"
    );
    backend.store_signing_key_der(&realm, &der).expect("store");
    let got = backend.signing_key_der(&realm).expect("retrieve");
    assert_eq!(got, der, "stored DER must round-trip exactly");
}

#[test]
fn storage_backend_overwrite_signing_key() {
    let (storage, _dir) = open_storage();
    let storage = Arc::new(storage) as Arc<dyn StorageEngine>;
    let sys = RealmId::new(Uuid::nil());
    let backend = StorageSecretsBackend::new(Arc::clone(&storage), sys);

    let realm = random_realm();
    let der1 = vec![0xAAu8; 48];
    let der2 = vec![0xBBu8; 48];
    backend
        .store_signing_key_der(&realm, &der1)
        .expect("store v1");
    backend
        .store_signing_key_der(&realm, &der2)
        .expect("store v2");
    let got = backend.signing_key_der(&realm).expect("retrieve");
    assert_eq!(got, der2, "overwrite must return the latest DER");
}

#[test]
fn storage_backend_pepper_not_configured_by_default() {
    let (storage, _dir) = open_storage();
    let storage: Arc<dyn StorageEngine> = Arc::new(storage);
    let sys = RealmId::new(Uuid::nil());
    let storage_ref = Arc::clone(&storage);
    let backend = StorageSecretsBackend::new(storage, sys.clone());

    assert!(
        matches!(backend.pepper(), Err(SecretsError::NotConfigured)),
        "pepper must be absent until stored"
    );

    let pepper: [u8; 32] = [0x42u8; 32];
    storage_ref
        .put(&sys, STORAGE_PEPPER_KEY, &pepper)
        .expect("store pepper");
    let got = backend.pepper().expect("read pepper");
    assert_eq!(got, pepper, "pepper must round-trip exactly");
}

#[test]
fn storage_backend_encryption_key_not_found_until_stored() {
    let (storage, _dir) = open_storage();
    let storage = Arc::new(storage) as Arc<dyn StorageEngine>;
    let sys = RealmId::new(Uuid::nil());
    let backend = StorageSecretsBackend::new(Arc::clone(&storage), sys.clone());

    let realm = random_realm();
    assert!(
        matches!(
            backend.encryption_key(&realm),
            Err(SecretsError::NotFound { .. })
        ),
        "encryption key must be absent until stored"
    );

    let key: [u8; 32] = [0x77u8; 32];
    let storage_key = format!("{STORAGE_EAR_KEY_PREFIX}{}", realm.as_uuid()).into_bytes();
    storage
        .put(&sys, &storage_key, &key)
        .expect("store ear key");
    let got = backend.encryption_key(&realm).expect("read ear key");
    assert_eq!(got, key);
}

#[test]
fn file_backend_round_trips_signing_key_der() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FileSecretsBackend::new(dir.path().to_path_buf());
    backend.ensure_dirs().expect("ensure_dirs");

    let realm = random_realm();
    let key_der = vec![0xABu8; 48];

    assert!(
        matches!(
            backend.signing_key_der(&realm),
            Err(SecretsError::NotFound { .. })
        ),
        "absent key must return NotFound"
    );
    backend
        .store_signing_key_der(&realm, &key_der)
        .expect("store");
    let got = backend.signing_key_der(&realm).expect("retrieve");
    assert_eq!(got, key_der, "stored DER must round-trip exactly");
}

#[test]
fn file_backend_pepper_not_configured_when_absent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FileSecretsBackend::new(dir.path().to_path_buf());
    backend.ensure_dirs().expect("ensure_dirs");
    assert!(
        matches!(backend.pepper(), Err(SecretsError::NotConfigured)),
        "missing pepper.bin must return NotConfigured"
    );
}

#[test]
fn file_backend_pepper_round_trips() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FileSecretsBackend::new(dir.path().to_path_buf());
    let pepper: [u8; 32] = [0x42u8; 32];
    std::fs::write(dir.path().join("pepper.bin"), pepper).expect("write pepper");
    let got = backend.pepper().expect("read pepper");
    assert_eq!(got, pepper, "pepper must round-trip exactly");
}

#[test]
fn file_backend_wrong_size_pepper_is_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FileSecretsBackend::new(dir.path().to_path_buf());
    std::fs::write(dir.path().join("pepper.bin"), b"too_short").expect("write");
    assert!(
        matches!(backend.pepper(), Err(SecretsError::Backend { .. })),
        "wrong-size pepper must return Backend error"
    );
}

#[test]
fn file_backend_atomic_overwrite() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FileSecretsBackend::new(dir.path().to_path_buf());
    backend.ensure_dirs().expect("ensure_dirs");

    let realm = random_realm();
    let v1 = vec![0x11u8; 32];
    let v2 = vec![0x22u8; 32];
    backend
        .store_signing_key_der(&realm, &v1)
        .expect("store v1");
    backend
        .store_signing_key_der(&realm, &v2)
        .expect("store v2");
    assert_eq!(
        backend.signing_key_der(&realm).expect("read"),
        v2,
        "overwrite must return latest version"
    );
}

#[test]
fn kms_stub_returns_not_configured() {
    let backend = KmsSecretsBackend;
    let realm = random_realm();
    assert!(matches!(
        backend.signing_key_der(&realm),
        Err(SecretsError::NotConfigured)
    ));
    assert!(matches!(
        backend.store_signing_key_der(&realm, &[]),
        Err(SecretsError::NotConfigured)
    ));
    assert!(matches!(
        backend.encryption_key(&realm),
        Err(SecretsError::NotConfigured)
    ));
    assert!(matches!(backend.pepper(), Err(SecretsError::NotConfigured)));
}

#[test]
fn hsm_stub_returns_not_configured() {
    let backend = HsmSecretsBackend;
    let realm = random_realm();
    assert!(matches!(
        backend.signing_key_der(&realm),
        Err(SecretsError::NotConfigured)
    ));
    assert!(matches!(
        backend.store_signing_key_der(&realm, &[]),
        Err(SecretsError::NotConfigured)
    ));
    assert!(matches!(
        backend.encryption_key(&realm),
        Err(SecretsError::NotConfigured)
    ));
    assert!(matches!(backend.pepper(), Err(SecretsError::NotConfigured)));
}
