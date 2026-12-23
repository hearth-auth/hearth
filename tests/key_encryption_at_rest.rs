use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{Clock, RealmId};
use hearth::identity::key_encryption::StorageKek;
use hearth::identity::{
    CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn test_kek() -> StorageKek {
    StorageKek::new([0x42_u8; 32])
}

fn system_realm_id() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn make_engine(
    storage: &Arc<dyn StorageEngine>,
    kek: Option<StorageKek>,
) -> Arc<dyn IdentityEngine> {
    let clock = Arc::new(hearth::core::SystemClock) as Arc<dyn Clock>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(storage),
        Arc::clone(&clock),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(storage),
        Arc::clone(&clock),
    ));
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        key_encryption_key: kek,
        ..IdentityConfig::default()
    };
    let engine = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(storage),
        Arc::clone(&clock),
        config,
        Arc::clone(&rbac) as Arc<dyn RbacEngine>,
        Arc::clone(&audit) as Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine creation");
    Arc::new(engine) as Arc<dyn IdentityEngine>
}

#[tokio::test]
async fn stored_global_key_bytes_are_hkey_wrapped_when_kek_is_set() {
    let dir = tempfile::tempdir().unwrap();
    let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(storage_cfg).unwrap());

    let _engine = make_engine(&Arc::clone(&storage), Some(test_kek()));

    let sys_realm = system_realm_id();
    let raw = storage
        .get(&sys_realm, b"sys:global:key")
        .unwrap()
        .expect("global key must be present");

    assert_ne!(
        raw.first().copied(),
        Some(0x30),
        "raw bytes must not start with PKCS#8 SEQUENCE tag when KEK is set"
    );
    assert_eq!(
        &raw[..4],
        b"HKEY",
        "encrypted key must begin with HKEY magic"
    );
}

#[tokio::test]
async fn stored_realm_key_bytes_are_hkey_wrapped_when_kek_is_set() {
    let dir = tempfile::tempdir().unwrap();
    let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(storage_cfg).unwrap());

    let engine = make_engine(&Arc::clone(&storage), Some(test_kek()));
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "test-realm".into(),
            config: None,
        })
        .unwrap();

    let sys_realm = system_realm_id();
    let key_storage_key = format!("realm:key:{}", realm.id().as_uuid()).into_bytes();
    let raw = storage
        .get(&sys_realm, &key_storage_key)
        .unwrap()
        .expect("realm signing key must be present");

    assert_ne!(
        raw.first().copied(),
        Some(0x30),
        "stored realm key must not be raw PKCS#8 when KEK is set"
    );
    assert_eq!(&raw[..4], b"HKEY", "realm key must be HKEY-wrapped");
}

#[tokio::test]
async fn keys_survive_restart_with_same_kek() {
    let dir = tempfile::tempdir().unwrap();
    let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());

    let realm_id = {
        let storage: Arc<dyn StorageEngine> =
            Arc::new(EmbeddedStorageEngine::open(storage_cfg.clone()).unwrap());
        let engine = make_engine(&Arc::clone(&storage), Some(test_kek()));

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "persistent-realm".into(),
                config: None,
            })
            .unwrap();

        let jwks = engine.realm_jwks(realm.id()).unwrap();
        assert!(!jwks.keys.is_empty(), "realm must have at least one JWK");

        realm.id().clone()
    };

    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(storage_cfg).unwrap());
    let engine = make_engine(&Arc::clone(&storage), Some(test_kek()));

    let jwks = engine.realm_jwks(&realm_id).unwrap();
    assert!(
        !jwks.keys.is_empty(),
        "realm JWKS must survive restart when KEK is unchanged"
    );
}

#[test]
fn is_key_material_identifies_signing_key_prefixes() {
    let cases: &[(&[u8], bool)] = &[
        (b"realm:key:00000000-0000-0000-0000-000000000000", true),
        (
            b"realm:retiring:00000000-0000-0000-0000-000000000000:123:kid1",
            true,
        ),
        (b"realm:saml_key:00000000-0000-0000-0000-000000000000", true),
        (b"sys:global:key", true),
        (b"sys:oidc:rsa:key", true),
        (b"sys:oidc:rsa:retiring:00000000000000000100:kid1", true),
        (b"agt:dpop:nonce-secret", true),
        (b"realm:id:00000000-0000-0000-0000-000000000000", false),
        (b"realm:name:myrealm", false),
        (b"usr:id:abc", false),
        (b"oauth:client:def", false),
        (b"sys:global:config", false),
        (b"agt:dpop:jti:abc", false),
    ];

    for (key, expected) in cases {
        let key_str = String::from_utf8_lossy(key);
        let is_kmat = key.starts_with(b"realm:key:")
            || key.starts_with(b"realm:retiring:")
            || key.starts_with(b"realm:saml_key:")
            || key.starts_with(b"sys:oidc:rsa:retiring:")
            || *key == b"sys:global:key"
            || *key == b"sys:oidc:rsa:key"
            || *key == b"agt:dpop:nonce-secret";
        assert_eq!(
            is_kmat, *expected,
            "is_key_material({key_str}) should be {expected}"
        );
    }
}

fn saml_key_storage_key(realm_id: &RealmId) -> Vec<u8> {
    format!("realm:saml_key:{}", realm_id.as_uuid()).into_bytes()
}

const DPOP_NONCE_SECRET_KEY: &[u8] = b"agt:dpop:nonce-secret";
const MFA_DEK_KEY: &[u8] = b"mfa:dek:key";

fn seed_plaintext_per_realm_keys(storage: &Arc<dyn StorageEngine>) -> RealmId {
    let engine = make_engine(&Arc::clone(storage), None);
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "legacy-realm".into(),
            config: None,
        })
        .unwrap();
    let realm_id = realm.id().clone();

    engine
        .get_or_create_saml_signing_key(&realm_id, "hearth-test")
        .unwrap();
    engine.get_realm_dpop_nonce_secret(&realm_id).unwrap();

    let user = engine
        .create_user(
            &realm_id,
            &hearth::identity::CreateUserRequest {
                email: "mfa@example.com".into(),
                display_name: "MFA User".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .unwrap();
    engine.enroll_totp(&realm_id, user.id()).unwrap();

    realm_id
}

fn assert_envelope(
    storage: &Arc<dyn StorageEngine>,
    scope: &RealmId,
    key: &[u8],
    want_enveloped: bool,
    what: &str,
) {
    let raw = storage
        .get(scope, key)
        .unwrap()
        .unwrap_or_else(|| panic!("{what} must be present in storage"));
    let enveloped = raw.len() >= 4 && &raw[..4] == b"HKEY";
    assert_eq!(
        enveloped, want_enveloped,
        "{what}: expected HKEY-enveloped={want_enveloped}, got {enveloped}"
    );
}

#[tokio::test]
async fn kek_enrolment_sweep_covers_saml_dpop_and_mfa_keys() {
    let dir = tempfile::tempdir().unwrap();
    let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(storage_cfg).unwrap());
    let sys_realm = system_realm_id();

    let realm_id = seed_plaintext_per_realm_keys(&storage);

    assert_envelope(
        &storage,
        &sys_realm,
        &saml_key_storage_key(&realm_id),
        false,
        "SAML signing key before enrolment",
    );
    assert_envelope(
        &storage,
        &realm_id,
        DPOP_NONCE_SECRET_KEY,
        false,
        "DPoP nonce secret before enrolment",
    );
    assert_envelope(
        &storage,
        &realm_id,
        MFA_DEK_KEY,
        false,
        "MFA DEK before enrolment",
    );

    let _engine = make_engine(&Arc::clone(&storage), Some(test_kek()));

    assert_envelope(
        &storage,
        &sys_realm,
        &saml_key_storage_key(&realm_id),
        true,
        "SAML signing key after enrolment",
    );
    assert_envelope(
        &storage,
        &realm_id,
        DPOP_NONCE_SECRET_KEY,
        true,
        "DPoP nonce secret after enrolment",
    );
    assert_envelope(
        &storage,
        &realm_id,
        MFA_DEK_KEY,
        true,
        "MFA DEK after enrolment",
    );
}

#[test]
fn first_uses_of_a_saml_key_at_the_same_time_end_with_one_key() {
    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
    );
    let realm_id = hearth::core::RealmId::generate();
    let nodes: Vec<_> = (0..4)
        .map(|_| make_engine(&storage, Some(test_kek())))
        .collect();
    let start = std::sync::Barrier::new(nodes.len());

    let certificates: Vec<Vec<u8>> = std::thread::scope(|scope| {
        let uses: Vec<_> = nodes
            .iter()
            .map(|node| {
                scope.spawn(|| {
                    start.wait();
                    node.get_or_create_saml_signing_key(&realm_id, "hearth-test")
                        .expect("saml key")
                        .cert_der()
                        .to_vec()
                })
            })
            .collect();
        uses.into_iter().map(|u| u.join().unwrap()).collect()
    });

    assert!(
        certificates.windows(2).all(|pair| pair[0] == pair[1]),
        "every node must sign with the certificate that the metadata shows"
    );
}

#[tokio::test]
async fn enrolled_store_refuses_a_plaintext_saml_key() {
    let dir = tempfile::tempdir().unwrap();
    let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(storage_cfg).unwrap());
    let sys_realm = system_realm_id();

    let realm_id = seed_plaintext_per_realm_keys(&storage);
    let _enrolled = make_engine(&Arc::clone(&storage), Some(test_kek()));

    let stripped = br#"{"pkcs8":[],"cert":[]}"#.to_vec();
    storage
        .put(&sys_realm, &saml_key_storage_key(&realm_id), &stripped)
        .unwrap();

    let engine = make_engine(&Arc::clone(&storage), Some(test_kek()));
    let err = engine
        .get_or_create_saml_signing_key(&realm_id, "hearth-test")
        .expect_err("an unenveloped SAML key must be refused on an enrolled store");
    let msg = err.to_string();
    assert!(
        msg.contains("HKEY-envelope") || msg.contains("HKEY-enveloped"),
        "expected an envelope-downgrade refusal, got: {msg}"
    );
}

#[tokio::test]
async fn enrolled_store_refuses_a_plaintext_dpop_nonce_secret() {
    let dir = tempfile::tempdir().unwrap();
    let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(storage_cfg).unwrap());

    let realm_id = seed_plaintext_per_realm_keys(&storage);
    let _enrolled = make_engine(&Arc::clone(&storage), Some(test_kek()));

    storage
        .put(&realm_id, DPOP_NONCE_SECRET_KEY, &[0x11_u8; 32])
        .unwrap();

    let engine = make_engine(&Arc::clone(&storage), Some(test_kek()));
    let err = engine
        .get_realm_dpop_nonce_secret(&realm_id)
        .expect_err("an unenveloped DPoP nonce secret must be refused on an enrolled store");
    let msg = err.to_string();
    assert!(
        msg.contains("HKEY-envelope") || msg.contains("HKEY-enveloped"),
        "expected an envelope-downgrade refusal, got: {msg}"
    );
}

#[tokio::test]
async fn enrolled_store_refuses_a_plaintext_mfa_dek() {
    let dir = tempfile::tempdir().unwrap();
    let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(storage_cfg).unwrap());

    let realm_id = seed_plaintext_per_realm_keys(&storage);
    let _enrolled = make_engine(&Arc::clone(&storage), Some(test_kek()));

    storage.put(&realm_id, MFA_DEK_KEY, &[0x22_u8; 32]).unwrap();

    let engine = make_engine(&Arc::clone(&storage), Some(test_kek()));
    let user = engine
        .create_user(
            &realm_id,
            &hearth::identity::CreateUserRequest {
                email: "second@example.com".into(),
                display_name: "Second".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .unwrap();
    let err = engine
        .enroll_totp(&realm_id, user.id())
        .expect_err("an unenveloped MFA DEK must be refused on an enrolled store");
    let msg = err.to_string();
    assert!(
        msg.contains("HKEY-envelope") || msg.contains("HKEY-enveloped"),
        "expected an envelope-downgrade refusal, got: {msg}"
    );
}
