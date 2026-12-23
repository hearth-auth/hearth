use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp};
use hearth::identity::key_encryption::StorageKek;
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, RealmConfig,
};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn system_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn engine_over(
    storage: &Arc<dyn StorageEngine>,
    clock: &Arc<FakeClock>,
    identity_config: IdentityConfig,
) -> Result<EmbeddedIdentityEngine, hearth::identity::IdentityError> {
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(storage),
        Arc::clone(clock) as Arc<dyn Clock>,
    ));
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(storage),
        Arc::clone(clock) as Arc<dyn Clock>,
    ));
    EmbeddedIdentityEngine::with_rbac(
        Arc::clone(storage),
        Arc::clone(clock) as Arc<dyn Clock>,
        identity_config,
        rbac as Arc<dyn hearth::rbac::RbacEngine>,
        audit as Arc<dyn AuditEngine>,
    )
}

fn fast_config() -> IdentityConfig {
    IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    }
}

fn open_storage(dir: &tempfile::TempDir) -> Arc<dyn StorageEngine> {
    let config = StorageConfig::dev(dir.path().to_path_buf());
    Arc::new(EmbeddedStorageEngine::open(config).unwrap()) as Arc<dyn StorageEngine>
}

fn scan_prefix(storage: &Arc<dyn StorageEngine>, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut end = prefix.to_vec();
    *end.last_mut().unwrap() += 1;
    storage
        .scan(&system_realm(), prefix, &end)
        .unwrap()
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect()
}

#[test]
fn jwks_publishes_only_algorithms_hearth_signs_with() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000_000)));
    let engine = engine_over(&storage, &clock, fast_config()).unwrap();

    let jwks = engine.jwks();
    assert!(!jwks.keys.is_empty(), "global JWKS must not be empty");

    let algs: Vec<&str> = jwks.keys.iter().map(|k| k.alg.as_str()).collect();
    assert!(
        jwks.keys.iter().all(|k| k.alg == "EdDSA"),
        "JWKS must publish only algorithms Hearth signs with; got {algs:?}"
    );
}

#[test]
fn no_unencrypted_oidc_rsa_private_key_survives_in_storage() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000_000)));

    {
        let engine = engine_over(&storage, &clock, fast_config()).unwrap();
        let _ = engine.jwks();
    }

    let rows = scan_prefix(&storage, b"sys:oidc:rsa:");
    let keys: Vec<String> = rows
        .iter()
        .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
        .collect();
    assert!(
        rows.is_empty(),
        "no OIDC RSA private-key row may remain in storage; found {keys:?}"
    );
}

#[test]
fn a_preexisting_plaintext_oidc_rsa_row_is_purged_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000_000)));

    let legacy = br#"{"pkcs8":[48,130,4,190],"cert":[48,130,3,120]}"#;
    storage
        .put(&system_realm(), b"sys:oidc:rsa:key", legacy)
        .unwrap();
    storage
        .put(
            &system_realm(),
            b"sys:oidc:rsa:retiring:00000000000099999999:legacy-kid",
            legacy,
        )
        .unwrap();

    let engine = engine_over(&storage, &clock, fast_config()).unwrap();
    let _ = engine.jwks();

    let rows = scan_prefix(&storage, b"sys:oidc:rsa:");
    assert!(
        rows.is_empty(),
        "legacy plaintext OIDC RSA rows must be purged, {} left",
        rows.len()
    );
}

#[test]
fn rotation_on_one_node_invalidates_a_second_nodes_key_cache() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000_000)));

    let node_a = engine_over(&storage, &clock, fast_config()).unwrap();
    let node_b = engine_over(&storage, &clock, fast_config()).unwrap();

    let realm = node_a
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap();

    let before = node_b.realm_jwks(realm.id()).unwrap();
    assert_eq!(before.keys.len(), 1);
    let stale_kid = before.keys[0].kid.clone();

    node_a.rotate_realm_signing_key(realm.id(), 0).unwrap();

    let after = node_b.realm_jwks(realm.id()).unwrap();
    let kids: Vec<&str> = after.keys.iter().map(|k| k.kid.as_str()).collect();
    assert!(
        !kids.contains(&stale_kid.as_str()),
        "node B must stop publishing the revoked kid {stale_kid}; got {kids:?}"
    );
}

#[test]
fn every_node_signs_saml_requests_with_the_key_that_one_node_put_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000_000)));
    let node_a = engine_over(&storage, &clock, fast_config()).unwrap();
    let node_b = engine_over(&storage, &clock, fast_config()).unwrap();
    let realm = RealmId::generate();
    let signs_with = |node: &EmbeddedIdentityEngine| {
        let key = node.get_or_create_saml_signing_key(&realm, "sp").unwrap();
        key.cert_der().to_vec()
    };
    let old = signs_with(&node_a);
    assert_eq!(signs_with(&node_b), old);

    let new = node_a
        .replace_saml_signing_key(&realm, hearth::identity::SamlKeyStep::Now)
        .unwrap();

    assert_ne!(new, old);
    assert_eq!(signs_with(&node_b), new);
}

#[test]
fn unenveloped_signing_key_is_refused_when_a_kek_is_configured() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000_000)));

    let kek = StorageKek::new([0x5A; 32]);
    let engine = engine_over(
        &storage,
        &clock,
        IdentityConfig {
            key_encryption_key: Some(kek),
            ..fast_config()
        },
    )
    .unwrap();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap();

    let attacker = hearth::identity::tokens::SigningKey::generate().unwrap();
    let raw = attacker.pkcs8_bytes().to_vec();
    let key_path = format!("realm:key:{}", realm.id().as_uuid()).into_bytes();
    storage.put(&system_realm(), &key_path, &raw).unwrap();

    let reader = engine_over(
        &storage,
        &clock,
        IdentityConfig {
            key_encryption_key: Some(StorageKek::new([0x5A; 32])),
            ..fast_config()
        },
    )
    .unwrap();
    let result = reader.realm_jwks(realm.id());
    assert!(
        result.is_err(),
        "an unenveloped signing key must be refused on a KEK-configured deployment"
    );
}

#[test]
fn enabling_the_kek_re_encrypts_already_stored_signing_keys() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000_000)));

    let realm_id = {
        let engine = engine_over(&storage, &clock, fast_config()).unwrap();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "acme".to_string(),
                config: Some(RealmConfig::default()),
            })
            .unwrap();
        realm.id().clone()
    };

    let key_path = format!("realm:key:{}", realm_id.as_uuid()).into_bytes();
    let plain = storage.get(&system_realm(), &key_path).unwrap().unwrap();
    assert_ne!(&plain[..4], b"HKEY", "boot 1 must store plaintext");

    let engine = engine_over(
        &storage,
        &clock,
        IdentityConfig {
            key_encryption_key: Some(StorageKek::new([0x5A; 32])),
            ..fast_config()
        },
    )
    .unwrap();

    let stored = storage.get(&system_realm(), &key_path).unwrap().unwrap();
    assert_eq!(
        &stored[..4],
        b"HKEY",
        "enabling the KEK must re-encrypt the already-stored signing key"
    );

    let jwks = engine.realm_jwks(&realm_id).unwrap();
    assert_eq!(jwks.keys.len(), 1);
}
