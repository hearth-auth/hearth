use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{Clock, IdpId, RealmId, Timestamp};
use hearth::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use hearth::identity::kek_rotation::rotate_key_encryption_key;
use hearth::identity::key_encryption::StorageKek;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityEngine,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine, StorageError};

fn old_kek() -> StorageKek {
    StorageKek::new([0x42_u8; 32])
}

fn new_kek() -> StorageKek {
    StorageKek::new([0x5a_u8; 32])
}

fn try_engine(
    storage: &Arc<dyn StorageEngine>,
    kek: &StorageKek,
) -> Result<Arc<dyn IdentityEngine>, hearth::identity::IdentityError> {
    let clock = Arc::new(hearth::core::SystemClock) as Arc<dyn Clock>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(storage),
        Arc::clone(&clock),
    ));
    let audit = Arc::new(
        EmbeddedAuditEngine::new(Arc::clone(storage), Arc::clone(&clock))
            .with_kek(Some(*kek.as_bytes())),
    );
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        key_encryption_key: Some(kek.clone()),
        ..IdentityConfig::default()
    };
    EmbeddedIdentityEngine::with_rbac(
        Arc::clone(storage),
        clock,
        config,
        Arc::clone(&rbac) as Arc<dyn RbacEngine>,
        audit as Arc<dyn hearth::audit::AuditEngine>,
    )
    .map(|engine| Arc::new(engine) as Arc<dyn IdentityEngine>)
}

fn open_storage(dir: &std::path::Path) -> Arc<dyn StorageEngine> {
    Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(dir.to_path_buf())).expect("storage"))
}

#[derive(Debug, PartialEq, Eq)]
struct KeyValues {
    jwks: String,
    saml_certificate: Vec<u8>,
    dpop_nonce_secret: [u8; 32],
    web_cookie_secret: [u8; 32],
    providers: Vec<IdpConfig>,
}

fn key_values(engine: &Arc<dyn IdentityEngine>, realm: &RealmId) -> KeyValues {
    KeyValues {
        jwks: serde_json::to_string(&engine.realm_jwks(realm).expect("jwks")).expect("json"),
        saml_certificate: engine
            .get_or_create_saml_signing_key(realm, "hearth-test")
            .expect("saml key")
            .cert_der()
            .to_vec(),
        dpop_nonce_secret: engine
            .get_realm_dpop_nonce_secret(realm)
            .expect("dpop nonce secret"),
        web_cookie_secret: engine.web_cookie_secret().expect("cookie secret"),
        providers: engine.list_idps(realm).expect("providers"),
    }
}

fn seed_store_under_old_kek(storage: &Arc<dyn StorageEngine>) -> (RealmId, KeyValues) {
    let engine = try_engine(storage, &old_kek()).expect("engine under the old KEK");
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "rotated".into(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    engine
        .rotate_realm_signing_key(&realm, 3_600)
        .expect("a retiring key");
    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "mfa@example.com".into(),
                display_name: "MFA User".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .expect("user");
    engine.enroll_totp(&realm, user.id()).expect("totp");
    engine
        .register_idp(&IdpConfig {
            id: IdpId::generate(),
            realm_id: realm.clone(),
            name: "upstream".into(),
            kind: IdpKind::Oidc,
            display_name: "Upstream".into(),
            issuer: "https://idp.example".into(),
            authorization_endpoint: "https://idp.example/authorize".into(),
            token_endpoint: "https://idp.example/token".into(),
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: Vec::new(),
            client_id: "client".into(),
            client_secret: FederationSecret::new("upstream-secret".into()),
            claim_mappings: std::collections::BTreeMap::new(),
            leeway_seconds: 60,
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email: false,
            allow_new_users: false,
            apple: None,
            disabled: false,
            created_at: Timestamp::from_micros(1),
            updated_at: Timestamp::from_micros(1),
        })
        .expect("provider");
    let values = key_values(&engine, &realm);
    (realm, values)
}

#[tokio::test]
async fn a_restart_with_the_previous_kek_rewraps_every_key_and_keeps_its_value() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(dir.path());
    let (realm, before) = seed_store_under_old_kek(&storage);
    assert!(
        try_engine(&storage, &new_kek()).is_err(),
        "precondition: a store under the old KEK does not open under the new one"
    );

    let rewrapped =
        rotate_key_encryption_key(&storage, &new_kek(), Some(&old_kek())).expect("rotation");
    assert!(rewrapped > 0, "the rotation must write the stored keys");

    let engine = try_engine(&storage, &new_kek()).expect("the store opens under the new KEK");
    assert_eq!(
        key_values(&engine, &realm),
        before,
        "every key keeps its value"
    );
    assert!(
        try_engine(&storage, &old_kek()).is_err(),
        "after the rotation the old KEK opens nothing"
    );

    let again = rotate_key_encryption_key(&storage, &new_kek(), Some(&old_kek())).expect("again");
    assert_eq!(
        again, 0,
        "a second rotation (a restart with both keys) writes nothing"
    );
}

#[tokio::test]
async fn a_changed_kek_without_the_previous_kek_names_hearth_previous_kek() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(dir.path());
    seed_store_under_old_kek(&storage);

    let err = rotate_key_encryption_key(&storage, &new_kek(), None)
        .expect_err("a store under another KEK must be refused");
    assert!(
        err.to_string().contains("HEARTH_PREVIOUS_KEK"),
        "the refusal must name HEARTH_PREVIOUS_KEK, got: {err}"
    );
}

#[tokio::test]
async fn a_wrong_previous_kek_is_refused_and_writes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(dir.path());
    let (realm, before) = seed_store_under_old_kek(&storage);

    let wrong = StorageKek::new([0x77_u8; 32]);
    let err = rotate_key_encryption_key(&storage, &new_kek(), Some(&wrong))
        .expect_err("a previous KEK that opens nothing must be refused");
    assert!(
        err.to_string().contains("HEARTH_PREVIOUS_KEK"),
        "the refusal must name HEARTH_PREVIOUS_KEK, got: {err}"
    );
    let engine = try_engine(&storage, &old_kek()).expect("the store still opens under the old KEK");
    assert_eq!(key_values(&engine, &realm), before);
}

fn start_with(master_key: &str, previous: Option<&str>) {
    std::env::set_var("HEARTH_MASTER_KEY", master_key.repeat(32));
    match previous {
        Some(key) => std::env::set_var("HEARTH_PREVIOUS_MASTER_KEY", key.repeat(32)),
        None => std::env::remove_var("HEARTH_PREVIOUS_MASTER_KEY"),
    }
}

#[tokio::test]
async fn the_master_key_and_the_kek_can_change_in_the_same_start() {
    for stops_between_the_two in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        start_with("aa", None);
        let (realm, before) = seed_store_under_old_kek(&open_storage(dir.path()));

        start_with("bb", Some("aa"));
        if stops_between_the_two {
            let wrong = StorageKek::new([0x77_u8; 32]);
            let storage = open_storage(dir.path());
            let refused = rotate_key_encryption_key(&storage, &new_kek(), Some(&wrong));
            let refused = refused.expect_err("a wrong previous KEK");
            assert!(refused.to_string().contains("HEARTH_PREVIOUS_KEK"));
            drop(storage);
            start_with("bb", None);
        }
        let engine = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()));
        let engine = Arc::new(engine.expect("storage"));
        let storage = Arc::clone(&engine) as Arc<dyn StorageEngine>;
        assert!(engine.holds_old_storage_keys());
        let rewrapped = rotate_key_encryption_key(&storage, &new_kek(), Some(&old_kek()));
        assert!(rewrapped.expect("rotation") > 0);
        engine.flush_memtable().expect("flush");
        engine.compact_ssts(1).expect("merge");
        assert!(!engine.holds_old_storage_keys());
        drop((engine, storage));

        start_with("bb", None);
        let storage = open_storage(dir.path());
        assert_eq!(
            rotate_key_encryption_key(&storage, &new_kek(), None).expect("only the new keys"),
            0
        );
        let engine = try_engine(&storage, &new_kek()).expect("engine");
        assert_eq!(key_values(&engine, &realm), before);
        let refused = rotate_key_encryption_key(&storage, &old_kek(), None);
        let refused = refused.expect_err("the old KEK").to_string();
        assert!(refused.contains("does not open under HEARTH_KEK"));
        drop((engine, storage));

        start_with("aa", None);
        let old = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()));
        assert!(
            matches!(old, Err(StorageError::HostKeyMismatch { .. })),
            "the old master key"
        );
    }
}
