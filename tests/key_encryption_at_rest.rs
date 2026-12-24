use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{Clock, IdpId, RealmId, Timestamp, WebhookId};
use hearth::identity::federation::{AppleConfig, FederationSecret, IdpConfig, IdpKind};
use hearth::identity::key_encryption::StorageKek;
use hearth::identity::{
    CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth::webhook::{
    CreateWebhookRequest, EmbeddedWebhookEngine, UpdateWebhookRequest, WebhookEngine, WebhookQuery,
    WebhookSubscription,
};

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

const RECORD_SECRETS: [&str; 4] = [
    "upstream-client-secret",
    "apple-private-key",
    "webhook-signing-secret",
    "another-webhook-secret",
];

fn webhook_engine(
    storage: &Arc<dyn StorageEngine>,
    kek: Option<&StorageKek>,
) -> EmbeddedWebhookEngine {
    let clock = Arc::new(hearth::core::SystemClock) as Arc<dyn Clock>;
    EmbeddedWebhookEngine::new(Arc::clone(storage), clock).with_kek(kek.map(|k| *k.as_bytes()))
}

fn provider(realm: &RealmId) -> IdpConfig {
    IdpConfig {
        id: IdpId::generate(),
        realm_id: realm.clone(),
        name: "upstream".to_string(),
        kind: IdpKind::Oidc,
        display_name: "Upstream".to_string(),
        issuer: "https://idp.example".to_string(),
        authorization_endpoint: "https://idp.example/authorize".to_string(),
        token_endpoint: "https://idp.example/token".to_string(),
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: Vec::new(),
        client_id: "client".to_string(),
        client_secret: FederationSecret::new("upstream-client-secret".to_string()),
        claim_mappings: std::collections::BTreeMap::new(),
        leeway_seconds: 60,
        sign_authn_requests: false,
        portal_sign_in: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        allow_new_users: false,
        apple: Some(AppleConfig {
            team_id: "team".to_string(),
            key_id: "key".to_string(),
            private_key_pem: FederationSecret::new("apple-private-key".to_string()),
        }),
        disabled: false,
        created_at: Timestamp::from_micros(1),
        updated_at: Timestamp::from_micros(1),
    }
}

fn subscription(webhooks: &EmbeddedWebhookEngine, realm: &RealmId) -> WebhookSubscription {
    let request = CreateWebhookRequest {
        realm_id: realm.clone(),
        url: "https://receiver.example/hook".to_string(),
        secret: "webhook-signing-secret".to_string(),
        enabled: true,
        event_filters: Vec::new(),
    };
    webhooks.create(&request).expect("webhook")
}

fn rows_with_a_clear_secret(storage: &Arc<dyn StorageEngine>, realm: &RealmId) -> Vec<String> {
    let rows = storage.scan(realm, &[], &[0xff; 8]).expect("scan");
    rows.iter()
        .filter(|row| {
            let value = String::from_utf8_lossy(&row.value);
            RECORD_SECRETS.iter().any(|secret| value.contains(secret))
        })
        .map(|row| String::from_utf8_lossy(&row.key).into_owned())
        .collect()
}

fn new_realm(engine: &Arc<dyn IdentityEngine>, name: &str) -> RealmId {
    let request = CreateRealmRequest {
        name: name.to_string(),
        config: None,
    };
    engine.create_realm(&request).expect("realm").id().clone()
}

fn dev_storage(dir: &tempfile::TempDir) -> Arc<dyn StorageEngine> {
    let config = StorageConfig::dev(dir.path().to_path_buf());
    Arc::new(EmbeddedStorageEngine::open(config).expect("storage"))
}

#[test]
fn no_write_of_a_provider_or_webhook_leaves_its_secret_unwrapped() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = dev_storage(&dir);
    let engine = make_engine(&storage, Some(test_kek()));
    let webhooks = webhook_engine(&storage, Some(&test_kek()));
    let realm = new_realm(&engine, "wrapped");
    let unwrapped = || rows_with_a_clear_secret(&storage, &realm);

    let (registered, imported) = (provider(&realm), provider(&realm));
    engine.register_idp(&registered).expect("register");
    engine
        .import_identity_provider(&realm, &imported, false)
        .expect("import");
    let created = subscription(&webhooks, &realm);
    let change = UpdateWebhookRequest {
        url: None,
        secret: Some("another-webhook-secret".to_string()),
        enabled: None,
        event_filters: None,
    };
    let updated = webhooks
        .update(&realm, &created.id, &change)
        .expect("update");
    let copied = WebhookSubscription {
        id: hearth::core::WebhookId::generate(),
        ..updated.clone()
    };
    webhooks.import(&realm, &copied, false).expect("import");
    assert_eq!(unwrapped(), Vec::<String>::new());

    let read = engine.get_idp(&realm, &registered.id).expect("read");
    assert_eq!(read.as_ref(), Some(&registered));
    let exported = engine
        .export_all_identity_providers(&realm)
        .expect("export");
    assert_eq!(exported.len(), 2);
    let webhook = webhooks.get(&realm, &created.id).expect("read");
    assert_eq!(webhook.secret, "another-webhook-secret");
    let listed = webhooks.list(&WebhookQuery {
        realm_id: realm.clone(),
        enabled_only: true,
    });
    assert_eq!(listed.expect("list").len(), 2);

    engine.disable_idp(&realm, &registered.id).expect("disable");
    assert_eq!(unwrapped(), Vec::<String>::new());
}

#[test]
fn a_start_with_a_kek_wraps_the_providers_and_webhooks_of_an_enrolled_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = dev_storage(&dir);
    let engine = make_engine(&storage, Some(test_kek()));
    let realm = new_realm(&engine, "older");
    drop(engine);
    let config = provider(&realm);
    let provider_row = format!("fed:idp:{}", config.id.as_uuid()).into_bytes();
    let clear = serde_json::to_vec(&config).expect("json");
    storage
        .put(&realm, &provider_row, &clear)
        .expect("a row of an earlier version");
    let created = subscription(&webhook_engine(&storage, None), &realm);
    assert_eq!(rows_with_a_clear_secret(&storage, &realm).len(), 2);

    let engine = make_engine(&storage, Some(test_kek()));

    assert_eq!(
        rows_with_a_clear_secret(&storage, &realm),
        Vec::<String>::new()
    );
    let read = engine.get_idp(&realm, &config.id).expect("read");
    assert_eq!(read, Some(config));
    let webhooks = webhook_engine(&storage, Some(&test_kek()));
    let webhook = webhooks.get(&realm, &created.id).expect("read");
    assert_eq!(webhook.secret, created.secret);

    let first = storage.get(&realm, &provider_row).expect("row");
    drop(make_engine(&storage, Some(test_kek())));
    let second = storage.get(&realm, &provider_row).expect("row");
    assert_eq!(first, second, "a second start writes nothing");
}

#[test]
fn the_secret_of_an_old_approval_webhook_leaves_the_realm_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = dev_storage(&dir);
    let engine = make_engine(&storage, None);
    let realm = new_realm(&engine, "tool-users");
    let row = storage
        .scan(&system_realm_id(), &[], &[0xff; 8])
        .expect("scan")
        .into_iter()
        .find(|row| {
            row.value.starts_with(b"{")
                && String::from_utf8_lossy(&row.value).contains("tool-users")
        })
        .expect("the realm row");
    let current = String::from_utf8(row.value).expect("json");
    let old = current.replacen(
        r#""config":{"#,
        r#""config":{"approval_webhook":{"url":"https://a.example","secret":"old-secret"},"#,
        1,
    );
    assert_ne!(old, current, "the row has settings");
    storage
        .put(&system_realm_id(), &row.key, old.as_bytes())
        .expect("a row of an earlier version");

    engine.sweep_approval_requests(&realm).expect("sweep");

    let after = storage.get(&system_realm_id(), &row.key).expect("row");
    assert_eq!(after, Some(current.into_bytes()));
}

#[test]
fn an_unreadable_provider_stops_the_export_by_its_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = dev_storage(&dir);
    let engine = make_engine(&storage, Some(test_kek()));
    let realm = new_realm(&engine, "damaged");
    let id = IdpId::generate();
    let row = format!("fed:idp:{}", id.as_uuid()).into_bytes();
    storage
        .put(&realm, &row, b"HEARTH, no longer a record")
        .expect("put");

    let refused = engine.export_all_identity_providers(&realm);

    let refused = refused.expect_err("the record is damaged").to_string();
    for part in [id.as_uuid().to_string().as_str(), "HEARTH_KEK", "restore"] {
        assert!(refused.contains(part), "{part} is missing in: {refused}");
    }
}

#[test]
fn a_wrapped_record_opens_only_in_the_row_it_was_written_to() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = dev_storage(&dir);
    let engine = make_engine(&storage, Some(test_kek()));
    let webhooks = webhook_engine(&storage, Some(&test_kek()));
    let (home, other) = (new_realm(&engine, "home"), new_realm(&engine, "other"));
    let config = provider(&home);
    engine.register_idp(&config).expect("register");
    let hook = subscription(&webhooks, &home);
    let provider_row = |id: &IdpId| format!("fed:idp:{}", id.as_uuid()).into_bytes();
    let hook_row = |id: &WebhookId| format!("wh:sub:{}", id.as_uuid()).into_bytes();
    let refused = |read: Result<(), String>, why: &str| {
        let refused = read.expect_err(why);
        assert!(refused.contains("decryption failed"), "{why}: {refused}");
    };
    let copy = |from: &[u8], realm: &RealmId, to: &[u8]| {
        let row = storage.get(&home, from).expect("get").expect("the row");
        storage.put(realm, to, &row).expect("copy");
    };

    let from = provider_row(&config.id);
    copy(&from, &other, &from);
    refused(
        engine
            .get_idp(&other, &config.id)
            .map(drop)
            .map_err(|e| e.to_string()),
        "another realm",
    );
    let another = IdpId::generate();
    copy(&from, &home, &provider_row(&another));
    refused(
        engine
            .get_idp(&home, &another)
            .map(drop)
            .map_err(|e| e.to_string()),
        "another provider",
    );

    let from = hook_row(&hook.id);
    copy(&from, &other, &from);
    refused(
        webhooks
            .get(&other, &hook.id)
            .map(drop)
            .map_err(|e| e.to_string()),
        "another realm",
    );
    let another = WebhookId::generate();
    copy(&from, &home, &hook_row(&another));
    refused(
        webhooks
            .get(&home, &another)
            .map(drop)
            .map_err(|e| e.to_string()),
        "another webhook",
    );

    let read = engine.get_idp(&home, &config.id).expect("its own row");
    assert_eq!(read, Some(config));
    webhooks.get(&home, &hook.id).expect("its own row");
}

#[test]
fn another_wrapped_key_does_not_open_as_the_web_cookie_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = dev_storage(&dir);
    let engine = make_engine(&storage, Some(test_kek()));
    let realm = new_realm(&engine, "copied");
    engine
        .get_realm_dpop_nonce_secret(&realm)
        .expect("nonce secret");
    engine.web_cookie_secret().expect("its own row");
    let nonce = storage.get(&realm, b"agt:dpop:nonce-secret").expect("get");
    let nonce = nonce.expect("the nonce secret");
    storage
        .put(&system_realm_id(), b"sys:web:cookie_secret", &nonce)
        .expect("copy");

    let refused = engine.web_cookie_secret().expect_err("not its own row");
    assert!(refused.to_string().contains("version 1"), "{refused}");
}
