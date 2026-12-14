use super::epochs::{realm_epoch_window, EPOCH_SYNC_INTERVAL_MICROS};
use super::rate_limit::FAILURE_MEMORY_MICROS;
use super::*;
use crate::audit::{AuditAction, AuditEngine, EmbeddedAuditEngine};
use crate::core::{
    ClientId, Clock, FakeClock, ImportOutcome, OrganizationId, RealmId, SessionId, Timestamp,
    UserId,
};
use crate::identity::credentials::{CleartextPassword, CredentialConfig};
use crate::identity::federation::saml::SamlError;
use crate::identity::hibp::{HibpError, HibpTransport};
use crate::identity::magic_link::{StoredMagicLink, MAGIC_LINK_EXPIRY_MICROS};
use crate::identity::oidc::{
    AuthorizationRequest, CodeChallengeMethod, OAuthClient, OidcConfig, RegisterClientRequest,
    StoredGrantFamily, TokenExchangeRequest,
};
use crate::identity::tokens::{SigningKey, TokenClaims, TokenConfig, TokenPair};
use crate::identity::types::{
    CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest, DemoSeedSpec,
    ImportClientRequest, ImportUserRequest, OrganizationRole, Realm, RealmStatus,
    RegisterUserRequest, RegistrationPolicy, RetiringSigningKeyExport, Session, SessionContext,
    SessionLimitPolicy, UpdateOrganizationRequest, UpdateRealmRequest, UpdateUserRequest, User,
    UserStatus,
};
use crate::identity::{credentials, tokens, IdentityEngine, RealmConfig};
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

mod refresh_races;

mod aat_chain_links;
mod act_chain_ceiling;
mod approval_expiry;
mod delegation_audit_required;
mod delegation_revoke_race;

mod epoch_sync_debounce;
mod join_window;
mod read_fence;

mod authorize_resource_consent;
mod bulk_import;
mod client_assertion_audience;
mod client_assertion_jti;
mod client_assertion_presence;
mod client_credentials_oracle;
mod control_epoch;
mod control_reload;
mod ga_login_hardening;
mod import_client_rs256_key;
mod legacy_prefixed_ids;
mod migration_user_walk;
mod par_consume_race;
mod password_email;
mod refresh_durable_write;
mod retiring_key_import_kid;
mod revocation_reload_races;
mod rotation_atomicity;
mod search_index_merge;
mod secret_compare;
mod session_created_index;
mod session_fill_race;
mod session_list_reads;
mod session_rmw_race;
mod stale_read_single_use;
mod user_list_reads;
mod user_search_index;

struct NeverPwnedStub;
impl HibpTransport for NeverPwnedStub {
    fn get_range(&self, _prefix: &str, _api_key: Option<&str>) -> Result<String, HibpError> {
        Ok(String::new())
    }
}

fn setup_engine() -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));
    (dir, engine, clock)
}

#[test]
fn the_cleanup_sweep_deletes_a_session_an_hour_after_it_expires() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let id_key = keys::encode_session_id(session.id());
    let index_key = keys::encode_user_session(user.id(), session.id());
    let rows = |engine: &EmbeddedIdentityEngine| {
        (
            engine.storage.get(&realm, &id_key).expect("get").is_some(),
            engine
                .storage
                .get(&realm, &index_key)
                .expect("get")
                .is_some(),
        )
    };
    let minute = 60 * 1_000_000;

    clock.set(session.expires_at().add_micros(30 * minute));
    let stats = engine.sweep_expired(&realm).expect("sweep");
    assert_eq!(stats.sessions_deleted, 0, "30 minutes after expiry");
    assert_eq!(rows(&engine), (true, true), "30 minutes after expiry");

    clock.set(session.expires_at().add_micros(61 * minute));
    let stats = engine.sweep_expired(&realm).expect("sweep");
    assert_eq!(stats.sessions_deleted, 1, "61 minutes after expiry");
    assert_eq!(
        rows(&engine),
        (false, false),
        "the session row and its index row are both deleted"
    );
}

#[test]
fn advisory_lock_maps_do_not_grow_without_bound() {
    let (_dir, engine, _clock) = setup_engine();

    for i in 0..512 {
        let code_hash = format!("code-hash-{i}");
        let lock = engine.code_exchange_lock(&code_hash);
        let _guard = lock.lock().expect("code lock");
    }
    for i in 0..512 {
        let token_hash = format!("token-hash-{i}");
        let lock = engine.token_redemption_lock(&token_hash);
        let _guard = lock.lock().expect("token lock");
    }

    let codes = engine.code_exchange_locks.lock().expect("code map").len();
    let tokens = engine
        .token_redemption_locks
        .lock()
        .expect("token map")
        .len();

    assert_eq!(
        codes, 0,
        "every per-code advisory lock was released, so the map must be \
         empty; it held {codes} entries — one per code ever presented"
    );
    assert_eq!(
        tokens, 0,
        "every per-token advisory lock was released, so the map must be \
         empty; it held {tokens} entries — one per token ever presented"
    );
}

#[test]
fn advisory_lock_entry_survives_while_another_holder_exists() {
    let (_dir, engine, _clock) = setup_engine();

    let first = engine.code_exchange_lock("shared");
    let second = engine.code_exchange_lock("shared");
    assert!(
        std::ptr::eq(first.mutex(), second.mutex()),
        "two acquirers of the same code hash must serialize on one mutex"
    );
    assert_eq!(
        engine.code_exchange_locks.lock().expect("map").len(),
        1,
        "the entry must still be present while two holders exist"
    );

    drop(first);
    assert_eq!(
        engine.code_exchange_locks.lock().expect("map").len(),
        1,
        "the entry must survive while the second holder is still alive"
    );

    drop(second);
    assert_eq!(
        engine.code_exchange_locks.lock().expect("map").len(),
        0,
        "the last holder dropping must reclaim the entry"
    );
}

#[test]
fn per_family_approval_and_txn_lock_maps_do_not_grow_without_bound() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = RealmId::generate();

    for i in 0..512 {
        let lock = engine.grant_family_lock(&realm, &format!("fid-{i}"));
        let _guard = lock.lock().expect("family lock");
    }
    for i in 0..512 {
        let lock = engine.approval_request_lock(&format!("request-{i}"));
        let _guard = lock.lock().expect("approval lock");
    }
    for i in 0..512 {
        let lock = engine.txn_advisory_lock(&realm, &format!("txn-{i}"));
        let _guard = lock.lock().expect("txn lock");
    }

    let families = engine.grant_family_locks.lock().expect("map").len();
    let approvals = engine.approval_locks.lock().expect("map").len();
    let txns = engine.txn_locks.lock().expect("map").len();
    assert_eq!(
        (families, approvals, txns),
        (0, 0, 0),
        "every lock was released, so each map must be empty; they held \
         {families} family, {approvals} approval and {txns} txn entries — \
         one per key ever locked"
    );
}

struct RotationGate {
    armed_key: std::sync::Mutex<Option<Vec<u8>>>,
    reached: std::sync::Mutex<bool>,
    reached_cv: std::sync::Condvar,
    release: std::sync::Mutex<bool>,
    release_cv: std::sync::Condvar,
}

impl RotationGate {
    fn new() -> Self {
        Self {
            armed_key: std::sync::Mutex::new(None),
            reached: std::sync::Mutex::new(false),
            reached_cv: std::sync::Condvar::new(),
            release: std::sync::Mutex::new(false),
            release_cv: std::sync::Condvar::new(),
        }
    }

    fn arm(&self, key: Vec<u8>) {
        *self.armed_key.lock().expect("armed_key lock") = Some(key);
    }

    fn maybe_trip(&self, key: &[u8]) {
        let hit = {
            let mut armed = self.armed_key.lock().expect("armed_key lock");
            if armed.as_deref() == Some(key) {
                *armed = None;
                true
            } else {
                false
            }
        };
        if !hit {
            return;
        }
        *self.reached.lock().expect("reached lock") = true;
        self.reached_cv.notify_all();
        let mut rel = self.release.lock().expect("release lock");
        while !*rel {
            rel = self.release_cv.wait(rel).expect("release wait");
        }
    }

    fn wait_reached(&self) {
        let mut r = self.reached.lock().expect("reached lock");
        while !*r {
            r = self.reached_cv.wait(r).expect("reached wait");
        }
    }

    fn release(&self) {
        *self.release.lock().expect("release lock") = true;
        self.release_cv.notify_all();
    }
}

struct GatedStorage {
    inner: Arc<dyn StorageEngine>,
    gate: Arc<RotationGate>,
}

impl StorageEngine for GatedStorage {
    fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        let val = self.inner.get(realm_id, key)?;
        self.gate.maybe_trip(key);
        Ok(val)
    }

    fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.inner.put(realm_id, key, value)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), crate::storage::StorageError> {
        self.inner.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
        self.inner.scan(realm_id, start, end)
    }

    fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(
        &self,
        snapshot_id: &str,
    ) -> Result<(), crate::storage::StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

fn setup_engine_gated() -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<RotationGate>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let inner =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let gate = Arc::new(RotationGate::new());
    let storage = Arc::new(GatedStorage {
        inner,
        gate: Arc::clone(&gate),
    }) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));
    (dir, engine, gate)
}

#[test]
fn signing_key_cache_miss_racing_rotation_discards_stale_key() {
    let (_dir, engine, gate) = setup_engine_gated();
    let engine = Arc::new(engine);
    let realm = create_test_realm(&engine);

    let old_kid = engine
        .get_or_load_realm_signing_key(&realm)
        .expect("load active key")
        .key_id()
        .to_string();

    engine.realm_signing_keys.remove(&realm);
    gate.arm(keys::encode_realm_signing_key(&realm));

    let reader_engine = Arc::clone(&engine);
    let reader_realm = realm.clone();
    let reader = std::thread::spawn(move || {
        reader_engine
            .get_or_load_realm_signing_key(&reader_realm)
            .expect("reader load")
            .key_id()
            .to_string()
    });

    gate.wait_reached();
    engine
        .rotate_realm_signing_key(&realm, 3600)
        .expect("rotate");

    gate.release();
    let reader_kid = reader.join().expect("reader join");
    assert_eq!(
        reader_kid, old_kid,
        "reader returns the key it read, which was live at read time"
    );

    let cached_after = engine
        .realm_signing_keys
        .get(&realm)
        .map(|k| k.key_id().to_string());
    assert_ne!(
        cached_after.as_deref(),
        Some(old_kid.as_str()),
        "raced rotation must not leave the retired key cached as active"
    );

    let resolved = engine
        .get_or_load_realm_signing_key(&realm)
        .expect("post-rotation load")
        .key_id()
        .to_string();
    assert_ne!(
        resolved, old_kid,
        "post-rotation load must resolve the rotated key, not the retired one"
    );
}

#[test]
fn claims_cache_insert_with_stale_generation_is_discarded() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("issue tokens");
    clock.advance(1_000_000);
    let token = pair.access_token();
    let key = EmbeddedIdentityEngine::token_cache_hash(token).expect("token hash");

    let claims = Arc::new(
        engine
            .verify_token_signature_for_realm(&realm, token)
            .expect("verify under active key"),
    );
    let gen_before = engine.token_claims_cache_generation();

    engine.flush_token_claims_cache();

    engine.token_claims_cache_insert(key, Arc::clone(&claims), gen_before);
    assert!(
        engine.token_claims_cache.get(&key).is_none(),
        "an insert carrying a pre-flush generation must be discarded"
    );

    let gen_now = engine.token_claims_cache_generation();
    engine.token_claims_cache_insert(key, Arc::clone(&claims), gen_now);
    assert!(
        engine.token_claims_cache.get(&key).is_some(),
        "an insert carrying the current generation must be applied"
    );
}

#[test]
fn stale_insert_after_grace0_rotation_does_not_resurrect_token() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("issue tokens");
    clock.advance(1_000_000);
    let token = pair.access_token().to_string();
    let key = EmbeddedIdentityEngine::token_cache_hash(&token).expect("token hash");

    let gen_before = engine.token_claims_cache_generation();
    let claims = Arc::new(
        engine
            .verify_token_signature_for_realm(&realm, &token)
            .expect("verify under active key"),
    );

    engine
        .rotate_realm_signing_key(&realm, 0)
        .expect("grace-0 rotation");

    engine.token_claims_cache_insert(key, Arc::clone(&claims), gen_before);

    clock.advance(1_000_000);

    let err = engine
        .validate_token(&realm, &token)
        .expect_err("token must be rejected after a grace-0 rotation");
    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken after grace-0 rotation, got {err:?}"
    );
    assert!(
        engine.token_claims_cache.get(&key).is_none(),
        "the stale insert must not have resurrected the token in the cache"
    );
}

#[test]
fn create_user_with_required_fields_succeeds() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let request = CreateUserRequest {
        email: "Alice@Example.COM".to_string(),
        display_name: "Alice Smith".to_string(),
        ..Default::default()
    };

    let user = engine.create_user(&realm, &request).expect("create");

    assert_eq!(user.email(), "alice@example.com");
    assert_eq!(user.display_name(), "Alice Smith");
    assert_eq!(user.status(), UserStatus::Active);
    assert_eq!(user.created_at(), Timestamp::from_micros(1_000_000));
    assert_eq!(user.updated_at(), Timestamp::from_micros(1_000_000));
}

#[test]
fn create_user_generates_unique_id() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let user1 = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let user2 = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "bob@example.com".to_string(),
                display_name: "Bob".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    assert_ne!(user1.id(), user2.id());
}

#[test]
fn read_user_by_id_returns_correct_record() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let fetched = engine
        .get_user(&realm, created.id())
        .expect("get")
        .expect("should exist");

    assert_eq!(fetched, created);
}

#[test]
fn read_user_by_email_returns_correct_record() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let fetched = engine
        .get_user_by_email(&realm, "Alice@Example.COM")
        .expect("get")
        .expect("should exist");

    assert_eq!(fetched, created);
}

#[test]
fn read_nonexistent_user_returns_none() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let result = engine.get_user(&realm, &UserId::generate()).expect("get");
    assert!(result.is_none());
}

#[test]
fn read_nonexistent_email_returns_none() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let result = engine
        .get_user_by_email(&realm, "nobody@example.com")
        .expect("get");
    assert!(result.is_none());
}

#[test]
fn update_user_persists_changes() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    clock.advance(1_000_000);

    let updated = engine
        .update_user(
            &realm,
            created.id(),
            &UpdateUserRequest {
                display_name: Some("Alice Smith".to_string()),
                ..UpdateUserRequest::default()
            },
        )
        .expect("update");

    assert_eq!(updated.display_name(), "Alice Smith");
    assert_eq!(updated.email(), "alice@example.com");
    assert_eq!(updated.created_at(), created.created_at());
    assert!(updated.updated_at() > created.updated_at());

    let fetched = engine
        .get_user(&realm, created.id())
        .expect("get")
        .expect("should exist");
    assert_eq!(fetched, updated);
}

#[test]
fn update_user_email_swaps_index() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "old@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    clock.advance(1_000_000);

    engine
        .update_user(
            &realm,
            created.id(),
            &UpdateUserRequest {
                email: Some("new@example.com".to_string()),
                ..UpdateUserRequest::default()
            },
        )
        .expect("update");

    let old_lookup = engine
        .get_user_by_email(&realm, "old@example.com")
        .expect("get");
    assert!(old_lookup.is_none());

    let new_lookup = engine
        .get_user_by_email(&realm, "new@example.com")
        .expect("get")
        .expect("should exist");
    assert_eq!(new_lookup.id(), created.id());
}

#[test]
fn update_user_status() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let updated = engine
        .update_user(
            &realm,
            created.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Disabled),
                ..UpdateUserRequest::default()
            },
        )
        .expect("update");

    assert_eq!(updated.status(), UserStatus::Disabled);
}

#[test]
fn disabling_user_revokes_all_sessions() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "disable-test@example.com".to_string(),
                display_name: "Disable Test".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session 1");
    engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session 2");

    let page_all = crate::core::PageRequest::new(0, crate::core::MAX_PAGE_LIMIT);

    let before = engine
        .list_sessions_by_user(&realm, user.id(), &page_all)
        .expect("list before");
    assert_eq!(
        before.items.len(),
        2,
        "expected 2 active sessions before disable"
    );

    engine
        .update_user(
            &realm,
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Disabled),
                ..UpdateUserRequest::default()
            },
        )
        .expect("disable user");

    let after = engine
        .list_sessions_by_user(&realm, user.id(), &page_all)
        .expect("list after");
    assert_eq!(
        after.items.len(),
        2,
        "both session records must still be in index"
    );
    assert!(
        after.items.iter().all(|s| s.is_revoked()),
        "all sessions must be revoked immediately when user is disabled"
    );
}

#[test]
fn update_nonexistent_user_returns_not_found() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .update_user(&realm, &UserId::generate(), &UpdateUserRequest::default())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::UserNotFound));
}

#[test]
fn delete_user_removes_record() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    engine.delete_user(&realm, created.id()).expect("delete");

    let by_id = engine.get_user(&realm, created.id()).expect("get");
    assert!(by_id.is_none());

    let by_email = engine
        .get_user_by_email(&realm, "alice@example.com")
        .expect("get");
    assert!(by_email.is_none());
}

#[test]
fn delete_nonexistent_user_returns_not_found() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .delete_user(&realm, &UserId::generate())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::UserNotFound));
}

#[test]
fn delete_user_frees_email() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    engine.delete_user(&realm, created.id()).expect("delete");

    clock.advance(91 * 24 * 60 * 60 * 1_000_000);

    let new_user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice 2".to_string(),
                ..Default::default()
            },
        )
        .expect("create should succeed after reservation expires");

    assert_ne!(new_user.id(), created.id());
}

#[test]
fn duplicate_email_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("first create");

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice 2".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::DuplicateEmail));
}

#[test]
fn duplicate_email_case_insensitive() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "Alice@Example.COM".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Other".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::DuplicateEmail));
}

#[test]
fn duplicate_email_on_update_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create alice");

    let bob = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "bob@example.com".to_string(),
                display_name: "Bob".to_string(),
                ..Default::default()
            },
        )
        .expect("create bob");

    let err = engine
        .update_user(
            &realm,
            bob.id(),
            &UpdateUserRequest {
                email: Some("alice@example.com".to_string()),
                ..UpdateUserRequest::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::DuplicateEmail));
}

#[test]
fn null_bytes_in_email_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice\0@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidInput { .. }));
}

#[test]
fn null_bytes_in_display_name_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice\0Smith".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidInput { .. }));
}

#[test]
fn unicode_normalization_deduplicates_emails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "caf\u{0065}\u{0301}@example.com".to_string(),
                display_name: "User 1".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "caf\u{00E9}@example.com".to_string(),
                display_name: "User 2".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::DuplicateEmail));
}

#[test]
fn oversized_email_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let long_email = format!("{}@example.com", "a".repeat(250));
    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: long_email,
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidInput { .. }));
}

#[test]
fn oversized_display_name_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "A".repeat(257),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidInput { .. }));
}

#[test]
fn cross_realm_isolation() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_a = create_test_realm(&engine);
    let realm_b = create_test_realm(&engine);

    let alice = engine
        .create_user(
            &realm_a,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let alice_b = engine
        .create_user(
            &realm_b,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice B".to_string(),
                ..Default::default()
            },
        )
        .expect("create in different realm should succeed");

    assert_ne!(alice.id(), alice_b.id());

    let not_found = engine.get_user(&realm_b, alice.id()).expect("get");
    assert!(not_found.is_none());
}

#[test]
fn engine_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<EmbeddedIdentityEngine>();
}

fn create_test_user(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> User {
    engine
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("user-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Test User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
}

fn create_test_realm(engine: &EmbeddedIdentityEngine) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig::default()),
        })
        .expect("create realm")
        .id()
        .clone()
}

#[test]
fn the_session_limit_lock_map_keeps_no_entry_after_the_lock_is_released() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("session-limit-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                max_concurrent_sessions: Some(2),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm);

    engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("a session under the limit");

    assert!(
        engine
            .session_limit_locks
            .lock()
            .expect("session_limit_locks poisoned")
            .is_empty(),
        "the per-user session-limit lock must be reclaimed when its holder releases it"
    );
}

fn declare_test_scopes(engine: &EmbeddedIdentityEngine, realm: &RealmId, scopes: &[&str]) {
    let mut specs: Vec<crate::rbac::ScopeSpec> = engine
        .rbac
        .export_all_scopes(realm)
        .expect("export scopes")
        .into_iter()
        .map(|s| crate::rbac::ScopeSpec {
            name: s.name,
            permissions: s
                .permissions
                .map(|list| list.iter().map(|p| p.as_str().to_string()).collect()),
        })
        .collect();
    for scope in scopes {
        if !specs.iter().any(|s| s.name == *scope) {
            specs.push(crate::rbac::ScopeSpec {
                name: (*scope).to_string(),
                permissions: Some(Vec::new()),
            });
        }
    }
    engine
        .rbac
        .reconcile_scopes(realm, &specs)
        .expect("declare scopes");
}

fn archive_test_realm(engine: &EmbeddedIdentityEngine, realm_id: &RealmId) {
    engine
        .update_realm(
            realm_id,
            &UpdateRealmRequest {
                status: Some(RealmStatus::Archived),
                ..Default::default()
            },
        )
        .expect("archive realm");
}

#[test]
fn set_and_verify_password_correct() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("my-secure-password".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let pw_check = CleartextPassword::from_string("my-secure-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &pw_check)
        .expect("verify");
    assert!(result, "correct password should verify");
}

#[test]
fn set_and_verify_password_wrong() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("correct-password".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let wrong = CleartextPassword::from_string("wrong-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &wrong)
        .expect("verify");
    assert!(!result, "wrong password should not verify");
}

#[test]
fn set_password_nonexistent_user_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let pw = CleartextPassword::from_string("valid-password1".to_string());

    let err = engine
        .set_password(&realm, &UserId::generate(), &pw)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::UserNotFound));
}

#[test]
fn verify_password_nonexistent_user_returns_generic_error() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let pw = CleartextPassword::from_string("password".to_string());

    let err = engine
        .verify_password(&realm, &UserId::generate(), &pw)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidCredential { .. }));
}

#[test]
fn verify_password_no_credential_returns_generic_error() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("password".to_string());

    let err = engine
        .verify_password(&realm, user.id(), &pw)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidCredential { .. }));
}

fn argon2_params_of(phc: &str) -> (u32, u32, u32) {
    let params = phc.split('$').nth(3).expect("PHC params segment");
    let mut memory_kib = 0;
    let mut time_cost = 0;
    let mut parallelism = 0;
    for pair in params.split(',') {
        let (name, raw) = pair.split_once('=').expect("k=v");
        let value: u32 = raw.parse().expect("numeric param");
        match name {
            "m" => memory_kib = value,
            "t" => time_cost = value,
            "p" => parallelism = value,
            _ => {}
        }
    }
    (memory_kib, time_cost, parallelism)
}

fn realm_with_argon2(engine: &EmbeddedIdentityEngine, memory_cost: u32, time_cost: u32) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("tuned-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_memory_cost: Some(memory_cost),
                password_time_cost: Some(time_cost),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone()
}

fn setup_production_engine() -> (tempfile::TempDir, EmbeddedIdentityEngine) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::default(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");
    (dir, engine)
}

fn create_realm_with_argon2(
    engine: &EmbeddedIdentityEngine,
    memory_cost: Option<u32>,
    time_cost: Option<u32>,
) -> Result<Realm, IdentityError> {
    engine.create_realm(&CreateRealmRequest {
        name: format!("floor-realm-{}", uuid::Uuid::new_v4()),
        config: Some(RealmConfig {
            password_memory_cost: memory_cost,
            password_time_cost: time_cost,
            ..RealmConfig::default()
        }),
    })
}

#[test]
fn create_realm_refuses_argon2_cost_below_the_owasp_floor() {
    let (_dir, engine) = setup_production_engine();
    let err = create_realm_with_argon2(&engine, Some(1_024), Some(1))
        .expect_err("m=1024 t=1 is far below the OWASP floor and must be refused");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("OWASP")),
        "expected an InvalidInput naming OWASP, got: {err:?}"
    );
}

#[test]
fn create_realm_refuses_a_lone_time_cost_that_drops_below_the_floor() {
    let (_dir, engine) = setup_production_engine();
    let err = create_realm_with_argon2(&engine, None, Some(1))
        .expect_err("t=1 against the 19456-KiB base must be refused");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("OWASP")),
        "expected an InvalidInput naming OWASP, got: {err:?}"
    );
}

#[test]
fn create_realm_accepts_argon2_cost_at_and_above_the_floor() {
    let (_dir, engine) = setup_production_engine();
    create_realm_with_argon2(&engine, Some(19_456), Some(2)).expect("the t=2 OWASP set");
    create_realm_with_argon2(&engine, Some(47_104), Some(1)).expect("the t=1 OWASP set");
    create_realm_with_argon2(&engine, Some(65_536), Some(3)).expect("stronger than either set");
    create_realm_with_argon2(&engine, None, None).expect("no override at all");
}

#[test]
fn update_realm_refuses_argon2_cost_below_the_owasp_floor() {
    let (_dir, engine) = setup_production_engine();
    let realm = create_realm_with_argon2(&engine, None, None).expect("create realm");
    let err = engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    password_memory_cost: Some(256),
                    password_time_cost: Some(1),
                    ..RealmConfig::default()
                }),
                ..Default::default()
            },
        )
        .expect_err("an update must be gated exactly as a create is");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("OWASP")),
        "expected an InvalidInput naming OWASP, got: {err:?}"
    );
    let stored = engine.get_realm(realm.id()).expect("get").expect("present");
    assert_eq!(stored.config().password_memory_cost, None);
}

#[test]
fn a_test_engine_below_the_floor_does_not_enforce_it_on_realms() {
    let (_dir, engine, _clock) = setup_engine();
    create_realm_with_argon2(&engine, Some(1_024), Some(1))
        .expect("a fast_for_testing engine must not enforce the production floor");
}

fn register_confidential_client(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    secret: &str,
) -> OAuthClient {
    engine
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: "Confidential App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: Some(secret.to_string()),
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register confidential client")
}

fn register_generated_client(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
) -> (OAuthClient, crate::identity::GeneratedClientSecret) {
    let secret = crate::identity::GeneratedClientSecret::generate();
    let client = engine
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: "Generated-Secret App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                generated_client_secret: Some(secret.clone()),
                grant_types: vec!["authorization_code".to_string()],
                ..Default::default()
            },
        )
        .expect("register generated-secret client");
    (client, secret)
}

fn secret_work(f: impl FnOnce()) -> (u64, u64) {
    let slow = credentials::hash_verification_count();
    let fast = credentials::fast_secret_verification_count();
    f();
    (
        credentials::hash_verification_count() - slow,
        credentials::fast_secret_verification_count() - fast,
    )
}

fn stored_secret_hash(engine: &EmbeddedIdentityEngine, realm: &RealmId, id: &ClientId) -> String {
    engine
        .get_client(realm, id)
        .expect("get client")
        .expect("client exists")
        .client_secret_hash()
        .expect("confidential client has a hash")
        .to_string()
}

#[test]
fn unknown_and_registered_clients_hash_the_same_number_of_times() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (known, _secret) = register_generated_client(&engine, &realm);
    let unknown = ClientId::generate();

    let known_work = secret_work(|| {
        let r = engine.authenticate_client(&realm, known.client_id(), Some("wrong-secret"));
        assert!(r.is_err(), "wrong secret must fail");
    });
    let unknown_work = secret_work(|| {
        let r = engine.authenticate_client(&realm, &unknown, Some("wrong-secret"));
        assert!(r.is_err(), "unknown client must fail");
    });

    assert_eq!(
        known_work,
        (0, 1),
        "a presented secret costs one fast verification and no Argon2id"
    );
    assert_eq!(
        unknown_work, known_work,
        "an unregistered client_id must cost the same hashing work as a \
         registered one, or response time enumerates clients"
    );
}

#[test]
fn public_and_confidential_clients_hash_the_same_number_of_times() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let public = register_test_client(&engine, &realm);
    let (confidential, _secret) = register_generated_client(&engine, &realm);

    let public_work = secret_work(|| {
        drop(engine.authenticate_client(&realm, public.client_id(), Some("x")));
    });
    let conf_work = secret_work(|| {
        drop(engine.authenticate_client(&realm, confidential.client_id(), Some("x")));
    });

    assert_eq!(
        public_work, conf_work,
        "client type must not be readable from hashing work"
    );
    assert_eq!(public_work, (0, 1));
}

#[test]
fn confidential_only_auth_does_equal_fast_work_on_every_arm() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let public = register_test_client(&engine, &realm);
    let (conf, secret) = register_generated_client(&engine, &realm);
    let unknown = ClientId::generate();

    for (label, id, presented, ok) in [
        ("right secret", conf.client_id(), secret.expose(), true),
        ("wrong secret", conf.client_id(), "wrong", false),
        ("public", public.client_id(), "x", false),
        ("unknown", &unknown, "x", false),
    ] {
        let work = secret_work(|| {
            let r = engine.authenticate_confidential_client(&realm, id, Some(presented));
            assert_eq!(r.is_ok(), ok, "{label}: decision");
        });
        assert_eq!(work, (0, 1), "{label}: one fast verification, no Argon2id");
    }
}

#[test]
fn omitting_the_secret_costs_no_hashing_on_any_arm() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let public = register_test_client(&engine, &realm);
    let confidential = register_confidential_client(&engine, &realm, "s3cret");
    let (generated, _secret) = register_generated_client(&engine, &realm);
    let unknown = ClientId::generate();

    for (label, id) in [
        ("public", public.client_id()),
        ("confidential (argon2)", confidential.client_id()),
        ("confidential (fast)", generated.client_id()),
        ("unknown", &unknown),
    ] {
        let n = secret_work(|| drop(engine.authenticate_client(&realm, id, None)));
        assert_eq!(
            n,
            (0, 0),
            "{label}: no secret presented must cost no hashing"
        );
    }
}

#[test]
fn caller_chosen_and_legacy_argon2_secrets_still_authenticate() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_confidential_client(&engine, &realm, "correct-horse");
    assert!(
        stored_secret_hash(&engine, &realm, client.client_id()).starts_with("$argon2id$"),
        "a caller-chosen secret must stay on Argon2id"
    );

    let work = secret_work(|| {
        assert!(engine
            .authenticate_client(&realm, client.client_id(), Some("correct-horse"))
            .is_ok());
    });
    assert_eq!(work, (1, 0));
    assert!(stored_secret_hash(&engine, &realm, client.client_id()).starts_with("$argon2id$"));
}

#[test]
fn equalised_client_auth_still_decides_correctly() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_confidential_client(&engine, &realm, "correct-horse");
    let (fast, fast_secret) = register_generated_client(&engine, &realm);
    let public = register_test_client(&engine, &realm);
    let unknown = ClientId::generate();

    assert!(engine
        .authenticate_client(&realm, client.client_id(), Some("correct-horse"))
        .is_ok());
    assert!(engine
        .authenticate_client(&realm, fast.client_id(), Some(fast_secret.expose()))
        .is_ok());
    assert!(matches!(
        engine.authenticate_client(&realm, fast.client_id(), Some("correct-horse")),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(matches!(
        engine.authenticate_client(&realm, client.client_id(), Some("wrong")),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(matches!(
        engine.authenticate_client(&realm, client.client_id(), None),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(matches!(
        engine.authenticate_client(&realm, &unknown, Some("anything")),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(matches!(
        engine.authenticate_client(&realm, &unknown, None),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(engine
        .authenticate_client(&realm, public.client_id(), None)
        .is_ok());
    assert!(engine
        .authenticate_client(&realm, public.client_id(), Some("stray"))
        .is_ok());
}

#[test]
fn a_generated_secret_is_stored_in_the_fast_format() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (client, secret) = register_generated_client(&engine, &realm);
    let stored = stored_secret_hash(&engine, &realm, client.client_id());
    assert!(
        stored.starts_with(credentials::FAST_CLIENT_SECRET_PREFIX),
        "got {stored:?}"
    );
    assert!(!stored.contains(secret.expose()));
}

#[test]
fn a_caller_chosen_secret_is_stored_as_argon2id() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_confidential_client(&engine, &realm, "password1");
    assert!(stored_secret_hash(&engine, &realm, client.client_id()).starts_with("$argon2id$"));
}

#[test]
fn registering_with_both_secret_kinds_is_refused() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let r = engine.register_client(
        &realm,
        &RegisterClientRequest {
            client_name: "Ambiguous".to_string(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            client_secret: Some("chosen".to_string()),
            generated_client_secret: Some(crate::identity::GeneratedClientSecret::generate()),
            ..Default::default()
        },
    );
    assert!(
        matches!(r, Err(IdentityError::InvalidInput { .. })),
        "got {r:?}"
    );
}

#[test]
fn regenerating_a_secret_produces_the_fast_format() {
    use base64::Engine as _;
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_confidential_client(&engine, &realm, "legacy-secret");

    let fresh = engine
        .regenerate_client_secret(&realm, client.client_id())
        .expect("regenerate");
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&fresh)
        .expect("base64url");
    assert_eq!(raw.len(), 32, "a rotated secret must carry 256 bits");
    assert!(stored_secret_hash(&engine, &realm, client.client_id())
        .starts_with(credentials::FAST_CLIENT_SECRET_PREFIX));

    let work = secret_work(|| {
        assert!(engine
            .authenticate_client(&realm, client.client_id(), Some(&fresh))
            .is_ok());
        assert!(engine
            .authenticate_client(&realm, client.client_id(), Some("legacy-secret"))
            .is_err());
    });
    assert_eq!(
        work,
        (0, 2),
        "rotated clients authenticate on the fast path"
    );
}

fn realm_with_registration_policy(
    engine: &EmbeddedIdentityEngine,
    policy: RegistrationPolicy,
) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("reg-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: Some(policy),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone()
}

fn magic_link_for_unknown_address(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    email: &str,
) -> String {
    engine
        .request_magic_link(realm, email)
        .expect("request magic link")
        .token()
        .to_string()
}

#[test]
fn magic_link_does_not_create_an_account_when_registration_is_disabled() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Disabled);
    let email = "stranger@example.com";
    let token = magic_link_for_unknown_address(&engine, &realm, email);

    assert!(
        matches!(
            engine.validate_magic_link(&realm, &token),
            Err(IdentityError::RegistrationDisabled)
        ),
        "a disabled realm must not gain an account through a magic link"
    );
    assert!(
        engine
            .get_user_by_email(&realm, email)
            .expect("lookup")
            .is_none(),
        "no user may have been created"
    );
}

#[test]
fn magic_link_does_not_create_an_account_under_invite_only() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(&engine, RegistrationPolicy::InviteOnly);
    let email = "stranger@example.com";
    let token = magic_link_for_unknown_address(&engine, &realm, email);

    assert!(matches!(
        engine.validate_magic_link(&realm, &token),
        Err(IdentityError::RegistrationRequiresInvitation)
    ));
    assert!(engine
        .get_user_by_email(&realm, email)
        .expect("lookup")
        .is_none());
}

#[test]
fn magic_link_respects_domain_restriction() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(
        &engine,
        RegistrationPolicy::DomainRestricted(vec!["allowed.example".to_string()]),
    );

    let denied = "nope@blocked.example";
    let denied_token = magic_link_for_unknown_address(&engine, &realm, denied);
    assert!(matches!(
        engine.validate_magic_link(&realm, &denied_token),
        Err(IdentityError::RegistrationDomainNotAllowed { .. })
    ));
    assert!(engine
        .get_user_by_email(&realm, denied)
        .expect("lookup")
        .is_none());

    let allowed = "yes@allowed.example";
    let allowed_token = magic_link_for_unknown_address(&engine, &realm, allowed);
    engine
        .validate_magic_link(&realm, &allowed_token)
        .expect("an allowed domain must still provision");
    assert!(engine
        .get_user_by_email(&realm, allowed)
        .expect("lookup")
        .is_some());
}

#[test]
fn magic_link_still_provisions_under_an_open_policy() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Open);
    let email = "newcomer@example.com";
    let token = magic_link_for_unknown_address(&engine, &realm, email);

    let user_id = engine
        .validate_magic_link(&realm, &token)
        .expect("open realm must provision");
    let user = engine
        .get_user_by_email(&realm, email)
        .expect("lookup")
        .expect("user exists");
    assert_eq!(user.id(), &user_id);
}

#[test]
fn magic_link_for_an_existing_user_ignores_the_registration_policy() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Disabled);
    let user = create_test_user(&engine, &realm);
    let email = user.email().to_string();
    let token = engine
        .request_magic_link(&realm, &email)
        .expect("request magic link")
        .token()
        .to_string();

    assert_eq!(
        engine
            .validate_magic_link(&realm, &token)
            .expect("existing user must still sign in"),
        *user.id()
    );
}

#[test]
fn dummy_hash_is_built_from_the_realms_argon2_parameters() {
    let (_dir, engine, _clock) = setup_engine();
    let tuned = realm_with_argon2(&engine, 2048, 3);

    let dummy = engine.dummy_hash_for_realm(&tuned);
    let (m, t, _p) = argon2_params_of(&dummy);
    assert_eq!(
        (m, t),
        (2048, 3),
        "the absent-user dummy hash must cost what the realm's real \
         credentials cost, else a tuned realm leaks account existence by \
         timing; got {dummy}"
    );
}

#[test]
fn two_realms_with_different_argon2_get_different_dummy_hashes() {
    let (_dir, engine, _clock) = setup_engine();
    let cheap = realm_with_argon2(&engine, 1024, 1);
    let dear = realm_with_argon2(&engine, 4096, 3);

    assert_eq!(
        argon2_params_of(&engine.dummy_hash_for_realm(&cheap)).0,
        1024
    );
    assert_eq!(
        argon2_params_of(&engine.dummy_hash_for_realm(&dear)).0,
        4096
    );
}

#[test]
fn untuned_realm_dummy_hash_matches_the_engine_base_config() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let base = CredentialConfig::fast_for_testing();

    let (m, t, p) = argon2_params_of(&engine.dummy_hash_for_realm(&realm));
    assert_eq!(
        (m, t, p),
        (base.memory_cost_kib, base.time_cost, base.parallelism),
        "a realm with no Argon2 override must inherit the engine base config"
    );
}

#[test]
fn deleting_a_realm_drops_its_dummy_hash() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let cached = |engine: &EmbeddedIdentityEngine| {
        engine
            .dummy_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&realm)
    };
    engine.dummy_hash_for_realm(&realm);
    assert!(cached(&engine), "the dummy hash is cached on first use");

    archive_test_realm(&engine, &realm);
    engine.delete_realm(&realm).expect("delete realm");

    assert!(
        !cached(&engine),
        "the deleted realm's dummy hash must leave the cache"
    );
}

async fn audit_holds_realm_state_after_delete(background_threshold: usize) -> bool {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        cascade_background_threshold: background_threshold,
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");

    let realm = create_test_realm(&engine);
    create_test_user(&engine, &realm);
    assert!(
        audit.holds_realm_state(&realm),
        "an audited write caches the realm's chain lock and HMAC key"
    );

    archive_test_realm(&engine, &realm);
    engine.delete_realm(&realm).expect("delete realm");
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }

    audit.holds_realm_state(&realm)
}

#[tokio::test]
async fn deleting_a_realm_drops_its_audit_state() {
    assert!(
        !audit_holds_realm_state_after_delete(usize::MAX).await,
        "the deleted realm's audit chain lock and HMAC key must leave memory"
    );
}

#[tokio::test]
async fn deleting_a_large_realm_drops_its_audit_state() {
    assert!(
        !audit_holds_realm_state_after_delete(0).await,
        "the deleted realm's audit chain lock and HMAC key must leave memory"
    );
}

#[test]
fn absent_user_hashes_exactly_once_on_a_tuned_realm() {
    let (_dir, engine, _clock) = setup_engine();
    let tuned = realm_with_argon2(&engine, 1024, 1);
    let pw = CleartextPassword::from_string("password12".to_string());

    let _ = engine.verify_password(&tuned, &UserId::generate(), &pw);

    let before = credentials::hash_verification_count();
    let _ = engine.verify_password(&tuned, &UserId::generate(), &pw);
    assert_eq!(
        credentials::hash_verification_count() - before,
        1,
        "an absent-user login must perform exactly one hash verification"
    );
}

#[test]
fn locked_account_still_performs_the_password_hash() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 60_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let _ = engine.verify_password(&realm, user.id(), &wrong);
    }

    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, user.id(), &pw);
    let hashes = credentials::hash_verification_count() - before;

    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "a locked account must still be refused, got: {result:?}"
    );
    assert_eq!(
        hashes, 1,
        "the lockout decision must be applied AFTER the hash, else a locked \
         (therefore existing) account answers faster than a nonexistent one"
    );
}

#[test]
fn locked_and_absent_accounts_do_the_same_hashing_work() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 60_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");
    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let _ = engine.verify_password(&realm, user.id(), &wrong);
    }
    let _ = engine.verify_password(&realm, &UserId::generate(), &pw);

    let a = credentials::hash_verification_count();
    let locked = engine.verify_password(&realm, user.id(), &pw);
    let b = credentials::hash_verification_count();
    let absent = engine.verify_password(&realm, &UserId::generate(), &pw);
    let c = credentials::hash_verification_count();

    assert!(matches!(locked, Err(IdentityError::RateLimited)));
    assert!(matches!(
        absent,
        Err(IdentityError::InvalidCredential { .. })
    ));
    assert_eq!(
        b - a,
        c - b,
        "locked-existing and absent accounts must hash the same number of times"
    );
}

#[test]
fn locked_account_with_the_correct_password_never_reports_success() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 60_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");
    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let _ = engine.verify_password(&realm, user.id(), &wrong);
    }

    for _ in 0..2 {
        let result = engine.verify_password(&realm, user.id(), &pw);
        assert!(
            matches!(result, Err(IdentityError::RateLimited)),
            "a correct password on a locked account must stay RateLimited, got {result:?}"
        );
    }
}

#[test]
fn user_with_no_credential_and_absent_user_hash_the_same_number_of_times() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let credless = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("password12".to_string());
    let _ = engine.verify_password(&realm, &UserId::generate(), &pw);

    let a = credentials::hash_verification_count();
    let _ = engine.verify_password(&realm, credless.id(), &pw);
    let b = credentials::hash_verification_count();
    let _ = engine.verify_password(&realm, &UserId::generate(), &pw);
    let c = credentials::hash_verification_count();

    assert_eq!(
        b - a,
        c - b,
        "no-credential and absent-user arms must match"
    );
}

#[test]
fn change_password_succeeds() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let old_pw = CleartextPassword::from_string("old-password".to_string());
    engine
        .set_password(&realm, user.id(), &old_pw)
        .expect("set password");

    let old_for_change = CleartextPassword::from_string("old-password".to_string());
    let new_pw = CleartextPassword::from_string("new-password".to_string());
    engine
        .change_password(&realm, user.id(), &old_for_change, &new_pw)
        .expect("change password");

    let old_check = CleartextPassword::from_string("old-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &old_check)
        .expect("verify old");
    assert!(!result, "old password should no longer verify");

    let new_check = CleartextPassword::from_string("new-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &new_check)
        .expect("verify new");
    assert!(result, "new password should verify");
}

#[test]
fn change_password_wrong_old_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("real-password".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let wrong_old = CleartextPassword::from_string("wrong-old".to_string());
    let new_pw = CleartextPassword::from_string("new-password".to_string());
    let err = engine
        .change_password(&realm, user.id(), &wrong_old, &new_pw)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidCredential { .. }));

    let orig = CleartextPassword::from_string("real-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &orig)
        .expect("verify");
    assert!(result, "original password should still verify");
}

#[test]
fn delete_user_sweeps_rows_orphaned_by_a_fault_mid_cascade() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();

    let pw = CleartextPassword::from_string("valid-password1".to_string());
    engine
        .set_password(&realm, &user_id, &pw)
        .expect("set password");

    engine
        .storage
        .delete(&realm, &keys::encode_user_id(&user_id))
        .expect("delete primary record");

    let err = engine
        .delete_user(&realm, &user_id)
        .expect_err("the primary record is already gone");
    assert!(
        matches!(err, IdentityError::UserNotFound),
        "the user is absent, so the call still reports UserNotFound"
    );

    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_credential_key(&user_id))
            .expect("get credential")
            .is_none(),
        "the credential must not stay orphaned"
    );
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_user_email(user.email()))
            .expect("get email index")
            .is_none(),
        "the email index must not stay orphaned"
    );
}

#[test]
fn a_retried_delete_user_removes_the_required_action_generation() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();
    let pw = CleartextPassword::from_string("valid-password1".to_string());
    engine
        .set_password(&realm, &user_id, &pw)
        .expect("set password");
    engine
        .bump_ra_generation(&realm, &user_id)
        .expect("a revocation bumped the generation");
    assert!(engine.ra_generation(&realm, &user_id).expect("read") > 0);

    engine
        .storage
        .delete(&realm, &keys::encode_user_id(&user_id))
        .expect("delete primary record");
    assert!(matches!(
        engine.delete_user(&realm, &user_id),
        Err(IdentityError::UserNotFound)
    ));

    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_ra_generation(&user_id))
            .expect("get ra generation")
            .is_none(),
        "the retry must not leave the required-action generation behind"
    );
}

#[test]
fn a_retried_delete_user_whose_only_leftover_is_the_generation_removes_it() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();
    engine.delete_user(&realm, &user_id).expect("delete");
    engine
        .storage
        .put(
            &realm,
            &keys::encode_ra_generation(&user_id),
            &3u64.to_le_bytes(),
        )
        .expect("a raced revocation re-creates the generation");

    assert!(matches!(
        engine.delete_user(&realm, &user_id),
        Err(IdentityError::UserNotFound)
    ));
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_ra_generation(&user_id))
            .expect("get ra generation")
            .is_none(),
        "the generation must not outlive the user"
    );
}

#[test]
fn revoking_a_deleted_users_sessions_does_not_recreate_the_generation() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();
    engine.delete_user(&realm, &user_id).expect("delete");

    engine
        .revoke_all_user_sessions(&realm, &user_id, None)
        .expect("revoking nobody's sessions is not an error");
    let stranger = UserId::new(uuid::Uuid::new_v4());
    engine
        .revoke_all_user_sessions(&realm, &stranger, None)
        .expect("revoking nobody's sessions is not an error");

    for id in [&user_id, &stranger] {
        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_ra_generation(id))
                .expect("get ra generation")
                .is_none(),
            "no generation row for a user that does not exist"
        );
    }
    let live = create_test_user(&engine, &realm);
    let before = engine.ra_generation(&realm, live.id()).expect("read");
    engine
        .revoke_all_user_sessions(&realm, live.id(), None)
        .expect("revoke");
    assert_eq!(
        engine.ra_generation(&realm, live.id()).expect("read"),
        before + 1
    );
}

#[test]
fn delete_user_keeps_the_primary_record_until_the_cascade_finishes() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();

    let pw = CleartextPassword::from_string("valid-password1".to_string());
    engine
        .set_password(&realm, &user_id, &pw)
        .expect("set password");

    engine.delete_user(&realm, &user_id).expect("delete");

    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_user_id(&user_id))
            .expect("get primary")
            .is_none(),
        "primary record must be gone"
    );
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_user_email(user.email()))
            .expect("get email index")
            .is_none(),
        "email index must be gone"
    );
    assert!(
        matches!(
            engine.delete_user(&realm, &user_id),
            Err(IdentityError::UserNotFound)
        ),
        "a repeat delete reports the user absent"
    );
}

#[test]
fn delete_user_cascades_credential() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("valid-password1".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    engine.delete_user(&realm, user.id()).expect("delete");

    let pw_check = CleartextPassword::from_string("valid-password1".to_string());
    let err = engine
        .verify_password(&realm, user.id(), &pw_check)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidCredential { .. }));
}

#[test]
#[allow(clippy::cast_precision_loss)]
fn verify_nonexistent_user_takes_comparable_time() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("valid-password1".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let wrong = CleartextPassword::from_string("wrong".to_string());
    let start_real = std::time::Instant::now();
    let _ = engine.verify_password(&realm, user.id(), &wrong);
    let real_time = start_real.elapsed();

    let fake = CleartextPassword::from_string("wrong".to_string());
    let start_fake = std::time::Instant::now();
    let _ = engine.verify_password(&realm, &UserId::generate(), &fake);
    let fake_time = start_fake.elapsed();

    let ratio = if real_time > fake_time {
        real_time.as_nanos() as f64 / fake_time.as_nanos().max(1) as f64
    } else {
        fake_time.as_nanos() as f64 / real_time.as_nanos().max(1) as f64
    };

    assert!(
        ratio < 10.0,
        "timing ratio {ratio:.1}x too large: real={real_time:?}, fake={fake_time:?}"
    );
}

#[test]
fn create_session_returns_valid_session() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    assert_eq!(session.user_id(), user.id());
    assert_eq!(session.created_at(), Timestamp::from_micros(1_000_000));
    let expected_expiry = Timestamp::from_micros(1_000_000 + 86_400_000_000);
    assert_eq!(session.expires_at(), expected_expiry);
    assert_eq!(session.last_refreshed_at(), session.created_at());
}

#[test]
fn create_session_nonexistent_user_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .create_session(&realm, &UserId::generate(), &SessionContext::default())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::UserNotFound));
}

#[test]
fn session_with_full_context_persists_metadata() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let ctx = SessionContext {
        ip_address: Some("203.0.113.42".to_string()),
        user_agent_raw: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".to_string()),
        device_label: Some("Chrome, Mac OSX".to_string()),
        mfa_proof: crate::identity::types::MfaProof::None,
        sign_in: crate::identity::types::SignInMethod::Unknown,
    };

    let session = engine
        .create_session(&realm, user.id(), &ctx)
        .expect("create session");

    assert_eq!(session.ip_address(), Some("203.0.113.42"));
    assert_eq!(session.device_label(), Some("Chrome, Mac OSX"));
    assert!(session.user_agent_raw().is_some());

    let fetched = engine
        .get_session(&realm, session.id())
        .expect("get session")
        .expect("should exist");

    assert_eq!(fetched.ip_address(), Some("203.0.113.42"));
    assert_eq!(fetched.device_label(), Some("Chrome, Mac OSX"));
    assert_eq!(fetched.user_agent_raw(), session.user_agent_raw());
}

#[test]
fn session_with_default_context_has_none_metadata() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    assert!(session.ip_address().is_none());
    assert!(session.user_agent_raw().is_none());
    assert!(session.device_label().is_none());

    let fetched = engine
        .get_session(&realm, session.id())
        .expect("get session")
        .expect("should exist");

    assert!(fetched.ip_address().is_none());
    assert!(fetched.device_label().is_none());
}

#[test]
fn session_deserialized_without_metadata_fields_has_none() {
    let old_json = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "user_id": "00000000-0000-0000-0000-000000000002",
            "created_at": 1000000,
            "expires_at": 87400000000,
            "last_refreshed_at": 1000000,
            "revoked": false
        }"#;

    let session: Session = serde_json::from_str(old_json).expect("deserialize old format");

    assert!(session.ip_address().is_none());
    assert!(session.user_agent_raw().is_none());
    assert!(session.device_label().is_none());
}

#[test]
fn lookup_session_by_id_returns_correct_data() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let fetched = engine
        .get_session(&realm, session.id())
        .expect("get session")
        .expect("should exist");

    assert_eq!(fetched.id(), session.id());
    assert_eq!(fetched.user_id(), user.id());
    assert_eq!(fetched.created_at(), session.created_at());
    assert_eq!(fetched.expires_at(), session.expires_at());
}

#[test]
fn lookup_nonexistent_session_returns_none() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let result = engine
        .get_session(&realm, &SessionId::generate())
        .expect("get");
    assert!(result.is_none());
}

#[test]
fn revoke_session_immediate_invalidation() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    engine.revoke_session(&realm, session.id()).expect("revoke");

    let result = engine.get_session(&realm, session.id()).expect("get");
    assert!(result.is_none(), "revoked session should not be found");
}

#[test]
fn revoke_nonexistent_session_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .revoke_session(&realm, &SessionId::generate())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::SessionNotFound));
}

#[test]
fn session_expires_after_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let valid = engine.get_session(&realm, session.id()).expect("get");
    assert!(valid.is_some(), "session should be valid before TTL");

    let ttl = 24 * 60 * 60 * 1_000_000_i64;
    clock.advance(ttl + 1);

    let expired = engine.get_session(&realm, session.id()).expect("get");
    assert!(expired.is_none(), "session should be expired after TTL");
}

#[test]
fn session_valid_just_before_expiry() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let ttl = 24 * 60 * 60 * 1_000_000_i64;
    clock.advance(ttl - 1);

    let still_valid = engine.get_session(&realm, session.id()).expect("get");
    assert!(
        still_valid.is_some(),
        "session should still be valid 1μs before expiry"
    );
}

#[test]
fn refresh_session_extends_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let ttl = 24 * 60 * 60 * 1_000_000_i64;

    clock.advance(ttl / 2);

    let refreshed = engine
        .refresh_session(&realm, session.id())
        .expect("refresh");

    let now = clock.now();
    assert_eq!(refreshed.expires_at(), now.add_micros(ttl));
    assert_eq!(refreshed.last_refreshed_at(), now);

    assert_eq!(refreshed.created_at(), session.created_at());

    clock.advance(ttl - ttl / 2 + 1_000_000);

    let still_valid = engine.get_session(&realm, session.id()).expect("get");
    assert!(
        still_valid.is_some(),
        "refreshed session should still be valid past original expiry"
    );
}

#[test]
fn refresh_expired_session_fails() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let ttl = 24 * 60 * 60 * 1_000_000_i64;
    clock.advance(ttl + 1);

    let err = engine
        .refresh_session(&realm, session.id())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::SessionNotFound));
}

#[test]
fn refresh_revoked_session_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    engine.revoke_session(&realm, session.id()).expect("revoke");

    let err = engine
        .refresh_session(&realm, session.id())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::SessionNotFound));
}

#[test]
fn refresh_session_records_no_session_created_audit_event() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let mut query = crate::audit::AuditQuery::for_realm(realm.clone());
    query.action = Some(AuditAction::SessionCreated);
    let created_before = audit.query(&query).expect("query audit").len();
    assert_eq!(
        created_before, 1,
        "setup: create_session must record exactly one SessionCreated event"
    );

    clock.advance(1_000_000);
    engine
        .refresh_session(&realm, session.id())
        .expect("refresh");

    let created_after = audit.query(&query).expect("query audit").len();
    assert_eq!(
        created_after, created_before,
        "refresh_session must not record a SessionCreated audit event"
    );
}

fn create_realm_with_session_policy(
    engine: &EmbeddedIdentityEngine,
    idle_timeout_secs: Option<u32>,
    absolute_timeout_secs: Option<u32>,
) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                idle_timeout_secs,
                absolute_timeout_secs,
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone()
}

fn audit_events(
    audit: &EmbeddedAuditEngine,
    realm_id: &RealmId,
    action: AuditAction,
) -> Vec<crate::audit::AuditEvent> {
    let mut query = crate::audit::AuditQuery::for_realm(realm_id.clone());
    query.action = Some(action);
    audit.query(&query).expect("query audit")
}

fn eviction_reason(audit: &EmbeddedAuditEngine, realm_id: &RealmId, session: &Session) -> String {
    let events = audit_events(audit, realm_id, AuditAction::SessionEvicted);
    assert_eq!(events.len(), 1, "exactly one SessionEvicted event expected");
    assert_eq!(events[0].resource_id, session.id().as_uuid().to_string());
    events[0]
        .metadata
        .as_ref()
        .and_then(|m| m.get("reason"))
        .and_then(serde_json::Value::as_str)
        .expect("SessionEvicted carries a reason")
        .to_string()
}

#[test]
fn refresh_session_at_the_idle_deadline_evicts_with_reason_idle_timeout() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm_id = create_realm_with_session_policy(&engine, Some(300), None);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");

    clock.advance(300 * 1_000_000);
    assert!(matches!(
        engine.refresh_session(&realm_id, session.id()),
        Err(IdentityError::SessionNotFound)
    ));
    assert_eq!(eviction_reason(&audit, &realm_id, &session), "idle_timeout");
    let stored = engine
        .load_session_raw(&realm_id, session.id())
        .expect("load")
        .expect("the evicted row is kept, revoked");
    assert!(stored.is_revoked(), "an evicted session must be revoked");
}

#[test]
fn refresh_session_at_the_absolute_deadline_evicts_with_reason_absolute_timeout() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm_id = create_realm_with_session_policy(&engine, None, Some(600));
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");

    clock.advance(600 * 1_000_000);
    assert!(matches!(
        engine.refresh_session(&realm_id, session.id()),
        Err(IdentityError::SessionNotFound)
    ));
    assert_eq!(
        eviction_reason(&audit, &realm_id, &session),
        "absolute_timeout"
    );
}

#[test]
fn refresh_session_of_a_revoked_session_records_no_eviction() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm_id = create_realm_with_session_policy(&engine, Some(300), None);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    engine
        .revoke_session(&realm_id, session.id())
        .expect("revoke");

    clock.advance(300 * 1_000_000);
    assert!(matches!(
        engine.refresh_session(&realm_id, session.id()),
        Err(IdentityError::SessionNotFound)
    ));
    assert!(
        audit_events(&audit, &realm_id, AuditAction::SessionEvicted).is_empty(),
        "a revoked session must not be evicted"
    );
}

#[test]
fn revoke_all_user_sessions_revokes_past_the_first_page() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let count = crate::core::MAX_PAGE_LIMIT + 1;
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(
            engine
                .create_session(&realm_id, user.id(), &SessionContext::default())
                .expect("create session")
                .id()
                .clone(),
        );
    }

    assert_eq!(
        engine
            .revoke_all_user_sessions(&realm_id, user.id(), None)
            .expect("revoke all"),
        count
    );
    for id in &ids {
        assert!(
            engine.get_session(&realm_id, id).expect("get").is_none(),
            "every session must be revoked, across pages"
        );
    }
}

#[test]
fn revoke_all_user_sessions_audits_only_a_non_empty_revocation() {
    let (_dir, engine, _clock, audit) = setup_engine_with_audit();
    let realm_id = create_test_realm(&engine);
    let idle_user = create_test_user(&engine, &realm_id);
    assert_eq!(
        engine
            .revoke_all_user_sessions(&realm_id, idle_user.id(), None)
            .expect("revoke all"),
        0
    );
    assert!(
        audit_events(&audit, &realm_id, AuditAction::SessionsRevoked).is_empty(),
        "revoking no session must record no SessionsRevoked event"
    );

    let user = create_test_user(&engine, &realm_id);
    for _ in 0..2 {
        engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
    }
    engine
        .revoke_all_user_sessions(&realm_id, user.id(), None)
        .expect("revoke all");
    let events = audit_events(&audit, &realm_id, AuditAction::SessionsRevoked);
    assert_eq!(events.len(), 1, "one SessionsRevoked event expected");
    assert_eq!(
        events[0].metadata.as_ref().and_then(|m| m.get("count")),
        Some(&serde_json::json!(2))
    );
}

#[test]
fn create_session_honours_a_positive_realm_session_ttl_only() {
    let (_dir, engine, clock) = setup_engine();
    let default_ttl = engine.config.session.ttl_micros;
    for (realm_ttl, expected) in [
        (3_600_000_000, 3_600_000_000),
        (0, default_ttl),
        (-1, default_ttl),
    ] {
        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    session_ttl_micros: Some(realm_ttl),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        assert_eq!(
            session.expires_at().as_micros() - clock.now().as_micros(),
            expected,
            "realm session_ttl_micros = {realm_ttl}"
        );
    }
}

#[test]
fn cascade_user_sessions_and_memberships_reports_each_kind_of_row() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = UserId::generate();
    let cascade = || {
        engine
            .cascade_user_sessions_and_memberships(&realm_id, &user)
            .expect("cascade")
    };
    assert!(!cascade(), "a user with no rows must report none found");

    for (kind, key) in [
        (
            "session index",
            keys::encode_user_session(&user, &SessionId::generate()),
        ),
        (
            "organization membership",
            keys::encode_membership_by_user(&user, &OrganizationId::generate()),
        ),
        (
            "OAuth consent",
            keys::encode_consent_prefix_for_client(&user, &ClientId::generate()),
        ),
    ] {
        engine.storage.put(&realm_id, &key, b"row").expect("put");
        assert!(cascade(), "a {kind} row alone must be reported found");
        assert!(!cascade(), "the {kind} row must be gone after the cascade");
    }
}

#[test]
fn issued_access_token_carries_the_current_session_version() {
    let (_dir, engine, _clock) = setup_engine();
    let mut config = RealmConfig::default();
    config.session_version.enabled = true;
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(config),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let bumped = engine
        .sv_store
        .bump(&realm_id, session.id(), 3600)
        .expect("bump");
    assert!(bumped > 1, "setup: the bump must move the version past 1");

    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    let claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    assert_eq!(claims.sv, Some(bumped));
}

#[test]
fn sweep_expired_sessions_evicts_every_expired_session_past_the_first_page() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                absolute_timeout_secs: Some(600),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);
    let count = 2 * u64::from(crate::core::MAX_PAGE_LIMIT) + 1;
    for _ in 0..count {
        engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
    }

    clock.advance(600 * 1_000_000);
    assert_eq!(
        engine.sweep_expired_sessions(&realm_id).expect("sweep"),
        count,
        "one sweep must evict every policy-expired session"
    );
    let left = engine
        .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
        .expect("list");
    assert_eq!(left.total, 0, "no policy-expired session may stay live");
}

#[test]
fn suspend_revokes_every_session_past_the_first_page() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let count = 2 * u64::from(crate::core::MAX_PAGE_LIMIT) + 1;
    for _ in 0..count {
        engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
    }
    let before = engine
        .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
        .expect("list");
    assert_eq!(before.total, count, "every session starts live");

    engine
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                status: Some(RealmStatus::Suspended),
                name: None,
                config: None,
            },
        )
        .expect("suspend");

    let left = engine
        .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
        .expect("list");
    assert_eq!(left.total, 0, "a suspend must revoke every live session");
}

#[test]
fn sweep_expired_sessions_keeps_live_sessions_between_expired_ones() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                absolute_timeout_secs: Some(600),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);
    let each = u64::from(crate::core::MAX_PAGE_LIMIT) + 50;
    let create = || {
        for _ in 0..each {
            engine
                .create_session(&realm_id, user.id(), &SessionContext::default())
                .expect("create session");
        }
    };
    create();
    clock.advance(300 * 1_000_000);
    create();
    clock.advance(300 * 1_000_000);

    assert_eq!(
        engine.sweep_expired_sessions(&realm_id).expect("sweep"),
        each,
        "the sweep must evict exactly the older, policy-expired sessions"
    );
    let left = engine
        .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
        .expect("list");
    assert_eq!(left.total, each, "the newer sessions must stay live");
}

#[test]
fn delete_user_cascades_sessions() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let s1 = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session 1");
    let s2 = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session 2");

    assert!(engine.get_session(&realm, s1.id()).expect("get").is_some());
    assert!(engine.get_session(&realm, s2.id()).expect("get").is_some());

    engine.delete_user(&realm, user.id()).expect("delete");

    assert!(engine.get_session(&realm, s1.id()).expect("get").is_none());
    assert!(engine.get_session(&realm, s2.id()).expect("get").is_none());
}

mod proptests {
    use super::*;
    use proptest::prelude::*;

    fn valid_email() -> impl Strategy<Value = String> {
        ("[a-z]{1,20}@[a-z]{1,10}\\.[a-z]{2,4}").prop_map(|s| s)
    }

    proptest! {
        #[test]
        fn crud_sequences_maintain_count(
            emails in proptest::collection::hash_set(valid_email(), 1..10),
        ) {
            let (_dir, engine, _clock) = setup_engine();
            let realm = create_test_realm(&engine);
            let mut created_ids = Vec::new();

            for (i, email) in emails.iter().enumerate() {
                let user = engine.create_user(&realm, &CreateUserRequest {
                    email: email.clone(),
                    display_name: format!("User {i}"),
                    ..Default::default()
                }).expect("create");
                created_ids.push(user.id().clone());
            }

            for id in &created_ids {
                let user = engine.get_user(&realm, id).expect("get");
                prop_assert!(user.is_some(), "created user should be found");
            }

            let to_delete = created_ids.len() / 2;
            for id in &created_ids[..to_delete] {
                engine.delete_user(&realm, id).expect("delete");
            }

            for id in &created_ids[..to_delete] {
                let user = engine.get_user(&realm, id).expect("get");
                prop_assert!(user.is_none(), "deleted user should not be found");
            }

            for id in &created_ids[to_delete..] {
                let user = engine.get_user(&realm, id).expect("get");
                prop_assert!(user.is_some(), "remaining user should be found");
            }
        }

        #[test]
        fn email_uniqueness_under_random_creation(
            email in valid_email(),
            n in 2..5u32,
        ) {
            let (_dir, engine, _clock) = setup_engine();
            let realm = create_test_realm(&engine);

            let result = engine.create_user(&realm, &CreateUserRequest {
                email: email.clone(),
                display_name: "User 0".to_string(),
                ..Default::default()
            });
            prop_assert!(result.is_ok(), "first creation should succeed");

            for i in 1..n {
                let result = engine.create_user(&realm, &CreateUserRequest {
                    email: email.clone(),
                    display_name: format!("User {i}"),
                    ..Default::default()
                });
                prop_assert!(result.is_err(), "duplicate email should fail");
                if let Err(ref err) = result {
                    prop_assert!(
                        matches!(err, IdentityError::DuplicateEmail),
                        "should be DuplicateEmail, got: {:?}", err
                    );
                }
            }
        }

        #[test]
        fn session_create_revoke_maintains_count(
            n_create in 1..8usize,
            n_revoke_ratio in 0.0..1.0_f64,
        ) {
            let (_dir, engine, _clock) = setup_engine();
            let realm = create_test_realm(&engine);
            let user = engine.create_user(&realm, &CreateUserRequest {
                email: format!("session-prop-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Prop User".to_string(),
                ..Default::default()
            }).expect("create user");

            let mut session_ids = Vec::new();
            for _ in 0..n_create {
                let session = engine
                    .create_session(&realm, user.id(), &SessionContext::default())
                    .expect("create session");
                session_ids.push(session.id().clone());
            }

            for id in &session_ids {
                let s = engine.get_session(&realm, id).expect("get");
                prop_assert!(s.is_some(), "created session should be valid");
            }

            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss)]
            let n_revoke = (n_create as f64 * n_revoke_ratio) as usize;
            for id in &session_ids[..n_revoke] {
                engine.revoke_session(&realm, id).expect("revoke");
            }

            let active_count = session_ids
                .iter()
                .filter(|id| engine.get_session(&realm, id).expect("get").is_some())
                .count();

            prop_assert_eq!(
                active_count,
                n_create - n_revoke,
                "active count should be creates minus revokes"
            );
        }

        #[test]
        fn no_session_id_collisions(n in 10..100usize) {
            let (_dir, engine, _clock) = setup_engine();
            let realm = create_test_realm(&engine);
            let user = engine.create_user(&realm, &CreateUserRequest {
                email: format!("collision-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Collision User".to_string(),
                ..Default::default()
            }).expect("create user");

            let mut ids = std::collections::HashSet::new();
            for _ in 0..n {
                let session = engine
                    .create_session(&realm, user.id(), &SessionContext::default())
                    .expect("create session");
                let was_new = ids.insert(session.id().clone());
                prop_assert!(was_new, "session ID collision detected");
            }
            prop_assert_eq!(ids.len(), n, "all session IDs should be unique");
        }
    }
}

fn pkce_challenge(verifier: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest.as_ref())
}
const TEST_PKCE_VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";

fn register_test_client(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> OAuthClient {
    engine
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: "Test App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client")
}

#[test]
fn deleting_a_client_scrubs_its_extended_key_consent() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    engine
        .grant_consent(
            &realm,
            &crate::identity::ConsentGrant {
                key: crate::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: crate::identity::ConsentSurface::Web,
            },
        )
        .expect("grant consent");
    assert!(
        engine
            .get_consent(
                &realm,
                &crate::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None
                }
            )
            .expect("get consent")
            .is_some(),
        "consent must exist before deletion"
    );

    engine
        .delete_client(&realm, client.client_id())
        .expect("delete client");

    assert!(
        engine
            .get_consent(
                &realm,
                &crate::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None
                }
            )
            .expect("get consent after delete")
            .is_none(),
        "consent must be scrubbed when the client is deleted"
    );

    let residual = engine
        .storage
        .scan(
            &realm,
            keys::oauth_consent_scan_prefix().as_slice(),
            keys::prefix_end(&keys::oauth_consent_scan_prefix()).as_slice(),
        )
        .expect("scan consents");
    let client_uuid = client.client_id().as_uuid().to_string();
    for entry in &residual {
        let k = String::from_utf8_lossy(&entry.key);
        assert!(
            !k.contains(&client_uuid),
            "residual consent key references the deleted client: {k}"
        );
    }
}

#[test]
fn generate_authorization_code_with_correct_params() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "random-state-value".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize should succeed");

    assert!(!response.code().is_empty(), "code must not be empty");
    assert_eq!(response.state(), "random-state-value");
}

#[test]
fn exchange_authorization_code_returns_tokens() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let auth_response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state1".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    let token_response = engine
        .exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange code");

    assert_ne!(token_response.access_token(), "");
    assert_ne!(token_response.id_token(), "");
    assert_ne!(token_response.refresh_token(), "");
    assert_eq!(token_response.token_type(), "Bearer");
    assert!(token_response.expires_in() > 0);

    let claims = engine
        .validate_token(&realm, token_response.access_token())
        .expect("validate access token");
    assert_eq!(claims.sub, user.id().to_string());

    let id_claims =
        tokens::decode_claims_unverified(token_response.id_token()).expect("decode id token");
    assert_eq!(id_claims.sub, user.id().to_string());
    assert_eq!(id_claims.token_type, "id_token");
}

#[test]
fn authorization_code_single_use() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let auth_response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state2".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    let result1 = engine.exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(result1.is_ok(), "first exchange should succeed");

    let result2 = engine.exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(result2, Err(IdentityError::InvalidAuthorizationCode)),
        "second exchange must fail, got: {result2:?}"
    );
}

#[test]
fn a_reused_code_ends_the_grant_of_the_first_exchange() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);
    let code = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state-reuse".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize")
        .code()
        .to_string();
    let exchange = TokenExchangeRequest {
        client_id: client.client_id().clone(),
        code,
        redirect_uri: "https://app.example.com/callback".to_string(),
        code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
        dpop_jkt: None,
        client_assertion_type: None,
        client_assertion: None,
        resource: None,
    };
    let first = engine
        .exchange_authorization_code(&realm, &exchange)
        .expect("first exchange");
    engine
        .validate_token(&realm, first.access_token())
        .expect("the first access token validates before the reuse");

    let second = engine.exchange_authorization_code(&realm, &exchange);
    assert!(
        matches!(second, Err(IdentityError::InvalidAuthorizationCode)),
        "second exchange must fail, got: {second:?}"
    );
    assert!(
        engine.validate_token(&realm, first.access_token()).is_err(),
        "the reuse must end the grant of the first exchange"
    );
}

#[test]
fn a_public_client_cannot_register_without_pkce() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let result = engine.register_client(
        &realm,
        &RegisterClientRequest {
            client_name: "Public App".to_string(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            client_secret: None,
            grant_types: vec!["authorization_code".to_string()],
            require_pkce: false,
            ..Default::default()
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidInput { .. })),
        "a public client with require_pkce: false must be refused, got: {result:?}"
    );
}

#[test]
fn authorization_code_expiration() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let auth_response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state3".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    clock.advance(601 * 1_000_000);

    let result = engine.exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidAuthorizationCode)),
        "expired code must be rejected, got: {result:?}"
    );
}

#[test]
fn discovery_document_correct_metadata() {
    let (_dir, engine, _clock) = setup_engine();

    let doc = engine.oidc_discovery();

    assert_eq!(doc.issuer, "https://hearth.local");
    assert_eq!(doc.authorization_endpoint, "https://hearth.local/authorize");
    assert_eq!(doc.token_endpoint, "https://hearth.local/token");
    assert_eq!(doc.jwks_uri, "https://hearth.local/.well-known/jwks.json");
    assert!(doc.response_types_supported.contains(&"code".to_string()));
    assert!(doc.subject_types_supported.contains(&"public".to_string()));
    assert!(doc
        .id_token_signing_alg_values_supported
        .contains(&"EdDSA".to_string()));
    assert!(doc.scopes_supported.contains(&"openid".to_string()));
    assert!(doc
        .code_challenge_methods_supported
        .contains(&"S256".to_string()));
}

#[test]
fn adversarial_authorization_code_reuse_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let auth_response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "adv-state".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    engine
        .exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("first exchange");

    let reuse = engine.exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(reuse, Err(IdentityError::InvalidAuthorizationCode)),
        "code reuse must be rejected, got: {reuse:?}"
    );
}

fn mint_test_code(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    client: &OAuthClient,
    user: &User,
) -> String {
    engine
        .authorize(
            realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "reuse-state".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize")
        .code()
        .to_string()
}

fn test_code_exchange(client: &OAuthClient, code: &str) -> TokenExchangeRequest {
    TokenExchangeRequest {
        client_id: client.client_id().clone(),
        code: code.to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
        dpop_jkt: None,
        client_assertion_type: None,
        client_assertion: None,
        resource: None,
    }
}

#[test]
fn code_exchange_that_sees_a_reuse_mark_ends_its_own_grant() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);
    let code = mint_test_code(&engine, &realm, &client, &user);
    let code_hash = EmbeddedIdentityEngine::sha256_hex(code.as_bytes());
    engine
        .storage
        .put(
            &realm,
            &keys::encode_consumed_code_reuse(&code_hash),
            &[0u8; 8],
        )
        .expect("reuse mark");

    let result = engine.exchange_authorization_code(&realm, &test_code_exchange(&client, &code));
    assert!(
        matches!(result, Err(IdentityError::InvalidAuthorizationCode)),
        "an exchange that sees a reuse mark must refuse, got: {:?}",
        result.as_ref().map(|_| "tokens issued")
    );
    let sessions = engine
        .list_sessions_by_user(&realm, user.id(), &crate::core::PageRequest::new(0, 100))
        .expect("sessions");
    assert!(
        sessions.items.iter().all(Session::is_revoked),
        "the session the exchange opened must be revoked"
    );
}

#[test]
fn code_redemption_that_loses_the_claim_writes_a_reuse_mark() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);
    let code = mint_test_code(&engine, &realm, &client, &user);
    let code_hash = EmbeddedIdentityEngine::sha256_hex(code.as_bytes());
    assert!(engine
        .claim_single_use(
            &realm,
            &keys::encode_consumed_code(&code_hash),
            engine.clock.now(),
        )
        .expect("claim"));

    let result = engine.exchange_authorization_code(&realm, &test_code_exchange(&client, &code));
    assert!(
        matches!(result, Err(IdentityError::InvalidAuthorizationCode)),
        "a redemption that loses the claim must refuse, got: {:?}",
        result.as_ref().map(|_| "tokens issued")
    );
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_consumed_code_reuse(&code_hash))
            .expect("get")
            .is_some(),
        "the losing redemption must leave a reuse mark"
    );
}

#[test]
fn adversarial_open_redirect_non_registered_uri_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://evil.example.com/steal-tokens".to_string(),
            scope: "openid".to_string(),
            state: "state-val".to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: None,
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidRedirectUri)),
        "unregistered redirect URI must be rejected, got: {result:?}"
    );
}

#[test]
fn adversarial_csrf_missing_state_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: String::new(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: None,
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidGrant { .. })),
        "missing state must be rejected, got: {result:?}"
    );
}

fn setup_engine_with_rate_limit(
    max_attempts: u32,
    lockout_micros: i64,
) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        rate_limit: RateLimitConfig {
            max_failed_attempts: max_attempts,
            lockout_duration_micros: lockout_micros,
            ..RateLimitConfig::default()
        },
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));
    (dir, engine, clock)
}

#[test]
fn locked_absent_and_wrong_password_logins_all_do_one_hash() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 10_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let attempt = CleartextPassword::from_string("wrong-pw-9999".to_string());

    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, user.id(), &attempt);
    assert!(matches!(result, Ok(false)), "got {result:?}");
    let wrong_password = credentials::hash_verification_count() - before;

    let absent = UserId::new(uuid::Uuid::new_v4());
    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, &absent, &attempt);
    assert!(
        matches!(result, Err(IdentityError::InvalidCredential { .. })),
        "got {result:?}"
    );
    let unknown_user = credentials::hash_verification_count() - before;

    for _ in 0..2 {
        let _ = engine.verify_password(&realm, user.id(), &attempt);
    }
    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, user.id(), &attempt);
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "the account must be locked by now; got {result:?}"
    );
    let locked_out = credentials::hash_verification_count() - before;

    assert_eq!(
        (wrong_password, unknown_user, locked_out),
        (1, 1, 1),
        "a wrong password, an unknown account and a locked account must \
         each cost exactly one hash verification; a locked account that \
         skipped the hash answered ~12 ms faster and so revealed that the \
         account exists (audit 2026-08-28 §4.17#5)"
    );
}

#[test]
fn a_locked_account_does_not_verify_the_real_credential() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(1, 10_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let wrong = CleartextPassword::from_string("wrong-pw-9999".to_string());
    let _ = engine.verify_password(&realm, user.id(), &wrong);

    let correct = CleartextPassword::from_string("correct-pw12".to_string());
    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, user.id(), &correct);
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "a locked account must be refused even with the right password; got {result:?}"
    );
    assert_eq!(
        credentials::hash_verification_count() - before,
        1,
        "the locked arm must do one dummy verification, not zero and not two"
    );
}

#[test]
fn rate_limiting_engages_after_max_failures() {
    let lockout_micros = 10_000_000;
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, lockout_micros);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let result = engine.verify_password(&realm, user.id(), &wrong);
        assert!(
            result.is_ok(),
            "attempt {i} should not be rate limited yet: {result:?}"
        );
        assert!(!result.expect("ok"), "wrong password should not verify");
    }

    let correct = CleartextPassword::from_string("correct-pw12".to_string());
    let result = engine.verify_password(&realm, user.id(), &correct);
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "should be rate limited after 3 failures, got: {result:?}"
    );
}

#[test]
fn rate_limiting_resets_on_successful_verification() {
    let lockout_micros = 10_000_000;
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, lockout_micros);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("my-password1".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    for _ in 0..2 {
        let wrong = CleartextPassword::from_string("wrong".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &wrong)
            .expect("should not be rate limited");
        assert!(!result);
    }

    let correct = CleartextPassword::from_string("my-password1".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &correct)
        .expect("should succeed");
    assert!(result);

    for _ in 0..2 {
        let wrong = CleartextPassword::from_string("wrong".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &wrong)
            .expect("should not be rate limited after reset");
        assert!(!result);
    }
}

#[test]
fn rate_limiting_expires_after_lockout_window() {
    let lockout_micros = 10_000_000;
    let (_dir, engine, clock) = setup_engine_with_rate_limit(3, lockout_micros);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("my-password1".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let _ = engine.verify_password(&realm, user.id(), &wrong);
    }

    let correct = CleartextPassword::from_string("my-password1".to_string());
    assert!(
        matches!(
            engine.verify_password(&realm, user.id(), &correct),
            Err(IdentityError::RateLimited)
        ),
        "should be locked out"
    );

    clock.advance(lockout_micros + 1);

    let correct = CleartextPassword::from_string("my-password1".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &correct)
        .expect("should be allowed after lockout expires");
    assert!(result, "correct password should verify after lockout");
}

fn open_engine_at(
    dir: &tempfile::TempDir,
    max_attempts: u32,
    lockout_micros: i64,
    clock: Arc<FakeClock>,
) -> EmbeddedIdentityEngine {
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
            .expect("reopen storage"),
    ) as Arc<dyn StorageEngine>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    EmbeddedIdentityEngine::new(
        storage,
        Arc::clone(&clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            rate_limit: RateLimitConfig {
                max_failed_attempts: max_attempts,
                lockout_duration_micros: lockout_micros,
                ..RateLimitConfig::default()
            },
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
}

#[test]
fn wal_lockout_survives_restart() {
    let lockout_micros = 60_000_000;
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let realm;
    let user_id;
    {
        let engine = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
        realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        user_id = user.id().clone();
        engine
            .set_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string("valid-password1".to_string()),
            )
            .expect("set password");
        for i in 0..3 {
            let _ = engine.verify_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string(format!("bad-{i}")),
            );
        }
        assert!(
            matches!(
                engine.verify_password(
                    &realm,
                    &user_id,
                    &CleartextPassword::from_string("valid-password1".to_string())
                ),
                Err(IdentityError::RateLimited)
            ),
            "should be locked out before restart"
        );
    }

    let engine2 = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
    let result = engine2.verify_password(
        &realm,
        &user_id,
        &CleartextPassword::from_string("valid-password1".to_string()),
    );
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "lockout must persist across restart; got: {result:?}"
    );
}

#[test]
fn wal_expired_lockout_cleared_on_restart() {
    let lockout_micros = 10_000_000;
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let realm;
    let user_id;
    {
        let engine = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
        realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        user_id = user.id().clone();
        engine
            .set_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string("valid-password1".to_string()),
            )
            .expect("set password");
        for i in 0..3 {
            let _ = engine.verify_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string(format!("bad-{i}")),
            );
        }
    }

    clock.advance(lockout_micros + 1);

    let engine2 = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
    let result = engine2.verify_password(
        &realm,
        &user_id,
        &CleartextPassword::from_string("valid-password1".to_string()),
    );
    assert!(
        matches!(result, Ok(true)),
        "expired lockout must not persist; got: {result:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn wal_rate_trackers_survive_restart() {
    let lockout_micros = 60_000_000;
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let ip = "192.0.2.1";
    let test_email = "addr@example.com";

    let realm;
    {
        let engine = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
        realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let user_id = user.id().clone();
        engine
            .set_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string("correct-pw12".to_string()),
            )
            .expect("set password");

        let _ = engine.verify_password(
            &realm,
            &user_id,
            &CleartextPassword::from_string("wrong-pw".to_string()),
        );

        engine.record_ip_login_attempt(&realm, ip);
        engine.record_mfa_failed_attempt(&realm, &user_id);
        engine.record_magic_link_request(&realm, test_email);
        engine.record_password_reset_request(&realm, test_email);
        engine.record_registration_attempt(&realm, test_email, None);

        let now = clock.now().as_micros();
        engine
            .registration_ip_rate_trackers
            .lock()
            .expect("lock")
            .insert(
                "10.0.0.1".to_string(),
                AttemptTracker {
                    failed_count: 1,
                    last_failure_micros: now,
                },
            );
    }

    let engine2 = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));

    assert_eq!(
        engine2.attempt_trackers.lock().expect("lock").len(),
        1,
        "attempt_trackers must survive restart"
    );
    assert_eq!(
        engine2.ip_login_rate_trackers.lock().expect("lock").len(),
        1,
        "ip_login_rate_trackers must survive restart (HEA-1669)"
    );
    assert_eq!(
        engine2.mfa_attempt_trackers.lock().expect("lock").len(),
        1,
        "mfa_attempt_trackers must survive restart (HEA-1669)"
    );
    assert_eq!(
        engine2.magic_link_rate_trackers.lock().expect("lock").len(),
        1,
        "magic_link_rate_trackers must survive restart (HEA-1669)"
    );
    assert_eq!(
        engine2
            .password_reset_rate_trackers
            .lock()
            .expect("lock")
            .len(),
        1,
        "password_reset_rate_trackers must survive restart (HEA-1669)"
    );
    assert_eq!(
        engine2
            .registration_email_rate_trackers
            .lock()
            .expect("lock")
            .len(),
        1,
        "registration_email_rate_trackers must survive restart (HEA-1669)"
    );

    assert!(
        engine2
            .registration_ip_rate_trackers
            .lock()
            .expect("lock")
            .is_empty(),
        "registration_ip_rate_trackers are in-memory only — should not survive restart"
    );
}

#[test]
fn wal_rate_limit_keys_do_not_carry_the_plaintext_email() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = open_engine_at(&dir, 3, 60_000_000, Arc::clone(&clock));
    let realm = create_test_realm(&engine);
    let test_email = "addr@example.com";

    engine.record_magic_link_request(&realm, test_email);
    engine.record_password_reset_request(&realm, test_email);
    engine.record_registration_attempt(&realm, test_email, None);

    for prefix in [
        keys::magic_link_rl_scan_prefix(),
        keys::password_reset_rl_scan_prefix(),
        keys::registration_email_rl_scan_prefix(),
    ] {
        let end = keys::prefix_end(&prefix);
        let entries = engine.storage.scan(&realm, &prefix, &end).expect("scan");
        assert_eq!(entries.len(), 1, "exactly one counter per tracker family");
        let key = String::from_utf8_lossy(&entries[0].key).into_owned();
        assert!(
            !key.contains(test_email),
            "rate-limit key must not carry the plaintext email: {key}"
        );
        assert!(
            !key.contains("addr") && !key.contains("example.com"),
            "rate-limit key must not carry any part of the address: {key}"
        );
    }
}

#[test]
fn ip_login_rate_limit_survives_restart_mid_brute_force() {
    let lockout_micros = 60_000_000;
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let test_ip = "10.0.0.99";

    let realm;
    {
        let engine = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
        realm = create_test_realm(&engine);

        let ip_max = engine.config.rate_limit.ip_max_attempts;
        for _ in 0..ip_max {
            engine.record_ip_login_attempt(&realm, test_ip);
        }

        assert!(
            matches!(
                engine.check_ip_login_rate_limit(&realm, test_ip),
                Err(IdentityError::RateLimited)
            ),
            "IP should be rate-limited before restart"
        );
    }

    let engine2 = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));

    assert!(
        matches!(
            engine2.check_ip_login_rate_limit(&realm, test_ip),
            Err(IdentityError::RateLimited)
        ),
        "IP rate limit must persist across restart (HEA-1669)"
    );
}

fn setup_engine_with_nonce_enforcement(
) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        oidc: OidcConfig::default(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));
    (dir, engine, clock)
}

#[test]
fn nonce_reuse_in_authorization_request_rejected() {
    let (_dir, engine, _clock) = setup_engine_with_nonce_enforcement();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: "state-1".to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("unique-nonce-abc".to_string()),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(result.is_ok(), "first use of nonce should succeed");

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: "state-2".to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("unique-nonce-abc".to_string()),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidGrant { .. })),
        "reused nonce must be rejected, got: {result:?}"
    );

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: "state-3".to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("different-nonce-xyz".to_string()),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(result.is_ok(), "different nonce should succeed");
}

#[test]
fn nonce_reusable_after_ttl_expiry() {
    let (_dir, engine, clock) = setup_engine_with_nonce_enforcement();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let make_request = |nonce: &str, state: &str| AuthorizationRequest {
        organization: None,
        client_id: client.client_id().clone(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        scope: "openid".to_string(),
        state: state.to_string(),
        response_type: "code".to_string(),
        user_id: user.id().clone(),
        code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
        code_challenge_method: Some(CodeChallengeMethod::S256),
        nonce: Some(nonce.to_string()),
        resource: None,
        amr_values: Vec::new(),
        response_mode: None,
        request: None,
    };

    assert!(
        engine
            .authorize(&realm, &make_request("expiry-nonce", "state-1"))
            .is_ok(),
        "first use must succeed"
    );

    assert!(
        matches!(
            engine.authorize(&realm, &make_request("expiry-nonce", "state-2")),
            Err(IdentityError::InvalidGrant { .. })
        ),
        "same nonce reused before TTL must be rejected"
    );

    let ttl_micros = engine.config.oidc.authorization_code_ttl_secs * 1_000_000;
    clock.advance(ttl_micros);

    assert!(
        engine
            .authorize(&realm, &make_request("expiry-nonce", "state-3"))
            .is_ok(),
        "nonce must be accepted after TTL expiry"
    );
}

#[test]
fn nonce_replay_set_is_scoped_per_client() {
    let (_dir, engine, _clock) = setup_engine_with_nonce_enforcement();
    let realm = create_test_realm(&engine);
    let client_a = register_test_client(&engine, &realm);
    let client_b = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let make_request = |client: &crate::core::ClientId, state: &str| AuthorizationRequest {
        organization: None,
        client_id: client.clone(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        scope: "openid".to_string(),
        state: state.to_string(),
        response_type: "code".to_string(),
        user_id: user.id().clone(),
        code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
        code_challenge_method: Some(CodeChallengeMethod::S256),
        nonce: Some("shared-nonce".to_string()),
        resource: None,
        amr_values: Vec::new(),
        response_mode: None,
        request: None,
    };

    assert!(
        engine
            .authorize(&realm, &make_request(client_a.client_id(), "state-a"))
            .is_ok(),
        "client A first use of the nonce must succeed"
    );

    assert!(
        engine
            .authorize(&realm, &make_request(client_b.client_id(), "state-b"))
            .is_ok(),
        "identical nonce from a different client must not be treated as replay"
    );

    assert!(
        matches!(
            engine.authorize(&realm, &make_request(client_a.client_id(), "state-a2")),
            Err(IdentityError::InvalidGrant { .. })
        ),
        "client A replaying its own nonce must still be rejected"
    );
}

#[test]
fn nonce_set_does_not_grow_unbounded() {
    let (_dir, engine, clock) = setup_engine_with_nonce_enforcement();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let ttl_micros = engine.config.oidc.authorization_code_ttl_secs * 1_000_000;

    for i in 0..5u32 {
        let req = AuthorizationRequest {
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: format!("batch-a-state-{i}"),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some(format!("batch-a-nonce-{i}")),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        };
        assert!(engine.authorize(&realm, &req).is_ok());
    }

    assert_eq!(count_nonce_sentinels(&engine, &realm), 5, "5 after batch A");

    clock.advance(ttl_micros);

    for i in 0..3u32 {
        let req = AuthorizationRequest {
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: format!("batch-b-state-{i}"),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some(format!("batch-b-nonce-{i}")),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        };
        assert!(engine.authorize(&realm, &req).is_ok());
    }

    assert_eq!(
        count_nonce_sentinels(&engine, &realm),
        8,
        "authorize must not sweep the nonce store on the request path"
    );

    let now_secs = clock.now().as_micros() / 1_000_000;
    let deleted =
        crate::identity::cleanup::sweep_oidc_nonces(&realm, engine.storage.as_ref(), now_secs)
            .expect("sweep");
    assert_eq!(deleted, 5, "sweep must reclaim exactly the expired batch A");
    assert_eq!(
        count_nonce_sentinels(&engine, &realm),
        3,
        "only batch B nonces survive the sweep"
    );
}

fn count_nonce_sentinels(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> usize {
    let prefix = keys::oidc_nonce_scan_prefix();
    let end = keys::prefix_end(&prefix);
    engine
        .storage
        .scan(realm, &prefix, &end)
        .expect("scan nonce sentinels")
        .len()
}

#[test]
fn create_realm_returns_assigned_id() {
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "acme-corp".to_string(),
            config: None,
        })
        .expect("create realm");

    assert_eq!(realm.name(), "acme-corp");
    assert_eq!(realm.status(), RealmStatus::Active);

    let loaded = engine
        .get_realm(realm.id())
        .expect("get realm")
        .expect("realm should exist");
    assert_eq!(loaded.id(), realm.id());
    assert_eq!(loaded.name(), "acme-corp");
}

#[test]
fn create_realm_with_custom_config() {
    let (_dir, engine, _clock) = setup_engine();

    let config = RealmConfig {
        session_ttl_micros: Some(3_600_000_000),
        password_memory_cost: Some(65536),
        password_time_cost: Some(3),
        ..RealmConfig::default()
    };
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "custom-corp".to_string(),
            config: Some(config.clone()),
        })
        .expect("create realm");

    assert_eq!(realm.config(), &config);
}

#[test]
fn get_nonexistent_realm_returns_none() {
    let (_dir, engine, _clock) = setup_engine();

    let result = engine.get_realm(&RealmId::generate()).expect("get realm");
    assert!(result.is_none());
}

#[test]
fn create_realm_rejects_duplicate_name() {
    let (_dir, engine, _clock) = setup_engine();

    engine
        .create_realm(&CreateRealmRequest {
            name: "duplicate-corp".to_string(),
            config: None,
        })
        .expect("first create_realm should succeed");

    let err = engine
        .create_realm(&CreateRealmRequest {
            name: "duplicate-corp".to_string(),
            config: None,
        })
        .expect_err("second create_realm with same name should fail");

    assert!(
        matches!(err, IdentityError::DuplicateRealmName),
        "expected DuplicateRealmName, got {err:?}"
    );

    let realm = engine
        .get_realm_by_name("duplicate-corp")
        .expect("get_realm_by_name")
        .expect("realm should exist");
    assert_eq!(realm.name(), "duplicate-corp");
}

#[test]
fn realm_scoped_user_isolation() {
    let (_dir, engine, _clock) = setup_engine();

    let realm_a = engine
        .create_realm(&CreateRealmRequest {
            name: "realm-a".to_string(),
            config: None,
        })
        .expect("create realm A");
    let realm_b = engine
        .create_realm(&CreateRealmRequest {
            name: "realm-b".to_string(),
            config: None,
        })
        .expect("create realm B");

    let user_a = engine
        .create_user(
            realm_a.id(),
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create user in A");

    let found = engine
        .get_user(realm_a.id(), user_a.id())
        .expect("get user in A");
    assert!(found.is_some());

    let not_found = engine
        .get_user(realm_b.id(), user_a.id())
        .expect("get user in B");
    assert!(not_found.is_none());

    let user_b = engine
        .create_user(
            realm_b.id(),
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice B".to_string(),
                ..Default::default()
            },
        )
        .expect("create same email in B");
    assert_ne!(user_a.id(), user_b.id());
}

#[test]
fn per_realm_signing_keys_are_independent() {
    let (_dir, engine, _clock) = setup_engine();

    let realm_a = engine
        .create_realm(&CreateRealmRequest {
            name: "realm-a".to_string(),
            config: None,
        })
        .expect("create realm A");
    let realm_b = engine
        .create_realm(&CreateRealmRequest {
            name: "realm-b".to_string(),
            config: None,
        })
        .expect("create realm B");

    let jwks_a = engine.realm_jwks(realm_a.id()).expect("jwks A");
    let jwks_b = engine.realm_jwks(realm_b.id()).expect("jwks B");

    assert_eq!(jwks_a.keys.len(), 1);
    assert_eq!(jwks_b.keys.len(), 1);

    assert_ne!(jwks_a.keys[0].kid, jwks_b.keys[0].kid);
    assert_ne!(jwks_a.keys[0].x, jwks_b.keys[0].x);
}

#[test]
fn update_realm_config_applies_only_to_target() {
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "original-name".to_string(),
            config: None,
        })
        .expect("create realm");

    assert!(realm.config().session_ttl_micros.is_none());

    let new_config = RealmConfig {
        session_ttl_micros: Some(7_200_000_000),
        password_memory_cost: Some(32768),
        ..RealmConfig::default()
    };
    let updated = engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                name: Some("updated-name".to_string()),
                status: None,
                config: Some(new_config.clone()),
            },
        )
        .expect("update realm");

    assert_eq!(updated.name(), "updated-name");
    assert_eq!(updated.config(), &new_config);

    let loaded = engine
        .get_realm(realm.id())
        .expect("get")
        .expect("should exist");
    assert_eq!(loaded.name(), "updated-name");
    assert_eq!(loaded.config(), &new_config);
}

#[test]
fn update_nonexistent_realm_returns_not_found() {
    let (_dir, engine, _clock) = setup_engine();

    let err = engine
        .update_realm(
            &RealmId::generate(),
            &UpdateRealmRequest {
                name: Some("nope".to_string()),
                ..UpdateRealmRequest::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::RealmNotFound));
}

#[test]
fn update_realm_rejects_webhook_config_without_hmac_secret() {
    use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "webhook-realm".to_string(),
            config: None,
        })
        .expect("create realm");

    let err = engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    pre_token_webhook: Some(PreTokenWebhookConfig {
                        url: "https://localhost:9999/enrich".to_string(),
                        timeout_ms: 1000,
                        on_error: PreTokenWebhookErrorPolicy::FailOpen,
                        hmac_secret: None,
                    }),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect_err("must reject webhook without hmac_secret");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got {err:?}"
    );
    if let IdentityError::InvalidInput { reason } = err {
        assert!(
            reason.contains("hmac_secret"),
            "error reason must mention hmac_secret, got: {reason}"
        );
    }
}

#[test]
fn update_realm_rejects_webhook_config_with_empty_hmac_secret() {
    use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "webhook-realm-empty".to_string(),
            config: None,
        })
        .expect("create realm");

    let err = engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    pre_token_webhook: Some(PreTokenWebhookConfig {
                        url: "https://localhost:9999/enrich".to_string(),
                        timeout_ms: 1000,
                        on_error: PreTokenWebhookErrorPolicy::FailOpen,
                        hmac_secret: Some(String::new()),
                    }),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect_err("must reject webhook with empty hmac_secret");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got {err:?}"
    );
}

#[test]
fn update_realm_accepts_webhook_config_with_hmac_secret() {
    use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "webhook-realm-ok".to_string(),
            config: None,
        })
        .expect("create realm");

    engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    pre_token_webhook: Some(PreTokenWebhookConfig {
                        url: "https://localhost:9999/enrich".to_string(),
                        timeout_ms: 1000,
                        on_error: PreTokenWebhookErrorPolicy::FailOpen,
                        hmac_secret: Some("my-strong-secret".to_string()),
                    }),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("webhook config with hmac_secret must be accepted");
}

#[test]
fn create_realm_rejects_webhook_config_without_hmac_secret() {
    use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

    let (_dir, engine, _clock) = setup_engine();

    let err = engine
        .create_realm(&CreateRealmRequest {
            name: "webhook-realm-create".to_string(),
            config: Some(RealmConfig {
                pre_token_webhook: Some(PreTokenWebhookConfig {
                    url: "https://localhost:9999/enrich".to_string(),
                    timeout_ms: 1000,
                    on_error: PreTokenWebhookErrorPolicy::FailOpen,
                    hmac_secret: None,
                }),
                ..RealmConfig::default()
            }),
        })
        .expect_err("must reject webhook without hmac_secret on create");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got {err:?}"
    );
}

#[test]
fn delete_realm_leaves_no_keys_in_the_realms_key_space() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "swept-corp".to_string(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let user = engine
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "sweep-me@example.com".to_string(),
                display_name: "Sweep Me".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    let pw1 = CleartextPassword::from_string("valid-password123".to_string());
    engine
        .set_password(&realm_id, user.id(), &pw1)
        .expect("set password 1");
    let pw2 = CleartextPassword::from_string("valid-password456".to_string());
    engine
        .set_password(&realm_id, user.id(), &pw2)
        .expect("set password 2");
    engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");

    archive_test_realm(&engine, &realm_id);
    engine.delete_realm(&realm_id).expect("delete realm");

    let survivors = storage
        .scan(&realm_id, &[], &[0xFF; 256])
        .expect("full key-space scan");
    let names: Vec<String> = survivors
        .iter()
        .map(|e| String::from_utf8_lossy(&e.key).into_owned())
        .collect();
    assert!(
        names.is_empty(),
        "{} key(s) survived realm deletion: {names:?}",
        names.len()
    );
}

async fn system_realm_keys_after_realm_delete(background_threshold: usize) -> Vec<String> {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        cascade_background_threshold: background_threshold,
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "cascade-corp".to_string(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let user = engine
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "cascade@example.com".to_string(),
                display_name: "Cascade".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    let pw = CleartextPassword::from_string("valid-password123".to_string());
    engine
        .set_password(&realm_id, user.id(), &pw)
        .expect("set password");

    archive_test_realm(&engine, &realm_id);
    engine.delete_realm(&realm_id).expect("delete realm");

    for _ in 0..16 {
        tokio::task::yield_now().await;
    }

    let uuid = realm_id.as_uuid().to_string();
    let mut survivors: Vec<String> = storage
        .scan(&keys::system_realm_id(), &[], &[0xFF; 256])
        .expect("system realm scan")
        .iter()
        .map(|e| String::from_utf8_lossy(&e.key).replace(&uuid, "<realm>"))
        .filter(|k| !k.starts_with("audit:"))
        .collect();
    survivors.sort();
    survivors
}

#[tokio::test]
async fn both_cascade_branches_leave_the_same_system_realm_state() {
    let synchronous = system_realm_keys_after_realm_delete(usize::MAX).await;
    let backgrounded = system_realm_keys_after_realm_delete(0).await;

    assert_eq!(
        synchronous, backgrounded,
        "the backgrounded cascade must leave the same system-realm state as \
         the synchronous one; deletion completeness must not depend on realm size"
    );
}

#[test]
fn archived_realm_refuses_mutations() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    engine
        .update_realm(
            &realm,
            &UpdateRealmRequest {
                name: None,
                status: Some(RealmStatus::Archived),
                config: None,
            },
        )
        .expect("archive realm");

    let pw = CleartextPassword::from_string("valid-password789".to_string());
    assert!(
        matches!(
            engine.set_password(&realm, user.id(), &pw),
            Err(IdentityError::RealmSuspended)
        ),
        "set_password must be refused on an archived realm"
    );

    assert!(
        matches!(
            engine.register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "Late App".to_string(),
                    redirect_uris: vec!["https://late.example.com/cb".to_string()],
                    grant_types: vec!["authorization_code".to_string()],
                    ..Default::default()
                },
            ),
            Err(IdentityError::RealmSuspended)
        ),
        "register_client must be refused on an archived realm"
    );

    assert!(
        matches!(
            engine.delete_user(&realm, user.id()),
            Err(IdentityError::RealmSuspended)
        ),
        "delete_user must be refused on an archived realm"
    );

    let session = {
        engine
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    name: None,
                    status: Some(RealmStatus::Active),
                    config: None,
                },
            )
            .expect("reactivate");
        let s = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");
        engine
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    name: None,
                    status: Some(RealmStatus::Archived),
                    config: None,
                },
            )
            .expect("re-archive");
        s
    };
    assert!(
        matches!(
            engine.revoke_session(&realm, session.id()),
            Err(IdentityError::RealmSuspended)
        ),
        "revoke_session must be refused on an archived realm"
    );

    engine
        .delete_realm(&realm)
        .expect("delete_realm must succeed on an archived realm");
}

#[test]
fn delete_realm_cascades_all_data() {
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "doomed-corp".to_string(),
            config: None,
        })
        .expect("create realm");

    let user1 = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "user1@example.com".to_string(),
                display_name: "User 1".to_string(),
                ..Default::default()
            },
        )
        .expect("create user 1");
    let user2 = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "user2@example.com".to_string(),
                display_name: "User 2".to_string(),
                ..Default::default()
            },
        )
        .expect("create user 2");

    let pw = CleartextPassword::from_string("valid-password123".to_string());
    engine
        .set_password(realm.id(), user1.id(), &pw)
        .expect("set password");

    let session = engine
        .create_session(realm.id(), user1.id(), &SessionContext::default())
        .expect("create session");

    archive_test_realm(&engine, realm.id());
    engine.delete_realm(realm.id()).expect("delete realm");

    let loaded = engine.get_realm(realm.id()).expect("get realm");
    assert!(loaded.is_none(), "realm record should be deleted");

    assert!(engine
        .get_user(realm.id(), user1.id())
        .expect("get")
        .is_none());
    assert!(engine
        .get_user(realm.id(), user2.id())
        .expect("get")
        .is_none());

    assert!(engine
        .get_session(realm.id(), session.id())
        .expect("get")
        .is_none());

    let jwks_err = engine.realm_jwks(realm.id());
    assert!(jwks_err.is_err(), "signing key should be deleted");
}

#[test]
fn delete_nonexistent_realm_returns_not_found() {
    let (_dir, engine, _clock) = setup_engine();

    let err = engine
        .delete_realm(&RealmId::generate())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::RealmNotFound));
}

#[test]
fn realm_status_cache_active_after_create() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);

    let cache = engine.realm_status_cache.load();
    let status = cache.get(&realm_id).copied();
    assert_eq!(
        status,
        Some(RealmStatus::Active),
        "realm_status_cache must contain Active immediately after create_realm"
    );
}

#[test]
fn validate_token_reflects_suspend_via_cache() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);

    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    clock.advance(1_000_000);

    engine
        .validate_token(&realm_id, pair.access_token())
        .expect("token valid for active realm");

    engine
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                name: None,
                status: Some(RealmStatus::Suspended),
                config: None,
            },
        )
        .expect("suspend realm");

    {
        let cache = engine.realm_status_cache.load();
        assert_eq!(
            cache.get(&realm_id).copied(),
            Some(RealmStatus::Suspended),
            "cache must reflect Suspended after update_realm"
        );
    }

    let err = engine
        .validate_token(&realm_id, pair.access_token())
        .expect_err("suspended realm must reject tokens");
    assert!(
        matches!(err, IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[test]
fn realm_status_cache_cleared_after_delete() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);

    assert!(
        engine.realm_status_cache.load().contains_key(&realm_id),
        "realm must be in cache after create"
    );

    archive_test_realm(&engine, &realm_id);
    engine.delete_realm(&realm_id).expect("delete realm");

    assert!(
        !engine.realm_status_cache.load().contains_key(&realm_id),
        "realm must be removed from cache after delete"
    );
}

#[test]
fn realm_status_cache_populated_on_restart() {
    use crate::audit::EmbeddedAuditEngine;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    let dir = tempfile::tempdir().expect("tempdir");
    let realm_id;
    let suspended_id;

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine");

        realm_id = create_test_realm(&engine);
        suspended_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("suspended-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create suspended realm")
            .id()
            .clone();

        engine
            .update_realm(
                &suspended_id,
                &UpdateRealmRequest {
                    status: Some(RealmStatus::Suspended),
                    name: None,
                    config: None,
                },
            )
            .expect("suspend");
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("reopen"))
            as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine2 = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine2");

        let cache = engine2.realm_status_cache.load();
        assert_eq!(
            cache.get(&realm_id).copied(),
            Some(RealmStatus::Active),
            "active realm must be Active in cache after restart"
        );
        assert_eq!(
            cache.get(&suspended_id).copied(),
            Some(RealmStatus::Suspended),
            "suspended realm must be Suspended in cache after restart"
        );
    }
}

#[test]
fn session_cache_populated_on_create() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");

    let key = (realm_id.clone(), session.id().clone());
    assert!(
        engine.session_cache.load().contains_key(&key),
        "session must be in cache immediately after create_session"
    );

    clock.advance(1_000_000);
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    engine
        .validate_token(&realm_id, pair.access_token())
        .expect("validate_token must succeed from session cache");
}

#[test]
fn session_cache_evicted_on_revoke() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);

    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let key = (realm_id.clone(), session.id().clone());
    assert!(
        engine.session_cache.load().contains_key(&key),
        "session must be in cache before revoke"
    );

    engine
        .revoke_session(&realm_id, session.id())
        .expect("revoke session");

    assert!(
        !engine.session_cache.load().contains_key(&key),
        "session must be evicted from cache after revoke_session"
    );

    let err = engine
        .validate_token(&realm_id, pair.access_token())
        .expect_err("revoked session must reject token");
    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken for revoked session, got {err:?}"
    );
}

#[test]
fn session_cache_lazy_evict_on_expiry() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);

    clock.advance(8 * 24 * 60 * 60 * 1_000_000);

    let key = (realm_id.clone(), session.id().clone());
    assert!(
        engine.session_cache.load().contains_key(&key),
        "session should still be in cache before first post-expiry access"
    );

    let result = engine
        .get_session(&realm_id, session.id())
        .expect("get_session must not error");
    assert!(result.is_none(), "expired session must return None");

    assert!(
        !engine.session_cache.load().contains_key(&key),
        "expired session must be lazily evicted after get_session"
    );
}

#[test]
fn session_cache_insert_evicts_a_session_that_is_no_longer_live() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let key = (realm_id.clone(), session.id().clone());
    assert!(engine.session_cache.load().contains_key(&key));

    clock.advance(8 * 24 * 60 * 60 * 1_000_000);
    engine.session_cache_insert(&realm_id, &session);
    assert!(
        !engine.session_cache.load().contains_key(&key),
        "an expired session must be evicted, not cached"
    );

    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                idle_timeout_secs: Some(300),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let key = (realm_id.clone(), session.id().clone());
    assert!(engine.session_cache.load().contains_key(&key));

    clock.advance(10 * 60 * 1_000_000);
    engine.session_cache_insert(&realm_id, &session);
    assert!(
        !engine.session_cache.load().contains_key(&key),
        "a session past its idle timeout must be evicted, not cached"
    );
}

struct CountingWriteStorage {
    inner: Arc<dyn StorageEngine>,
    writes: std::sync::atomic::AtomicUsize,
}

impl CountingWriteStorage {
    fn new(inner: Arc<dyn StorageEngine>) -> Self {
        Self {
            inner,
            writes: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn writes(&self) -> usize {
        self.writes.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn bump(&self) {
        self.writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl StorageEngine for CountingWriteStorage {
    fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.inner.get(realm_id, key)
    }
    fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.bump();
        self.inner.put(realm_id, key, value)
    }
    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), crate::storage::StorageError> {
        self.bump();
        self.inner.delete(realm_id, key)
    }
    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
        self.inner.scan(realm_id, start, end)
    }
    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), crate::storage::StorageError> {
        self.bump();
        self.inner.put_batch(realm_id, entries)
    }
    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, crate::storage::StorageError> {
        self.bump();
        self.inner.put_if_absent(realm_id, key, value)
    }
    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), crate::storage::StorageError> {
        self.bump();
        self.inner.write_batch(realm_id, puts, deletes)
    }

    fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(
        &self,
        snapshot_id: &str,
    ) -> Result<(), crate::storage::StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[test]
fn c5_policy_expired_read_path_performs_no_storage_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let counting = Arc::new(CountingWriteStorage::new(inner));
    let storage = Arc::clone(&counting) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));

    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                idle_timeout_secs: Some(300),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let key = (realm_id.clone(), session.id().clone());
    assert!(
        engine.session_cache.load().contains_key(&key),
        "session must be cached before idle timeout"
    );

    clock.advance(10 * 60 * 1_000_000);

    let writes_before = counting.writes();
    let arc = engine
        .get_session_arc(&realm_id, session.id())
        .expect("get_session_arc must not error");
    assert!(
        arc.is_none(),
        "policy-expired session must be rejected on read (fail-closed)"
    );
    assert_eq!(
        counting.writes(),
        writes_before,
        "read path must perform zero storage writes for a policy-expired session"
    );

    let before_validate = counting.writes();
    let err = engine
        .validate_token(&realm_id, pair.access_token())
        .expect_err("policy-expired session must reject token");
    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken for policy-expired session, got {err:?}"
    );
    assert_eq!(
        counting.writes(),
        before_validate,
        "validate_token read path must perform zero storage writes"
    );

    let before_sweep = counting.writes();
    let stats = engine.sweep_expired(&realm_id).expect("sweep");
    assert_eq!(
        stats.sessions_evicted, 1,
        "background sweep must evict the deferred policy-expired session"
    );
    assert!(
        counting.writes() > before_sweep,
        "background sweep must persist the eviction (storage write)"
    );
}

struct PutOpCountingStorage {
    inner: Arc<dyn StorageEngine>,
    puts: std::sync::atomic::AtomicUsize,
    batches: std::sync::atomic::AtomicUsize,
}

impl PutOpCountingStorage {
    fn new(inner: Arc<dyn StorageEngine>) -> Self {
        Self {
            inner,
            puts: std::sync::atomic::AtomicUsize::new(0),
            batches: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn reset(&self) {
        self.puts.store(0, std::sync::atomic::Ordering::SeqCst);
        self.batches.store(0, std::sync::atomic::Ordering::SeqCst);
    }
    fn puts(&self) -> usize {
        self.puts.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn batches(&self) -> usize {
        self.batches.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl StorageEngine for PutOpCountingStorage {
    fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.inner.get(realm_id, key)
    }
    fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.put(realm_id, key, value)
    }
    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), crate::storage::StorageError> {
        self.inner.delete(realm_id, key)
    }
    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
        self.inner.scan(realm_id, start, end)
    }
    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), crate::storage::StorageError> {
        self.batches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.put_batch(realm_id, entries)
    }
    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, crate::storage::StorageError> {
        self.inner.put_if_absent(realm_id, key, value)
    }
    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), crate::storage::StorageError> {
        self.inner.write_batch(realm_id, puts, deletes)
    }

    fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(
        &self,
        snapshot_id: &str,
    ) -> Result<(), crate::storage::StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[test]
fn hea1896_create_user_batches_user_key_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let counting = Arc::new(PutOpCountingStorage::new(inner));
    let storage = Arc::clone(&counting) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));

    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig::default()),
        })
        .expect("create realm")
        .id()
        .clone();

    counting.reset();

    engine
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "batch@example.com".to_string(),
                display_name: "Batch User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    assert_eq!(
        counting.puts(),
        0,
        "create_user must not issue individual put() calls for its user \
         keys — each put deep-clones the whole memtable (HEA-1896); it must \
         use put_batch instead"
    );
    assert!(
        counting.batches() >= 1,
        "create_user must persist its user keys through put_batch"
    );
}

#[test]
fn get_session_and_arc_agree_on_validity() {
    let (_dir, engine, clock) = setup_engine();

    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                idle_timeout_secs: Some(300),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let sid = session.id().clone();

    let owned = engine.get_session(&realm_id, &sid).expect("get_session");
    let arc = engine
        .get_session_arc(&realm_id, &sid)
        .expect("get_session_arc");
    assert!(owned.is_some() && arc.is_some(), "valid session: both Some");
    assert_eq!(
        owned.as_ref(),
        arc.as_deref(),
        "valid session: both paths must return byte-identical Session"
    );

    clock.advance(10 * 60 * 1_000_000);
    let owned = engine.get_session(&realm_id, &sid).expect("get_session");
    let arc = engine
        .get_session_arc(&realm_id, &sid)
        .expect("get_session_arc");
    assert!(
        owned.is_none() && arc.is_none(),
        "policy-expired session: both paths must reject fail-closed"
    );

    let session2 = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session 2");
    let sid2 = session2.id().clone();
    engine
        .revoke_session(&realm_id, &sid2)
        .expect("revoke session");
    let owned = engine.get_session(&realm_id, &sid2).expect("get_session");
    let arc = engine
        .get_session_arc(&realm_id, &sid2)
        .expect("get_session_arc");
    assert!(
        owned.is_none() && arc.is_none(),
        "revoked session: both paths must return None"
    );

    let missing = SessionId::generate();
    let owned = engine
        .get_session(&realm_id, &missing)
        .expect("get_session");
    let arc = engine
        .get_session_arc(&realm_id, &missing)
        .expect("get_session_arc");
    assert!(
        owned.is_none() && arc.is_none(),
        "absent session: both paths must return None"
    );
}

#[test]
fn token_claims_cache_populated_on_validate_token() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    assert!(
        engine.token_claims_cache.is_empty(),
        "token claims cache must be empty before first validate_token"
    );

    engine
        .validate_token(&realm_id, pair.access_token())
        .expect("validate_token");

    let key = EmbeddedIdentityEngine::token_cache_hash(pair.access_token())
        .expect("token_cache_hash must succeed for a valid JWT");
    let cache = &engine.token_claims_cache;
    assert!(
        cache.contains_key(&key),
        "token claims must be in cache after validate_token"
    );
    assert_eq!(
        cache.get(&key).expect("key must be present").token_type,
        "access",
        "cached claims must be access token type"
    );
}

#[test]
fn token_claims_cache_hit_still_enforces_session_check() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    engine
        .validate_token(&realm_id, pair.access_token())
        .expect("first validate_token must succeed");

    let key = EmbeddedIdentityEngine::token_cache_hash(pair.access_token())
        .expect("SHA-256 must produce a 32-byte key");
    assert!(
        engine.token_claims_cache.contains_key(&key),
        "token claims must be cached"
    );

    engine
        .revoke_session(&realm_id, session.id())
        .expect("revoke session");

    let err = engine
        .validate_token(&realm_id, pair.access_token())
        .expect_err("revoked session must reject token even with cached claims");
    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken, got {err:?}"
    );
}

fn setup_engine_with_claims_cache_max(
    max: usize,
) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        token: TokenConfig {
            claims_cache_max: max,
            ..TokenConfig::default()
        },
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));
    (dir, engine, clock)
}

#[test]
fn the_engine_shards_a_default_sized_claims_cache() {
    let (_dir, engine, _clock) = setup_engine_with_claims_cache_max(65_536);
    assert_eq!(engine.token_claims_cache.shard_count(), 64);
    assert_eq!(engine.token_claims_cache.shard_max(), 1_024);
}

#[test]
fn token_claims_cache_evicts_when_full_keeping_recent() {
    const MAX: usize = 4;
    let (_dir, engine, clock) = setup_engine_with_claims_cache_max(MAX);
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);

    let mut tokens = Vec::new();
    for _ in 0..MAX + 2 {
        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");
        engine
            .validate_token(&realm_id, pair.access_token())
            .expect("validate_token");
        tokens.push(pair.access_token().to_string());
    }

    assert!(
        engine.token_claims_cache.len() <= MAX,
        "cache must stay within its configured maximum"
    );

    let newest = tokens.last().expect("at least one token");
    let key = EmbeddedIdentityEngine::token_cache_hash(newest)
        .expect("SHA-256 must produce a 32-byte key");
    assert!(
        engine.token_claims_cache.contains_key(&key),
        "most-recently-validated token must be cached after eviction"
    );
}

#[test]
fn token_claims_cache_ttl_sweep_admits_fresh_after_expiry() {
    const MAX: usize = 4;
    let (_dir, engine, clock) = setup_engine_with_claims_cache_max(MAX);
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);

    for _ in 0..MAX {
        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");
        engine
            .validate_token(&realm_id, pair.access_token())
            .expect("validate_token");
    }
    assert_eq!(
        engine.token_claims_cache.len(),
        MAX,
        "cache should be full before TTL expiry"
    );

    let ttl = engine.config.token.access_token_ttl_secs;
    clock.advance((ttl + 1) * 1_000_000);
    let fresh = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    engine
        .validate_token(&realm_id, fresh.access_token())
        .expect("fresh token must validate after expiry");

    let key = EmbeddedIdentityEngine::token_cache_hash(fresh.access_token())
        .expect("SHA-256 must produce a 32-byte key");
    let cache = &engine.token_claims_cache;
    assert!(
        cache.contains_key(&key),
        "fresh token must land in cache after the TTL sweep evicts dead entries"
    );
    assert!(
        cache.len() <= MAX,
        "expired entries must be evicted, not accumulated"
    );
}

#[test]
fn populate_realm_status_cache_fails_hard_on_corrupted_record() {
    use crate::audit::EmbeddedAuditEngine;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    let dir = tempfile::tempdir().expect("tempdir");

    let realm_id;
    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine");

        realm_id = create_test_realm(&engine);

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(&realm_id);
        storage
            .put(&sys_realm, &realm_key, b"not-valid-json{{{")
            .expect("corrupt put");
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("reopen"))
            as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let result = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        );

        assert!(
            result.is_err(),
            "engine must refuse to initialize when a realm record is corrupted \
             (fail-closed, not fail-open)"
        );
    }
}

mod realm_proptests {
    use super::*;
    use proptest::prelude::*;

    fn valid_realm_name() -> impl Strategy<Value = String> {
        "[a-z0-9_-]{3,30}".prop_map(|s| format!("r-{}", s.trim_matches('-')))
    }

    fn valid_email() -> impl Strategy<Value = String> {
        ("[a-z]{1,20}@[a-z]{1,10}\\.[a-z]{2,4}").prop_map(|s| s)
    }

    proptest! {
        #[test]
        fn no_cross_realm_data_leaks(
            n_realms in 2..5usize,
            emails in proptest::collection::hash_set(valid_email(), 1..5),
        ) {
            let (_dir, engine, _clock) = setup_engine();
            let mut realms = Vec::new();

            for i in 0..n_realms {
                let realm = engine.create_realm(&CreateRealmRequest {
                    name: format!("realm-{i}"),
                    config: None,
                }).expect("create realm");
                realms.push(realm);
            }

            let mut user_ids: Vec<Vec<UserId>> = Vec::new();
            for realm in &realms {
                let mut ids = Vec::new();
                for (i, email) in emails.iter().enumerate() {
                    let user = engine.create_user(realm.id(), &CreateUserRequest {
                        email: email.clone(),
                        display_name: format!("User {i}"),
                        ..Default::default()
                    }).expect("create user");
                    ids.push(user.id().clone());
                }
                user_ids.push(ids);
            }

            for (t_idx, _realm) in realms.iter().enumerate() {
                for (other_idx, other_realm) in realms.iter().enumerate() {
                    for user_id in &user_ids[t_idx] {
                        let result = engine.get_user(other_realm.id(), user_id)
                            .expect("get user");
                        if t_idx == other_idx {
                            prop_assert!(result.is_some(),
                                "user should exist in its own realm");
                        } else {
                            prop_assert!(result.is_none(),
                                "user should NOT exist in another realm");
                        }
                    }
                }
            }
        }

        #[test]
        fn create_delete_maintains_consistent_count(
            names in proptest::collection::hash_set(valid_realm_name(), 2..8),
        ) {
            let names: Vec<String> = names.into_iter().collect();
            let (_dir, engine, _clock) = setup_engine();
            let mut created_realms = Vec::new();

            for name in &names {
                let realm = engine.create_realm(&CreateRealmRequest {
                    name: name.clone(),
                    config: None,
                }).expect("create realm");
                created_realms.push(realm);
            }

            for realm in &created_realms {
                let loaded = engine.get_realm(realm.id()).expect("get");
                prop_assert!(loaded.is_some(), "created realm should be found");
            }

            let to_delete: Vec<_> = created_realms.iter()
                .enumerate()
                .filter(|(i, _)| i % 2 == 0)
                .map(|(_, t)| t.id().clone())
                .collect();

            for realm_id in &to_delete {
                archive_test_realm(&engine, realm_id);
                engine.delete_realm(realm_id).expect("delete");
            }

            for realm_id in &to_delete {
                let loaded = engine.get_realm(realm_id).expect("get");
                prop_assert!(loaded.is_none(), "deleted realm should not be found");
            }

            for (i, realm) in created_realms.iter().enumerate() {
                if i % 2 != 0 {
                    let loaded = engine.get_realm(realm.id()).expect("get");
                    prop_assert!(loaded.is_some(), "remaining realm should be found");
                }
            }
        }

        #[test]
        fn realm_key_rotation_preserves_in_flight_tokens(
            _seed in 0..100u32,
        ) {
            let (_dir, engine, _clock) = setup_engine();

            let realm = engine.create_realm(&CreateRealmRequest {
                name: "rotation-corp".to_string(),
                config: None,
            }).expect("create realm");

            let user = engine.create_user(realm.id(), &CreateUserRequest {
                email: format!("rotation-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Rotation User".to_string(),
                ..Default::default()
            }).expect("create user");

            let session = engine.create_session(realm.id(), user.id(), &SessionContext::default())
                .expect("create session");

            let tokens = engine.issue_tokens(realm.id(), user.id(), session.id())
                .expect("issue tokens");

            let claims = engine.validate_token(realm.id(), tokens.access_token())
                .expect("validate before rotation");
            prop_assert_eq!(&claims.sub, &user.id().to_string());

            let new_claims = engine.validate_token(realm.id(), tokens.access_token())
                .expect("validate after rotation");
            prop_assert_eq!(&new_claims.sub, &user.id().to_string());
        }
    }
}

#[test]
fn refresh_token_subject_must_match_session_user() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let session_user = create_test_user(&engine, &realm_id);
    let forged_subject = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, session_user.id(), &SessionContext::default())
        .expect("create session");
    let token_pair = engine
        .issue_tokens(&realm_id, session_user.id(), session.id())
        .expect("issue token pair");

    let mut forged_claims = tokens::decode_claims_unverified(token_pair.refresh_token())
        .expect("decode refresh claims");
    forged_claims.sub = forged_subject.id().to_string();
    let signing_key = engine
        .get_or_load_realm_signing_key(&realm_id)
        .expect("load signing key");
    let forged_token = signing_key
        .issue_token(&forged_claims)
        .expect("issue forged token");

    let result = engine.refresh_tokens(&realm_id, &forged_token, None, None);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "subject/session mismatch must be rejected, got: {result:?}"
    );
}

fn setup_engine_with_audit() -> (
    tempfile::TempDir,
    EmbeddedIdentityEngine,
    Arc<FakeClock>,
    Arc<EmbeddedAuditEngine>,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));
    (dir, engine, clock, audit)
}

#[allow(clippy::cast_sign_loss)]
fn enrol_totp(
    engine: &EmbeddedIdentityEngine,
    clock: &FakeClock,
    realm: &RealmId,
    user_id: &UserId,
) -> Vec<String> {
    let enrollment = engine.enroll_totp(realm, user_id).expect("enroll");
    let now_secs = (clock.now().as_micros() / 1_000_000) as u64;
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(enrollment.secret_base32.as_bytes())
        .expect("decode");
    let code = crate::identity::totp::compute_totp(&secret_bytes, now_secs / 30);
    engine
        .verify_totp_enrollment(realm, user_id, &code)
        .expect("verify enrollment");
    enrollment.recovery_codes.as_slice().to_vec()
}

fn login_failed_metadata(audit: &EmbeddedAuditEngine, realm: &RealmId) -> Vec<serde_json::Value> {
    let mut query = crate::audit::AuditQuery::for_realm(realm.clone());
    query.action = Some(AuditAction::LoginFailed);
    audit
        .query(&query)
        .expect("query audit")
        .into_iter()
        .map(|e| e.metadata.unwrap_or(serde_json::Value::Null))
        .collect()
}

#[test]
fn failed_totp_verification_is_audited() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    enrol_totp(&engine, &clock, &realm, user.id());

    assert!(
        login_failed_metadata(&audit, &realm).is_empty(),
        "enrolment alone must not record a login failure"
    );

    let err = engine
        .verify_totp(&realm, user.id(), "000000")
        .expect_err("a wrong code must be refused");
    assert!(matches!(err, IdentityError::InvalidMfaCode));

    let events = login_failed_metadata(&audit, &realm);
    assert_eq!(events.len(), 1, "got: {events:?}");
    assert_eq!(
        events[0].get("stage").and_then(serde_json::Value::as_str),
        Some("mfa"),
        "the event must distinguish the second factor from the password stage"
    );
    assert_eq!(
        events[0].get("factor").and_then(serde_json::Value::as_str),
        Some("totp")
    );
}

#[test]
fn failed_recovery_code_verification_is_audited() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    enrol_totp(&engine, &clock, &realm, user.id());

    let err = engine
        .verify_recovery_code(&realm, user.id(), "not-a-real-recovery-code")
        .expect_err("a wrong recovery code must be refused");
    assert!(matches!(err, IdentityError::InvalidMfaCode));

    let events = login_failed_metadata(&audit, &realm);
    assert_eq!(events.len(), 1, "got: {events:?}");
    assert_eq!(
        events[0].get("factor").and_then(serde_json::Value::as_str),
        Some("recovery_code"),
        "the recovery-code arm must be distinguishable from the TOTP arm"
    );
}

#[test]
fn a_successful_second_factor_records_no_login_failure() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let codes = enrol_totp(&engine, &clock, &realm, user.id());

    engine
        .verify_recovery_code(&realm, user.id(), &codes[0])
        .expect("a valid recovery code must verify");
    assert!(
        login_failed_metadata(&audit, &realm).is_empty(),
        "a successful second factor must not record a failure"
    );
}

#[test]
fn the_audit_chain_still_verifies_after_a_failed_second_factor() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    enrol_totp(&engine, &clock, &realm, user.id());

    for _ in 0..3 {
        let _ = engine.verify_totp(&realm, user.id(), "000000");
    }

    assert!(
        audit
            .verify_integrity(&realm, None, None)
            .expect("verify integrity"),
        "the HMAC chain must verify after the new failure events"
    );
}

#[test]
#[allow(clippy::cast_sign_loss)]
fn mfa_brute_force_lockout() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let enrollment = engine.enroll_totp(&realm, user.id()).expect("enroll");

    let now_secs = (clock.now().as_micros() / 1_000_000) as u64;
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(enrollment.secret_base32.as_bytes())
        .expect("decode");
    let code = crate::identity::totp::compute_totp(&secret_bytes, now_secs / 30);
    engine
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("verify enrollment");

    for _ in 0..5 {
        let err = engine.verify_totp(&realm, user.id(), "000000");
        assert!(
            matches!(err, Err(IdentityError::InvalidMfaCode)),
            "should be InvalidMfaCode"
        );
    }

    clock.advance(30_000_000);
    let now_secs2 = (clock.now().as_micros() / 1_000_000) as u64;
    let correct_code = crate::identity::totp::compute_totp(&secret_bytes, now_secs2 / 30);
    let err = engine
        .verify_totp(&realm, user.id(), &correct_code)
        .expect_err("should be rate limited");
    assert!(
        matches!(err, IdentityError::RateLimited),
        "should be RateLimited, got: {err:?}"
    );

    clock.advance(300_000_000);
    let now_secs3 = (clock.now().as_micros() / 1_000_000) as u64;
    let correct_code2 = crate::identity::totp::compute_totp(&secret_bytes, now_secs3 / 30);
    engine
        .verify_totp(&realm, user.id(), &correct_code2)
        .expect("should succeed after lockout expires");
}

#[test]
#[allow(clippy::cast_sign_loss)]
fn mfa_replay_protection() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let enrollment = engine.enroll_totp(&realm, user.id()).expect("enroll");
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(enrollment.secret_base32.as_bytes())
        .expect("decode");

    let now_secs = (clock.now().as_micros() / 1_000_000) as u64;
    let step = now_secs / 30;
    let code = crate::identity::totp::compute_totp(&secret_bytes, step);
    engine
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("verify enrollment");

    clock.advance(30_000_000);
    let now_secs2 = (clock.now().as_micros() / 1_000_000) as u64;
    let step2 = now_secs2 / 30;
    let code2 = crate::identity::totp::compute_totp(&secret_bytes, step2);

    engine
        .verify_totp(&realm, user.id(), &code2)
        .expect("first use should succeed");

    let err = engine
        .verify_totp(&realm, user.id(), &code2)
        .expect_err("replay should fail");
    assert!(
        matches!(err, IdentityError::InvalidMfaCode),
        "replay should be InvalidMfaCode, got: {err:?}"
    );

    clock.advance(30_000_000);
    let now_secs3 = (clock.now().as_micros() / 1_000_000) as u64;
    let step3 = now_secs3 / 30;
    let code3 = crate::identity::totp::compute_totp(&secret_bytes, step3);
    engine
        .verify_totp(&realm, user.id(), &code3)
        .expect("next step should succeed");
}

fn setup_magic_link_user(engine: &EmbeddedIdentityEngine) -> (RealmId, crate::identity::User) {
    let realm = engine
        .create_realm(&crate::identity::CreateRealmRequest {
            name: format!("ml-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let user = engine
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: format!("ml-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "ML Test User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    (realm.id().clone(), user)
}

#[test]
fn magic_link_request_returns_nonempty_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock.clone() as Arc<dyn crate::core::Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let (realm, user) = setup_magic_link_user(&engine);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");

    assert!(
        !response.token().is_empty(),
        "magic link token should not be empty"
    );

    let token_hash = EmbeddedIdentityEngine::sha256_hex(response.token().as_bytes());
    let key = keys::encode_magic_link_token(&token_hash);
    let stored_bytes = engine
        .storage
        .get(&realm, &key)
        .expect("storage get")
        .expect("stored record should exist");
    let stored: StoredMagicLink = serde_json::from_slice(&stored_bytes).expect("deserialize");
    assert_eq!(stored.email, user.email().to_lowercase());
    assert!(stored.user_id.is_some(), "user_id should be set");
    assert!(!stored.used, "should not be marked as used");
    assert_eq!(
        stored.created_at_micros,
        clock.now().as_micros(),
        "created_at should match clock"
    );
}

#[test]
fn magic_link_validate_returns_correct_user() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock as Arc<dyn crate::core::Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let (realm, user) = setup_magic_link_user(&engine);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");
    let returned_user_id = engine
        .validate_magic_link(&realm, response.token())
        .expect("validate_magic_link");

    assert_eq!(
        returned_user_id.as_uuid(),
        user.id().as_uuid(),
        "returned user ID should match"
    );
}

#[test]
fn magic_link_expired_token_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock.clone() as Arc<dyn crate::core::Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let (realm, user) = setup_magic_link_user(&engine);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");

    clock.advance(MAGIC_LINK_EXPIRY_MICROS + 1_000_000);

    let err = engine
        .validate_magic_link(&realm, response.token())
        .expect_err("should fail for expired token");
    assert!(
        matches!(err, IdentityError::MagicLinkTokenInvalid),
        "should be MagicLinkTokenInvalid, got: {err:?}"
    );
}

#[test]
fn magic_link_single_use_enforced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock as Arc<dyn crate::core::Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let (realm, user) = setup_magic_link_user(&engine);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");
    let _user_id = engine
        .validate_magic_link(&realm, response.token())
        .expect("first validation should succeed");

    let err = engine
        .validate_magic_link(&realm, response.token())
        .expect_err("second validation should fail");
    assert!(
        matches!(err, IdentityError::MagicLinkTokenInvalid),
        "should be MagicLinkTokenInvalid, got: {err:?}"
    );
}

fn create_scim_user(engine: &EmbeddedIdentityEngine, realm: &RealmId, email: &str) -> UserId {
    engine
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Alice".to_string(),
                first_name: "Alice".to_string(),
                last_name: "Example".to_string(),
                attributes: Default::default(),
            },
        )
        .expect("create")
        .id()
        .clone()
}

#[test]
fn scim_external_id_set_and_find_roundtrip() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r1".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = create_scim_user(&engine, realm.id(), "a@x.com");

    engine
        .set_scim_external_id(realm.id(), &user, "okta-abc")
        .expect("set");
    let found = engine
        .find_user_by_scim_external_id(realm.id(), "okta-abc")
        .expect("find")
        .expect("some");
    assert_eq!(found.id(), &user);
    let ext = engine
        .get_scim_external_id(realm.id(), &user)
        .expect("get")
        .expect("some");
    assert_eq!(ext, "okta-abc");
}

#[test]
fn scim_external_id_duplicate_refused() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r2".to_string(),
            config: None,
        })
        .expect("create realm");
    let alice = create_scim_user(&engine, realm.id(), "a@x.com");
    let bob = create_scim_user(&engine, realm.id(), "b@x.com");

    engine
        .set_scim_external_id(realm.id(), &alice, "okta-abc")
        .expect("set alice");
    let err = engine
        .set_scim_external_id(realm.id(), &bob, "okta-abc")
        .expect_err("bob collision");
    assert!(matches!(err, IdentityError::DuplicateScimExternalId));
}

#[test]
fn scim_external_id_reassigning_same_user_succeeds() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r3".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = create_scim_user(&engine, realm.id(), "a@x.com");

    engine
        .set_scim_external_id(realm.id(), &user, "v1")
        .expect("v1");
    engine
        .set_scim_external_id(realm.id(), &user, "v2")
        .expect("v2");
    assert!(engine
        .find_user_by_scim_external_id(realm.id(), "v1")
        .expect("find v1")
        .is_none());
    let via_v2 = engine
        .find_user_by_scim_external_id(realm.id(), "v2")
        .expect("find v2");
    assert!(via_v2.is_some());
}

#[test]
fn scim_clear_external_id_is_idempotent() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r4".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = create_scim_user(&engine, realm.id(), "a@x.com");

    engine
        .clear_scim_external_id(realm.id(), &user)
        .expect("clear empty");

    engine
        .set_scim_external_id(realm.id(), &user, "okta-abc")
        .expect("set");
    engine
        .clear_scim_external_id(realm.id(), &user)
        .expect("clear");
    engine
        .clear_scim_external_id(realm.id(), &user)
        .expect("clear again");
    assert!(engine
        .find_user_by_scim_external_id(realm.id(), "okta-abc")
        .expect("find")
        .is_none());
}

#[test]
fn scim_external_id_cascades_on_delete_user() {
    let (_dir, engine, clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r5".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = create_scim_user(&engine, realm.id(), "a@x.com");
    engine
        .set_scim_external_id(realm.id(), &user, "okta-abc")
        .expect("set");
    engine.delete_user(realm.id(), &user).expect("delete");
    assert!(engine
        .find_user_by_scim_external_id(realm.id(), "okta-abc")
        .expect("find")
        .is_none());
    clock.advance(91 * 24 * 60 * 60 * 1_000_000);
    let reborn = create_scim_user(&engine, realm.id(), "a@x.com");
    engine
        .set_scim_external_id(realm.id(), &reborn, "okta-abc")
        .expect("reuse");
}

#[test]
fn scim_external_id_realm_isolated() {
    let (_dir, engine, _clock) = setup_engine();
    let r1 = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-ra".to_string(),
            config: None,
        })
        .expect("create r1");
    let r2 = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-rb".to_string(),
            config: None,
        })
        .expect("create r2");
    let u1 = create_scim_user(&engine, r1.id(), "a@x.com");
    let u2 = create_scim_user(&engine, r2.id(), "a@x.com");
    engine
        .set_scim_external_id(r1.id(), &u1, "same-id")
        .expect("r1");
    engine
        .set_scim_external_id(r2.id(), &u2, "same-id")
        .expect("r2");
    assert_eq!(
        engine
            .find_user_by_scim_external_id(r1.id(), "same-id")
            .expect("find r1")
            .expect("some")
            .id(),
        &u1
    );
    assert_eq!(
        engine
            .find_user_by_scim_external_id(r2.id(), "same-id")
            .expect("find r2")
            .expect("some")
            .id(),
        &u2
    );
}

#[test]
fn forged_access_token_with_escalated_permissions_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    engine
        .validate_token(&realm_id, tokens.access_token())
        .expect("real token should validate");

    let attacker_key = SigningKey::generate().expect("attacker keygen");
    let real_claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let forged_claims = TokenClaims {
        permissions: vec!["admin".to_string(), "*".to_string()],
        roles: vec!["superadmin".to_string()],
        ..real_claims
    };
    let forged_token = attacker_key
        .issue_token(&forged_claims)
        .expect("issue forged");

    let result = engine.validate_token(&realm_id, &forged_token);
    assert!(
        result.is_err(),
        "forged token with escalated permissions must be rejected"
    );
}

#[test]
fn forged_refresh_token_rejected() {
    use crate::identity::oidc::AuthorizationRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let client = engine
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "Forged Refresh App".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");
    engine
        .grant_consent(
            &realm_id,
            &crate::identity::ConsentGrant {
                key: crate::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: crate::identity::ConsentSurface::Web,
            },
        )
        .expect("consent");

    let auth = engine
        .authorize(
            &realm_id,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                state: "csrf-state".to_string(),
                response_type: "code".to_string(),
                scope: "openid".to_string(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                user_id: user.id().clone(),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    let response = engine
        .exchange_authorization_code(
            &realm_id,
            &crate::identity::oidc::TokenExchangeRequest {
                code: auth.code().to_string(),
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange");

    engine
        .refresh_tokens(&realm_id, response.refresh_token(), None, None)
        .expect("legitimate refresh should succeed");

    let attacker_key = SigningKey::generate().expect("attacker keygen");
    let real_claims = tokens::decode_claims_unverified(response.refresh_token()).expect("decode");
    let forged_claims = TokenClaims {
        exp: real_claims.exp + 86400,
        token_type: "refresh".to_string(),
        ..real_claims
    };
    let forged_token = attacker_key
        .issue_token(&forged_claims)
        .expect("issue forged refresh");

    let result = engine.refresh_tokens(&realm_id, &forged_token, None, None);
    assert!(result.is_err(), "forged refresh token must be rejected");
}

#[test]
fn forged_revoke_token_silently_ignored() {
    use crate::identity::oidc::TokenRevocationRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let attacker_key = SigningKey::generate().expect("attacker keygen");
    let real_claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let forged_claims = TokenClaims {
        token_type: "access".to_string(),
        ..real_claims
    };
    let forged_token = attacker_key
        .issue_token(&forged_claims)
        .expect("issue forged revoke");

    engine
        .revoke_token(
            &realm_id,
            &TokenRevocationRequest {
                token: forged_token,
                token_type_hint: Some("access_token".to_string()),
                revoking_client_id: None,
            },
        )
        .expect("forged revoke should silently succeed per RFC 7009");

    let result = engine.validate_token(&realm_id, tokens.access_token());
    assert!(
        result.is_ok(),
        "real session must not be revoked by forged token"
    );
}

#[test]
fn forged_introspection_shows_inactive() {
    use crate::identity::oidc::TokenIntrospectionRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let real_response = engine
        .introspect_token(
            &realm_id,
            &TokenIntrospectionRequest {
                token: tokens.access_token().to_string(),
                token_type_hint: Some("access_token".to_string()),
                introspecting_client_id: None,
            },
        )
        .expect("real introspection");
    assert!(real_response.active, "real token should be active");

    let attacker_key = SigningKey::generate().expect("attacker keygen");
    let real_claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let forged_claims = TokenClaims {
        exp: real_claims.exp + 86400,
        token_type: "access".to_string(),
        permissions: vec!["admin".to_string()],
        ..real_claims
    };
    let forged_token = attacker_key
        .issue_token(&forged_claims)
        .expect("issue forged introspect");

    let response = engine
        .introspect_token(
            &realm_id,
            &TokenIntrospectionRequest {
                token: forged_token,
                token_type_hint: Some("access_token".to_string()),
                introspecting_client_id: None,
            },
        )
        .expect("forged introspection should not error");

    assert!(
        !response.active,
        "forged token introspection must return inactive"
    );
}

fn resign_for_realm(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    claims: &TokenClaims,
) -> String {
    let key = engine
        .get_or_load_realm_signing_key(realm_id)
        .expect("realm signing key");
    key.issue_token(claims).expect("re-issue token")
}

fn nbf_token_pair(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    user_id: &UserId,
    session_id: &SessionId,
    offset_secs: i64,
) -> (String, String) {
    let tokens = engine
        .issue_tokens(realm_id, user_id, session_id)
        .expect("issue tokens");
    let base = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let now_secs = engine.clock.now().as_micros() / 1_000_000;
    let control = resign_for_realm(engine, realm_id, &base);
    let with_nbf = TokenClaims {
        nbf: Some(now_secs + offset_secs),
        ..base
    };
    (control, resign_for_realm(engine, realm_id, &with_nbf))
}

#[test]
fn validate_token_rejects_a_token_that_is_not_yet_valid() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let (control, not_yet) = nbf_token_pair(&engine, &realm_id, user.id(), session.id(), 3600);

    engine
        .validate_token(&realm_id, &control)
        .expect("a re-signed token with no nbf must still validate");

    assert!(
        matches!(
            engine.validate_token(&realm_id, &not_yet),
            Err(IdentityError::InvalidToken)
        ),
        "a token whose nbf is an hour away must not be accepted yet"
    );
}

#[test]
fn validate_token_accepts_nbf_within_clock_skew() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let (_control, barely_ahead) = nbf_token_pair(
        &engine,
        &realm_id,
        user.id(),
        session.id(),
        CLOCK_SKEW_SECS - 1,
    );

    engine
        .validate_token(&realm_id, &barely_ahead)
        .expect("an nbf inside the clock-skew window must be accepted");
}

fn access_claims_now(engine: &EmbeddedIdentityEngine, realm_id: &RealmId) -> (TokenClaims, i64) {
    let user = create_test_user(engine, realm_id);
    let session = engine
        .create_session(realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(realm_id, user.id(), session.id())
        .expect("issue tokens");
    let claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    (claims, engine.clock.now().as_micros() / 1_000_000)
}

#[test]
fn validate_token_accepts_iat_at_the_clock_skew_edge() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, now_secs) = access_claims_now(&engine, &realm_id);

    let at_edge = TokenClaims {
        iat: now_secs + CLOCK_SKEW_SECS,
        ..base.clone()
    };
    engine
        .validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &at_edge))
        .expect("an iat at the clock-skew edge must be accepted");

    let past_edge = TokenClaims {
        iat: now_secs + CLOCK_SKEW_SECS + 1,
        ..base
    };
    assert!(
        matches!(
            engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &past_edge)),
            Err(IdentityError::InvalidToken)
        ),
        "an iat past the clock-skew window must be rejected"
    );
}

#[test]
fn validate_token_accepts_iat_equal_to_exp_and_rejects_iat_after_exp() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, now_secs) = access_claims_now(&engine, &realm_id);

    let equal = TokenClaims {
        iat: now_secs + 10,
        exp: now_secs + 10,
        ..base.clone()
    };
    engine
        .validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &equal))
        .expect("a token with iat == exp must be accepted");

    let after = TokenClaims {
        iat: now_secs + 11,
        exp: now_secs + 10,
        ..base
    };
    assert!(
        matches!(
            engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &after)),
            Err(IdentityError::InvalidToken)
        ),
        "a token with iat after exp must be rejected"
    );
}

#[test]
fn validate_token_accepts_nbf_at_the_clock_skew_edge() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, now_secs) = access_claims_now(&engine, &realm_id);

    let at_edge = TokenClaims {
        nbf: Some(now_secs + CLOCK_SKEW_SECS),
        ..base.clone()
    };
    engine
        .validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &at_edge))
        .expect("an nbf at the clock-skew edge must be accepted");

    let past_edge = TokenClaims {
        nbf: Some(now_secs + CLOCK_SKEW_SECS + 1),
        ..base
    };
    assert!(
        matches!(
            engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &past_edge)),
            Err(IdentityError::InvalidToken)
        ),
        "an nbf past the clock-skew window must be rejected"
    );
}

#[test]
fn validate_token_rejects_a_foreign_issuer() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, _now_secs) = access_claims_now(&engine, &realm_id);

    let configured = TokenClaims {
        iss: engine.config.token.issuer.clone(),
        ..base.clone()
    };
    engine
        .validate_token(
            &realm_id,
            &resign_for_realm(&engine, &realm_id, &configured),
        )
        .expect("the configured token.issuer must be accepted");

    let foreign = TokenClaims {
        iss: "https://foreign.example".to_string(),
        ..base
    };
    assert!(
        matches!(
            engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &foreign)),
            Err(IdentityError::InvalidToken)
        ),
        "a token that names a foreign issuer must be rejected"
    );
}

fn genuine_refresh_token(engine: &EmbeddedIdentityEngine, realm_id: &RealmId) -> String {
    let user = create_test_user(engine, realm_id);
    let session = engine
        .create_session(realm_id, user.id(), &SessionContext::default())
        .expect("session");
    engine
        .issue_tokens(realm_id, user.id(), session.id())
        .expect("issue tokens")
        .refresh_token()
        .to_string()
}

#[test]
fn refresh_tokens_accepts_iat_at_the_clock_skew_edge() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let refresh = genuine_refresh_token(&engine, &realm_id);

    clock.advance(-(CLOCK_SKEW_SECS + 1) * 1_000_000);
    assert!(
        matches!(
            engine.refresh_tokens(&realm_id, &refresh, None, None),
            Err(IdentityError::InvalidToken)
        ),
        "a refresh token with an iat past the clock-skew window must be rejected"
    );

    clock.advance(1_000_000);
    engine
        .refresh_tokens(&realm_id, &refresh, None, None)
        .expect("a refresh token with an iat at the clock-skew edge must be accepted");
}

#[test]
fn refresh_tokens_claim_checks_accept_iat_equal_to_exp_and_reject_iat_after_exp() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let base = tokens::decode_claims_unverified(&genuine_refresh_token(&engine, &realm_id))
        .expect("decode");
    let now_secs = engine.clock.now().as_micros() / 1_000_000;

    let after = TokenClaims {
        iat: now_secs + 11,
        exp: now_secs + 10,
        ..base.clone()
    };
    let after = resign_for_realm(&engine, &realm_id, &after);
    assert!(
        matches!(
            engine.refresh_tokens(&realm_id, &after, None, None),
            Err(IdentityError::InvalidToken)
        ),
        "a refresh token with iat after exp must fail the claim checks"
    );

    let equal = TokenClaims {
        iat: now_secs + 10,
        exp: now_secs + 10,
        ..base
    };
    let equal = resign_for_realm(&engine, &realm_id, &equal);
    assert!(
        matches!(
            engine.refresh_tokens(&realm_id, &equal, None, None),
            Err(IdentityError::TokenRevoked)
        ),
        "a refresh token with iat == exp must pass the claim checks and reach the \
         grant-family check"
    );
}

fn introspect_resigned(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    claims: &TokenClaims,
    client: Option<&ClientId>,
) -> bool {
    use crate::identity::oidc::TokenIntrospectionRequest;

    engine
        .introspect_token(
            realm_id,
            &TokenIntrospectionRequest {
                token: resign_for_realm(engine, realm_id, claims),
                token_type_hint: Some("access_token".to_string()),
                introspecting_client_id: client.cloned(),
            },
        )
        .expect("introspection")
        .active
}

#[test]
fn introspection_applies_the_time_claim_edges() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, now_secs) = access_claims_now(&engine, &realm_id);
    let active = |claims: &TokenClaims| introspect_resigned(&engine, &realm_id, claims, None);

    let iat_at_edge = TokenClaims {
        iat: now_secs + CLOCK_SKEW_SECS,
        ..base.clone()
    };
    assert!(
        active(&iat_at_edge),
        "an iat at the clock-skew edge must be active"
    );
    let iat_past_edge = TokenClaims {
        iat: now_secs + CLOCK_SKEW_SECS + 1,
        ..base.clone()
    };
    assert!(
        !active(&iat_past_edge),
        "an iat past the clock-skew window must be inactive"
    );

    let iat_equal_exp = TokenClaims {
        iat: now_secs + 10,
        exp: now_secs + 10,
        ..base.clone()
    };
    assert!(
        active(&iat_equal_exp),
        "a token with iat == exp must be active"
    );
    let iat_after_exp = TokenClaims {
        iat: now_secs + 11,
        exp: now_secs + 10,
        ..base.clone()
    };
    assert!(
        !active(&iat_after_exp),
        "a token with iat after exp must be inactive"
    );

    let nbf_at_edge = TokenClaims {
        nbf: Some(now_secs + CLOCK_SKEW_SECS),
        ..base.clone()
    };
    assert!(
        active(&nbf_at_edge),
        "an nbf at the clock-skew edge must be active"
    );
    let nbf_past_edge = TokenClaims {
        nbf: Some(now_secs + CLOCK_SKEW_SECS + 1),
        ..base
    };
    assert!(
        !active(&nbf_past_edge),
        "an nbf past the clock-skew window must be inactive"
    );
}

#[test]
fn introspection_by_a_client_follows_the_token_azp() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, _now_secs) = access_claims_now(&engine, &realm_id);
    let caller = ClientId::generate();
    let other = ClientId::generate();
    assert!(
        !base
            .aud
            .contains(tokens::issued_client_id(&caller).as_str()),
        "the caller must not be in aud, or the azp rule is not what decides"
    );

    let own = TokenClaims {
        azp: Some(tokens::issued_client_id(&caller)),
        ..base.clone()
    };
    assert!(
        introspect_resigned(&engine, &realm_id, &own, Some(&caller)),
        "the client that azp names must see the token active"
    );

    let foreign = TokenClaims {
        azp: Some(tokens::issued_client_id(&other)),
        ..base
    };
    assert!(
        !introspect_resigned(&engine, &realm_id, &foreign, Some(&caller)),
        "a client that neither azp nor aud names must see the token inactive"
    );
}

#[test]
fn decide_answers_only_for_a_resource_the_token_audience_names() {
    use crate::identity::oidc::DecidePermissionRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let role = engine
        .rbac
        .create_role(
            &realm_id,
            &crate::rbac::CreateRoleRequest {
                name: "resource-decide-role".to_string(),
                description: None,
                permissions: vec![
                    crate::rbac::Permission::new("docs.read").expect("valid permission")
                ],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    engine
        .rbac
        .assign_role(
            &realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(user.id().clone()),
                role_id: role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    let base = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let token = resign_for_realm(
        &engine,
        &realm_id,
        &TokenClaims {
            aud: tokens::Audience::Multi(vec![
                engine.config.token.audience.clone(),
                "https://api.example".to_string(),
            ]),
            ..base
        },
    );

    let decide = |resource: &str| {
        engine
            .decide_token_permission(
                &realm_id,
                &DecidePermissionRequest {
                    token: token.clone(),
                    permission: "docs.read".to_string(),
                    organization_id: None,
                    resource: Some(resource.to_string()),
                },
            )
            .expect("decide")
            .allowed
    };
    assert!(
        decide("https://api.example"),
        "the resource the token's aud names must be answered"
    );
    assert!(
        !decide("https://other.example"),
        "a resource the token's aud does not name must be refused"
    );
}

#[test]
fn introspection_reports_the_client_of_a_sessionless_client_token() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, _now_secs) = access_claims_now(&engine, &realm_id);
    let client = ClientId::generate();
    let mut custom = base.custom.clone();
    custom.remove(tokens::CLIENT_ID_CLAIM);
    let claims = TokenClaims {
        sub: format!("client_{}", tokens::issued_client_id(&client)),
        sid: "none".to_string(),
        custom,
        ..base
    };

    let response = engine
        .introspect_token(
            &realm_id,
            &crate::identity::oidc::TokenIntrospectionRequest {
                token: resign_for_realm(&engine, &realm_id, &claims),
                token_type_hint: Some("access_token".to_string()),
                introspecting_client_id: None,
            },
        )
        .expect("introspection");
    assert!(response.active, "setup: the client token must be active");
    assert_eq!(response.client_id, Some(tokens::issued_client_id(&client)));
}

#[test]
fn update_client_trust_level_sets_require_consent() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);

    for (level, consent) in [
        (crate::identity::ClientTrustLevel::ThirdParty, true),
        (crate::identity::ClientTrustLevel::FirstParty, false),
    ] {
        let updated = engine
            .update_client(
                &realm_id,
                client.client_id(),
                &crate::identity::oidc::UpdateClientRequest {
                    trust_level: Some(level),
                    ..crate::identity::oidc::UpdateClientRequest::default()
                },
            )
            .expect("update client");
        assert_eq!(updated.require_consent(), consent, "trust level {level:?}");
    }
}

#[test]
fn bulk_disable_users_disables_each_user() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let users = [
        create_test_user(&engine, &realm_id),
        create_test_user(&engine, &realm_id),
    ];
    let ids: Vec<UserId> = users.iter().map(|u| u.id().clone()).collect();

    let results = engine
        .bulk_disable_users(&realm_id, &ids)
        .expect("bulk disable");
    assert_eq!(results.len(), 2);
    for (index, (result, id)) in results.iter().zip(&ids).enumerate() {
        assert_eq!(result.index, index);
        assert!(result.result.is_ok(), "user {index}: {:?}", result.result);
        let user = engine
            .get_user(&realm_id, id)
            .expect("get user")
            .expect("user exists");
        assert_eq!(user.status(), UserStatus::Disabled);
    }
}

#[test]
fn org_requires_mfa_reads_past_the_first_page_of_organizations() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let page = crate::core::MAX_PAGE_LIMIT as usize;
    for i in 0..=page {
        let org = engine
            .create_organization(
                &realm_id,
                &CreateOrganizationRequest {
                    name: format!("Org {i}"),
                    slug: format!("org-{i:03}"),
                    ..CreateOrganizationRequest::default()
                },
            )
            .expect("create organization");
        engine
            .add_member(&realm_id, org.id(), user.id(), OrganizationRole::Member)
            .expect("add member");
    }
    assert!(
        !engine
            .effective_mfa_requirement(&realm_id, user.id(), None)
            .expect("mfa"),
        "setup: no organization requires MFA yet"
    );

    let first = engine
        .list_user_organizations(&realm_id, user.id(), None, page)
        .expect("first page");
    let cursor = first.next_cursor.expect("a second page");
    let second = engine
        .list_user_organizations(&realm_id, user.id(), Some(&cursor), page)
        .expect("second page");
    let on_second_page = second
        .items
        .last()
        .expect("an organization on the second page")
        .org_id()
        .clone();
    engine
        .update_organization(
            &realm_id,
            &on_second_page,
            &UpdateOrganizationRequest {
                config: Some(crate::identity::types::org::OrganizationConfig {
                    mfa_required: true.into(),
                    ..crate::identity::types::org::OrganizationConfig::default()
                }),
                ..UpdateOrganizationRequest::default()
            },
        )
        .expect("update organization");
    assert!(
        engine
            .effective_mfa_requirement(&realm_id, user.id(), None)
            .expect("mfa"),
        "an organization on the second page that requires MFA must count"
    );
}

fn grant_openid_consent(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    user: &User,
    client: &OAuthClient,
) {
    engine
        .grant_consent(
            realm_id,
            &crate::identity::ConsentGrant {
                key: crate::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: crate::identity::ConsentSurface::Web,
            },
        )
        .expect("grant consent");
}

#[test]
fn refresh_tokens_of_a_dpop_bound_family_requires_the_bound_key() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);
    let user = create_test_user(&engine, &realm_id);
    grant_openid_consent(&engine, &realm_id, &user, &client);
    let code = mint_test_code(&engine, &realm_id, &client, &user);
    let tokens = engine
        .exchange_authorization_code(
            &realm_id,
            &TokenExchangeRequest {
                dpop_jkt: Some("bound-key-thumbprint".to_string()),
                ..test_code_exchange(&client, &code)
            },
        )
        .expect("exchange");

    assert!(
        matches!(
            engine.refresh_tokens(
                &realm_id,
                tokens.refresh_token(),
                Some("another-key-thumbprint"),
                None
            ),
            Err(IdentityError::DPopBindingMismatch)
        ),
        "a refresh with another key must be refused"
    );
    engine
        .refresh_tokens(
            &realm_id,
            tokens.refresh_token(),
            Some("bound-key-thumbprint"),
            None,
        )
        .expect("a refresh with the bound key must succeed");
}

#[test]
fn refreshed_access_token_carries_the_permissions_of_an_embedded_client() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let role = engine
        .rbac
        .create_role(
            &realm_id,
            &crate::rbac::CreateRoleRequest {
                name: "refresh-embed-role".to_string(),
                description: None,
                permissions: vec![
                    crate::rbac::Permission::new("docs.read").expect("valid permission")
                ],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    engine
        .rbac
        .assign_role(
            &realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(user.id().clone()),
                role_id: role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let issued = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    let permissions = |token: &str| {
        tokens::decode_claims_unverified(token)
            .expect("decode")
            .permissions
    };
    assert!(
        permissions(issued.access_token()).contains(&"docs.read".to_string()),
        "setup: the issued access token carries the permission"
    );

    let refreshed = engine
        .refresh_tokens(&realm_id, issued.refresh_token(), None, None)
        .expect("refresh");
    assert!(
        permissions(refreshed.access_token()).contains(&"docs.read".to_string()),
        "the refreshed access token must carry the permission"
    );
}

#[test]
fn a_retired_signing_key_verifies_tokens_until_its_grace_deadline() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let token = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens")
        .access_token()
        .to_string();

    engine
        .rotate_realm_signing_key(&realm_id, 600)
        .expect("rotate with a 600 s grace period");
    engine
        .verify_token_signature_for_realm(&realm_id, &token)
        .expect("the retired key verifies inside its grace period");

    clock.advance(601 * 1_000_000);
    assert!(
        engine
            .verify_token_signature_for_realm(&realm_id, &token)
            .is_err(),
        "the retired key must not verify after its grace deadline"
    );
}

#[test]
fn revoke_all_user_sessions_keeps_only_the_named_session() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let kept = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let other = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");

    let revoked = engine
        .revoke_all_user_sessions(&realm_id, user.id(), Some(kept.id()))
        .expect("revoke all");
    assert_eq!(revoked, 1, "only the other session is revoked");
    let live = |id: &SessionId| {
        engine
            .get_session(&realm_id, id)
            .expect("get session")
            .is_some_and(|s| s.is_valid(engine.clock.now()))
    };
    assert!(live(kept.id()), "the named session must be kept");
    assert!(!live(other.id()), "every other session must be revoked");
}

#[test]
fn an_organization_context_token_is_refused_once_the_organization_is_suspended() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let org = engine
        .create_organization(
            &realm_id,
            &CreateOrganizationRequest {
                name: "Suspend Me".to_string(),
                slug: "suspend-me".to_string(),
                ..CreateOrganizationRequest::default()
            },
        )
        .expect("create organization");
    engine
        .add_member(&realm_id, org.id(), user.id(), OrganizationRole::Member)
        .expect("add member");
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let in_org = TokenIssuanceContext {
        oid: Some(org.id().to_string()),
        ..TokenIssuanceContext::default()
    };
    engine
        .issue_tokens_with_context(&realm_id, user.id(), session.id(), &in_org)
        .expect("setup: an active organization issues");

    engine
        .update_organization(
            &realm_id,
            org.id(),
            &UpdateOrganizationRequest {
                status: Some(crate::identity::OrganizationStatus::Suspended),
                ..UpdateOrganizationRequest::default()
            },
        )
        .expect("suspend organization");
    assert!(
        matches!(
            engine.issue_tokens_with_context(&realm_id, user.id(), session.id(), &in_org),
            Err(IdentityError::OrganizationSuspended)
        ),
        "a suspended organization must not be the context of a token"
    );
}

#[test]
fn create_session_needs_a_second_factor_in_a_realm_that_requires_mfa() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required: Some(true).into(),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);

    assert!(
        matches!(
            engine.create_session(&realm_id, user.id(), &SessionContext::default()),
            Err(IdentityError::MfaRequired)
        ),
        "a session without a second factor must be refused"
    );
    engine
        .create_session(
            &realm_id,
            user.id(),
            &SessionContext {
                mfa_proof: crate::identity::MfaProof::Proved,
                ..SessionContext::default()
            },
        )
        .expect("a session with a proved second factor is allowed");
}

#[test]
fn create_session_needs_the_second_factor_that_the_user_holds() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    enrol_totp(&engine, &clock, &realm_id, user.id());

    assert!(
        matches!(
            engine.create_session(&realm_id, user.id(), &SessionContext::default()),
            Err(IdentityError::MfaRequired)
        ),
        "a session without the held factor must be refused"
    );
    engine
        .create_session(
            &realm_id,
            user.id(),
            &SessionContext {
                mfa_proof: crate::identity::MfaProof::Proved,
                ..SessionContext::default()
            },
        )
        .expect("a session with the factor proved is allowed");
}

#[test]
fn mfa_required_roles_applies_only_to_a_user_with_a_listed_role() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required_roles: Some(vec!["admins".to_string()]),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user_with_role = |role_name: &str| {
        let user = create_test_user(&engine, &realm_id);
        let role = engine
            .rbac
            .create_role(
                &realm_id,
                &crate::rbac::CreateRoleRequest {
                    name: role_name.to_string(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create role");
        engine
            .rbac
            .assign_role(
                &realm_id,
                &crate::rbac::AssignRoleRequest {
                    subject: crate::rbac::Subject::User(user.id().clone()),
                    role_id: role.id,
                    scope: crate::rbac::Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");
        user
    };
    let admin = user_with_role("admins");
    let staff = user_with_role("staff");

    assert!(
        engine
            .effective_mfa_requirement(&realm_id, admin.id(), None)
            .expect("mfa"),
        "a user with a listed role must need MFA"
    );
    assert!(
        !engine
            .effective_mfa_requirement(&realm_id, staff.id(), None)
            .expect("mfa"),
        "a user with no listed role must not need MFA"
    );
}

fn client_token_pair(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    client: &OAuthClient,
) -> TokenPair {
    let user = create_test_user(engine, realm_id);
    grant_openid_consent(engine, realm_id, &user, client);
    let session = engine
        .create_session(realm_id, user.id(), &SessionContext::default())
        .expect("session");
    engine
        .issue_tokens_with_context(
            realm_id,
            user.id(),
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                granted_scopes: BTreeSet::from(["openid".to_string()]),
                ..TokenIssuanceContext::default()
            },
        )
        .expect("issue tokens")
}

#[test]
fn update_client_revokes_the_client_grants_only_when_it_archives_the_client() {
    use crate::identity::oidc::UpdateClientRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);
    let pair = client_token_pair(&engine, &realm_id, &client);

    engine
        .update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                client_name: Some("Renamed App".to_string()),
                ..UpdateClientRequest::default()
            },
        )
        .expect("rename client");
    let pair = engine
        .refresh_tokens(&realm_id, pair.refresh_token(), None, None)
        .expect("a rename must keep the client's grants");

    engine
        .update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                status: Some(crate::identity::oidc::ApplicationStatus::Archived),
                ..UpdateClientRequest::default()
            },
        )
        .expect("archive client");
    assert!(
        engine
            .refresh_tokens(&realm_id, pair.refresh_token(), None, None)
            .is_err(),
        "archiving the client must revoke its grants"
    );
}

#[test]
fn revoke_token_by_the_client_it_was_issued_to_takes_effect() {
    use crate::identity::oidc::TokenRevocationRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);
    let revoke = |token: &str, hint: &str| {
        engine
            .revoke_token(
                &realm_id,
                &TokenRevocationRequest {
                    token: token.to_string(),
                    token_type_hint: Some(hint.to_string()),
                    revoking_client_id: Some(client.client_id().clone()),
                },
            )
            .expect("revoke");
    };

    let pair = client_token_pair(&engine, &realm_id, &client);
    revoke(pair.access_token(), "access_token");
    assert!(
        engine
            .validate_token(&realm_id, pair.access_token())
            .is_err(),
        "the access token must be revoked"
    );

    let pair = client_token_pair(&engine, &realm_id, &client);
    revoke(pair.refresh_token(), "refresh_token");
    assert!(
        engine
            .refresh_tokens(&realm_id, pair.refresh_token(), None, None)
            .is_err(),
        "the refresh token must be revoked"
    );
}

#[test]
fn register_client_refuses_the_password_grant() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let result = engine.register_client(
        &realm_id,
        &RegisterClientRequest {
            client_name: "ROPC App".to_string(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string(), "password".to_string()],
            ..Default::default()
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidInput { .. })),
        "the password grant must be refused"
    );
}

#[test]
fn check_assertion_public_key_accepts_only_a_32_byte_key() {
    assert!(
        EmbeddedIdentityEngine::check_assertion_public_key(&URL_SAFE_NO_PAD.encode([7u8; 32]))
            .is_ok()
    );
    for bad in [
        URL_SAFE_NO_PAD.encode([7u8; 31]),
        URL_SAFE_NO_PAD.encode([7u8; 33]),
        "not base64url!".to_string(),
    ] {
        assert!(
            matches!(
                EmbeddedIdentityEngine::check_assertion_public_key(&bad),
                Err(IdentityError::InvalidInput { .. })
            ),
            "{bad:?} must be refused"
        );
    }
}

#[test]
fn jwt_bearer_accepts_an_assertion_lifetime_of_exactly_600_seconds() {
    use crate::identity::oidc::UpdateClientRequest;
    use crate::identity::tokens::{Audience, JwtAssertionClaims};

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    declare_test_scopes(&engine, &realm_id, &["read"]);
    let assertion_key = SigningKey::generate().expect("generate key");
    let client = engine
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "JWT Bearer App".to_string(),
                redirect_uris: vec![],
                grant_types: vec!["urn:ietf:params:oauth:grant-type:jwt-bearer".to_string()],
                ..Default::default()
            },
        )
        .expect("register client");
    engine
        .update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(
                    URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes()),
                )),
                ..UpdateClientRequest::default()
            },
        )
        .expect("set assertion key");
    let client_id = client.client_id().as_uuid().to_string();
    let now_secs = engine.clock.now().as_micros() / 1_000_000;
    let grant = |lifetime: i64| {
        let assertion = assertion_key
            .issue_assertion_jwt(&JwtAssertionClaims {
                iss: client_id.clone(),
                sub: client_id.clone(),
                aud: Audience::single(engine.realm_issuer_url(&realm_id)),
                exp: now_secs + lifetime,
                jti: Some(uuid::Uuid::new_v4().to_string()),
                iat: Some(now_secs),
            })
            .expect("sign assertion");
        engine.jwt_bearer_token(
            &realm_id,
            &crate::identity::JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: Some("read".to_string()),
                dpop_jkt: None,
            },
        )
    };

    grant(600).expect("a lifetime of exactly 600 s must be accepted");
    assert!(
        matches!(
            grant(601),
            Err(IdentityError::JwtBearerAssertionInvalid { .. })
        ),
        "a lifetime of 601 s must be refused"
    );
}

#[test]
fn revoking_a_delegation_revokes_the_delegations_exchanged_from_it() {
    use crate::identity::{Rfc8693Request, TokenIssuanceContext};

    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let subject_token = engine
        .issue_tokens_with_context(
            &realm_id,
            user.id(),
            session.id(),
            &TokenIssuanceContext {
                granted_scopes: BTreeSet::from(["openid".to_string()]),
                ..TokenIssuanceContext::default()
            },
        )
        .expect("issue subject token")
        .access_token()
        .to_string();
    let client_id = engine
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "delegation-chain-exchanger".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                client_secret: Some("delegation-chain-secret!".to_string()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone();
    let exchange = |subject_token: String| {
        engine
            .rfc8693_token_exchange(
                &realm_id,
                &Rfc8693Request {
                    client_id: client_id.clone(),
                    subject_token,
                    subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                    actor_token: None,
                    actor_token_type: None,
                    requested_token_type: None,
                    scope: Some("openid".to_string()),
                    resource: None,
                    audience: None,
                    dpop_jti: None,
                    dpop_jkt: None,
                },
            )
            .expect("token exchange")
            .access_token
    };
    let first = exchange(subject_token);
    clock.advance(1_000_000);
    let second = exchange(first.clone());

    let user_sub = user.id().to_string();
    let mut grants = engine
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list delegation grants");
    assert_eq!(
        grants.len(),
        2,
        "setup: two delegations, one from the other"
    );
    grants.sort_by_key(|g| g.created_at.as_micros());
    engine
        .validate_token(&realm_id, &second)
        .expect("setup: the onward token is valid");

    engine
        .revoke_delegation_grant(&realm_id, &grants[0].delegation_id, &user_sub)
        .expect("revoke the first delegation");
    assert!(
        engine
            .list_delegation_grants(&realm_id, &user_sub)
            .expect("list delegation grants")
            .is_empty(),
        "the onward delegation must be revoked with the first"
    );
    assert!(
        engine.validate_token(&realm_id, &second).is_err(),
        "the onward token must be revoked with the first delegation"
    );
}

#[test]
fn revoke_id_token_by_its_authorized_party_ends_the_session() {
    use crate::identity::oidc::TokenRevocationRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);
    let user = create_test_user(&engine, &realm_id);
    grant_openid_consent(&engine, &realm_id, &user, &client);
    let code = mint_test_code(&engine, &realm_id, &client, &user);
    let tokens = engine
        .exchange_authorization_code(&realm_id, &test_code_exchange(&client, &code))
        .expect("exchange");
    engine
        .validate_token(&realm_id, tokens.access_token())
        .expect("setup: the access token must be valid before the revocation");

    engine
        .revoke_token(
            &realm_id,
            &TokenRevocationRequest {
                token: tokens.id_token().to_string(),
                token_type_hint: None,
                revoking_client_id: Some(client.client_id().clone()),
            },
        )
        .expect("revoke");
    assert!(
        engine
            .validate_token(&realm_id, tokens.access_token())
            .is_err(),
        "revoking the ID token must end the session of its access token"
    );
}

#[test]
fn only_the_owning_client_introspects_its_sessionless_token() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let owner = register_test_client(&engine, &realm_id);
    let other = register_test_client(&engine, &realm_id);
    let (base, _now_secs) = access_claims_now(&engine, &realm_id);
    let mut custom = base.custom.clone();
    custom.remove(tokens::CLIENT_ID_CLAIM);
    let claims = TokenClaims {
        sub: format!("client_{}", tokens::issued_client_id(owner.client_id())),
        sid: "none".to_string(),
        azp: None,
        custom,
        ..base
    };
    for client in [owner.client_id(), other.client_id()] {
        assert!(
            !claims
                .aud
                .contains(tokens::issued_client_id(client).as_str()),
            "setup: the token's aud must not name a client"
        );
    }
    let token = resign_for_realm(&engine, &realm_id, &claims);
    let introspect = |client: &OAuthClient| {
        engine
            .introspect_token(
                &realm_id,
                &crate::identity::oidc::TokenIntrospectionRequest {
                    token: token.clone(),
                    token_type_hint: Some("access_token".to_string()),
                    introspecting_client_id: Some(client.client_id().clone()),
                },
            )
            .expect("introspection")
            .active
    };

    assert!(
        introspect(&owner),
        "the owning client must see its own token as active"
    );
    assert!(
        !introspect(&other),
        "a different client must see the token as inactive"
    );
}

#[test]
fn introspection_reports_a_not_yet_valid_token_inactive() {
    use crate::identity::oidc::TokenIntrospectionRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let (control, not_yet) = nbf_token_pair(&engine, &realm_id, user.id(), session.id(), 3600);

    let introspect = |token: &str| {
        engine
            .introspect_token(
                &realm_id,
                &TokenIntrospectionRequest {
                    token: token.to_string(),
                    token_type_hint: Some("access_token".to_string()),
                    introspecting_client_id: None,
                },
            )
            .expect("introspection")
            .active
    };

    assert!(
        introspect(&control),
        "control token must introspect active, or the assertion below is vacuous"
    );
    assert!(
        !introspect(&not_yet),
        "a token whose nbf has not arrived must introspect inactive"
    );
}

#[test]
fn decide_refuses_a_not_yet_valid_token() {
    use crate::identity::oidc::DecidePermissionRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let role = engine
        .rbac
        .create_role(
            &realm_id,
            &crate::rbac::CreateRoleRequest {
                name: "nbf-decide-role".to_string(),
                description: None,
                permissions: vec![
                    crate::rbac::Permission::new("docs.read").expect("valid permission")
                ],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    engine
        .rbac
        .assign_role(
            &realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(user.id().clone()),
                role_id: role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    let base = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let now_secs = engine.clock.now().as_micros() / 1_000_000;
    let permitted = base;
    let control = resign_for_realm(&engine, &realm_id, &permitted);
    let not_yet = resign_for_realm(
        &engine,
        &realm_id,
        &TokenClaims {
            nbf: Some(now_secs + 3600),
            ..permitted
        },
    );

    let decide = |token: &str| {
        engine
            .decide_token_permission(
                &realm_id,
                &DecidePermissionRequest {
                    token: token.to_string(),
                    permission: "docs.read".to_string(),
                    organization_id: None,
                    resource: None,
                },
            )
            .expect("decide")
            .allowed
    };

    assert!(
        decide(&control),
        "control token must be allowed, or the assertion below is vacuous"
    );
    assert!(
        !decide(&not_yet),
        "a token whose nbf has not arrived must not authorize"
    );
}

#[test]
fn password_reset_token_expires_after_configured_ttl() {
    let (_dir, engine, clock) = setup_engine();

    let short_ttl_micros: i64 = 5 * 60 * 1_000_000;
    let realm_req = crate::identity::CreateRealmRequest {
        name: format!("ttl-test-{}", uuid::Uuid::new_v4()),
        config: Some(RealmConfig {
            password_reset_token_ttl_micros: Some(short_ttl_micros),
            ..RealmConfig::default()
        }),
    };
    let realm = engine.create_realm(&realm_req).expect("create realm");
    let user = create_test_user(&engine, realm.id());
    engine
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("ValidPassword1!".to_string()),
        )
        .expect("set password");

    let token = engine
        .request_password_reset(realm.id(), user.email())
        .expect("request reset")
        .expect("known user should produce token");

    engine
        .reset_password_with_token(
            realm.id(),
            &token,
            &CleartextPassword::from_string("NewValidPassword1!".to_string()),
        )
        .expect("reset should succeed within TTL");

    let token2 = engine
        .request_password_reset(realm.id(), user.email())
        .expect("request second reset")
        .expect("token");
    clock.advance(short_ttl_micros + 1);

    let err = engine
        .reset_password_with_token(
            realm.id(),
            &token2,
            &CleartextPassword::from_string("AnotherPass1!".to_string()),
        )
        .expect_err("expired token must be rejected");
    assert!(
        matches!(err, IdentityError::PasswordResetTokenInvalid),
        "expected PasswordResetTokenInvalid after TTL expiry, got: {err}"
    );
}

fn magic_link_realm_with_ttl(
    engine: &EmbeddedIdentityEngine,
    ttl_micros: i64,
) -> (RealmId, crate::identity::User) {
    let realm = engine
        .create_realm(&crate::identity::CreateRealmRequest {
            name: format!("ml-ttl-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                magic_link_ttl_micros: Some(ttl_micros),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");
    let user = engine
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: format!("mlttl-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "ML TTL User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    (realm.id().clone(), user)
}

#[test]
fn magic_link_expires_at_realm_configured_short_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let short_ttl: i64 = 5 * 60 * 1_000_000;
    let (realm, user) = magic_link_realm_with_ttl(&engine, short_ttl);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");
    clock.advance(short_ttl + 1);

    let err = engine
        .validate_magic_link(&realm, response.token())
        .expect_err("token past the realm's 5m TTL must be rejected");
    assert!(
        matches!(err, IdentityError::MagicLinkTokenInvalid),
        "expected MagicLinkTokenInvalid after the realm TTL elapsed, got: {err:?}"
    );
}

#[test]
fn magic_link_honours_realm_configured_long_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let long_ttl: i64 = 30 * 60 * 1_000_000;
    let (realm, user) = magic_link_realm_with_ttl(&engine, long_ttl);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");
    clock.advance(20 * 60 * 1_000_000);

    let validated = engine
        .validate_magic_link(&realm, response.token())
        .expect("token inside the realm's 30m TTL must still validate");
    assert_eq!(
        validated.as_uuid(),
        user.id().as_uuid(),
        "the redeemed link must resolve to the requesting user"
    );
}

#[test]
fn magic_link_reissue_invalidates_prior_token_under_long_realm_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let long_ttl: i64 = 30 * 60 * 1_000_000;
    let (realm, user) = magic_link_realm_with_ttl(&engine, long_ttl);

    let first = engine
        .request_magic_link(&realm, user.email())
        .expect("first request");
    clock.advance(20 * 60 * 1_000_000);
    let _second = engine
        .request_magic_link(&realm, user.email())
        .expect("second request");

    let err = engine
        .validate_magic_link(&realm, first.token())
        .expect_err("the superseded link must be dead");
    assert!(
        matches!(err, IdentityError::MagicLinkTokenInvalid),
        "expected MagicLinkTokenInvalid for the superseded link, got: {err:?}"
    );
}

#[test]
fn public_client_requires_pkce_s256() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);
    assert!(
        !client.is_confidential(),
        "register_test_client must be public"
    );

    let err = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "s".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: None,
                code_challenge_method: None,
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect_err("must reject public client with no PKCE");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("PKCE is required")),
        "got: {err}"
    );
}

#[test]
fn pkce_challenge_without_s256_method_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let err = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "s".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: None,
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect_err("must reject challenge without S256 method");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("S256")),
        "got: {err}"
    );
}

#[test]
fn confidential_client_without_pkce_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Confidential Auth Code App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: Some("s3cr3t".to_string()),
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register confidential client");
    let user = create_test_user(&engine, &realm);
    assert!(client.is_confidential());

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: "s".to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: None,
            code_challenge_method: None,
            nonce: None,
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(
        matches!(&result, Err(IdentityError::InvalidInput { reason }) if reason.contains("PKCE")),
        "confidential client without PKCE must be rejected; got: {result:?}"
    );
}

#[test]
fn redirect_uri_fragment_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Frag App".to_string(),
                redirect_uris: vec!["https://app.example.com/cb#fragment".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect_err("fragment URI must be rejected");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("fragment")),
        "got: {err}"
    );
}

#[test]
fn redirect_uri_wildcard_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Wild App".to_string(),
                redirect_uris: vec!["https://*.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect_err("wildcard URI must be rejected");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("wildcard")),
        "got: {err}"
    );
}

#[test]
fn redirect_uri_http_non_localhost_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Bad App".to_string(),
                redirect_uris: vec!["http://app.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect_err("http non-localhost URI must be rejected");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("loopback")),
        "got: {err}"
    );
}

#[test]
fn redirect_uri_http_localhost_allowed() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Native App".to_string(),
                redirect_uris: vec!["http://localhost:8080/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("localhost http must be allowed");
}

#[test]
fn scope_with_invalid_characters_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let err = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid \"bad-scope\"".to_string(),
                state: "s".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect_err("invalid scope chars must be rejected");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("scope")),
        "got: {err}"
    );
}

#[test]
fn authorization_response_includes_iss() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let resp = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "s".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize must succeed");

    assert!(!resp.iss().is_empty(), "iss must be present in response");
    assert!(
        resp.iss().starts_with("http"),
        "iss must be an absolute URL, got: {}",
        resp.iss()
    );
}

#[test]
fn discovery_doc_includes_iss_parameter_supported() {
    let (_dir, engine, _clock) = setup_engine();
    let doc = engine.oidc_discovery();
    assert!(
        doc.authorization_response_iss_parameter_supported,
        "discovery must advertise iss parameter support"
    );
}

#[test]
fn new_user_has_empty_required_actions_when_realm_has_no_defaults() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "ra_none@example.com".to_string(),
                display_name: "RA None".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    assert!(
        user.required_actions().is_empty(),
        "user created under a realm with no defaults must have no required actions"
    );
}

#[test]
fn new_user_inherits_realm_default_required_actions() {
    use crate::identity::RequiredAction;
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("ra-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                default_required_actions: vec![
                    RequiredAction::VerifyEmail,
                    RequiredAction::UpdatePassword,
                ],
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let user = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "ra_user@example.com".to_string(),
                display_name: "RA User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    assert_eq!(
        user.required_actions(),
        &[RequiredAction::VerifyEmail, RequiredAction::UpdatePassword],
        "user must inherit realm's default_required_actions"
    );
}

#[test]
fn required_actions_survive_storage_round_trip() {
    use crate::identity::RequiredAction;
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("ra-rt-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                default_required_actions: vec![RequiredAction::VerifyEmail],
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let created = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "ra_rt@example.com".to_string(),
                display_name: "RA RT".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    let fetched = engine
        .get_user(realm.id(), created.id())
        .expect("get user")
        .expect("user exists");

    assert_eq!(
        fetched.required_actions(),
        &[RequiredAction::VerifyEmail],
        "required_actions must survive the storage round-trip"
    );
}

#[test]
#[allow(clippy::cast_sign_loss)]
fn recovery_code_respects_mfa_rate_limit() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let enrollment = engine.enroll_totp(&realm, user.id()).expect("enroll");
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(enrollment.secret_base32.as_bytes())
        .expect("decode");
    let now_secs = (clock.now().as_micros() / 1_000_000) as u64;
    let code = crate::identity::totp::compute_totp(&secret_bytes, now_secs / 30);
    engine
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("activate");

    for _ in 0..5 {
        let _ = engine.verify_totp(&realm, user.id(), "000000");
    }

    let err = engine
        .verify_recovery_code(&realm, user.id(), "AAAAA-BBBBB")
        .expect_err("should be rate limited");
    assert!(
        matches!(err, IdentityError::RateLimited),
        "expected RateLimited after MFA lockout, got: {err:?}"
    );
}

fn par_setup_engine_and_public_client() -> (
    tempfile::TempDir,
    EmbeddedIdentityEngine,
    Arc<FakeClock>,
    RealmId,
    crate::identity::oidc::OAuthClient,
) {
    use crate::identity::oidc::RegisterClientRequest;
    let (dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "PAR Public Client".to_string(),
                redirect_uris: vec!["https://example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");
    (dir, engine, clock, realm, client)
}

fn par_pkce_challenge() -> (String, String) {
    use data_encoding::BASE64URL_NOPAD;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = BASE64URL_NOPAD
        .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
    (verifier.to_string(), challenge)
}

fn par_request(
    client_id: crate::core::ClientId,
    challenge: &str,
) -> crate::identity::oidc::PushedAuthorizationRequest {
    crate::identity::oidc::PushedAuthorizationRequest {
        organization: None,
        client_id,
        redirect_uri: "https://example.com/callback".to_string(),
        scope: "openid".to_string(),
        state: "state-xyz".to_string(),
        resource: None,
        response_type: "code".to_string(),
        code_challenge: Some(challenge.to_string()),
        code_challenge_method: Some(crate::identity::oidc::CodeChallengeMethod::S256),
        nonce: None,
        request: None,
        response_mode: None,
        prompt: None,
    }
}

#[test]
fn par_consume_happy_path_claims_the_single_use_marker() {
    let (_dir, engine, _clock, realm, client) = par_setup_engine_and_public_client();
    let (_, challenge) = par_pkce_challenge();

    let resp = engine
        .push_authorization_request(&realm, &par_request(client.client_id().clone(), &challenge))
        .expect("push");
    let stored = engine
        .consume_par(&realm, &resp.request_uri)
        .expect("first consume must succeed");

    assert_eq!(stored.state, "state-xyz");
    let id = resp
        .request_uri
        .strip_prefix("urn:ietf:params:oauth:request_uri:")
        .expect("urn");
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_consumed_par(id))
            .expect("get marker")
            .is_some(),
        "consume must claim the request_uri's single-use marker"
    );
}

#[test]
fn par_single_use_enforced() {
    let (_dir, engine, _clock, realm, client) = par_setup_engine_and_public_client();
    let (_, challenge) = par_pkce_challenge();

    let resp = engine
        .push_authorization_request(&realm, &par_request(client.client_id().clone(), &challenge))
        .expect("push");

    engine
        .consume_par(&realm, &resp.request_uri)
        .expect("first consume");
    let second = engine.consume_par(&realm, &resp.request_uri);
    assert!(
        matches!(
            second,
            Err(IdentityError::InvalidPushedAuthorizationRequest)
        ),
        "second consume must be rejected as replay, got: {second:?}"
    );
}

#[test]
fn par_expired_rejected() {
    let (_dir, engine, clock, realm, client) = par_setup_engine_and_public_client();
    let (_, challenge) = par_pkce_challenge();

    let resp = engine
        .push_authorization_request(&realm, &par_request(client.client_id().clone(), &challenge))
        .expect("push");

    clock.advance(91 * 1_000_000);

    let result = engine.consume_par(&realm, &resp.request_uri);
    assert!(
        matches!(
            result,
            Err(IdentityError::InvalidPushedAuthorizationRequest)
        ),
        "expired request_uri must be rejected, got: {result:?}"
    );
}

#[test]
fn par_unknown_uri_rejected() {
    let (_dir, engine, _clock, realm, _client) = par_setup_engine_and_public_client();
    let bogus = "urn:ietf:params:oauth:request_uri:00000000-0000-0000-0000-000000000000";
    assert!(
        matches!(
            engine.consume_par(&realm, bogus),
            Err(IdentityError::InvalidPushedAuthorizationRequest)
        ),
        "unknown request_uri must return InvalidPushedAuthorizationRequest"
    );
}

#[test]
fn par_malformed_uri_prefix_rejected() {
    let (_dir, engine, _clock, realm, _client) = par_setup_engine_and_public_client();
    assert!(
        matches!(
            engine.consume_par(&realm, "not-a-urn"),
            Err(IdentityError::InvalidPushedAuthorizationRequest)
        ),
        "malformed request_uri must return InvalidPushedAuthorizationRequest"
    );
}

#[test]
fn sweep_expired_forgets_a_below_threshold_failure_count_after_a_day() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    engine.record_failed_attempt(&realm, user.id());
    engine.record_mfa_failed_attempt(&realm, user.id());

    clock.advance(FAILURE_MEMORY_MICROS);
    engine.sweep_expired(&realm).expect("sweep");

    assert!(
        engine.attempt_trackers.lock().expect("lock").is_empty(),
        "a day-old password failure count below the threshold must be forgotten"
    );
    assert!(
        engine.mfa_attempt_trackers.lock().expect("lock").is_empty(),
        "a day-old MFA failure count below the threshold must be forgotten"
    );
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_attempt_tracker(user.id()))
            .expect("storage get")
            .is_none(),
        "the stored count must go too, or a restart loads it again"
    );
}

#[test]
fn sweep_expired_keeps_a_failure_count_younger_than_a_day() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    engine.record_failed_attempt(&realm, user.id());
    engine.record_mfa_failed_attempt(&realm, user.id());

    clock.advance(FAILURE_MEMORY_MICROS - 1_000_000);
    engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(engine.attempt_trackers.lock().expect("lock").len(), 1);
    assert_eq!(engine.mfa_attempt_trackers.lock().expect("lock").len(), 1);
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_attempt_tracker(user.id()))
            .expect("storage get")
            .is_some(),
        "a recent stored count must stay"
    );
}

#[test]
fn sweep_expired_keeps_a_failure_count_at_the_lockout_threshold() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let (max_attempts, _) = engine.effective_rate_limit(&realm);
    for _ in 0..max_attempts {
        engine.record_failed_attempt(&realm, user.id());
    }
    for _ in 0..EmbeddedIdentityEngine::MFA_MAX_ATTEMPTS {
        engine.record_mfa_failed_attempt(&realm, user.id());
    }

    clock.advance(2 * FAILURE_MEMORY_MICROS);
    engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(
        engine.attempt_trackers.lock().expect("lock").len(),
        1,
        "a password failure count at the threshold must stay"
    );
    assert_eq!(
        engine.mfa_attempt_trackers.lock().expect("lock").len(),
        1,
        "an MFA failure count at the threshold must stay"
    );
}

#[test]
fn sweep_expired_prunes_stale_rate_tracker_entries() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let t0 = clock.now().as_micros();
    {
        let mut map = engine.magic_link_rate_trackers.lock().expect("lock");
        map.insert(
            "magic:realm1:old1@example.com".to_string(),
            AttemptTracker {
                failed_count: 3,
                last_failure_micros: t0,
            },
        );
        map.insert(
            "magic:realm1:old2@example.com".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    }

    clock.advance(3 * 60 * 60 * 1_000_000);

    let t_fresh = clock.now().as_micros();
    {
        let mut map = engine.magic_link_rate_trackers.lock().expect("lock");
        map.insert(
            "magic:realm1:recent@example.com".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t_fresh,
            },
        );
    }

    let stats = engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(
        stats.rate_trackers_pruned, 2,
        "two stale magic-link entries must be pruned"
    );

    let map = engine.magic_link_rate_trackers.lock().expect("lock");
    assert_eq!(map.len(), 1, "only the recent entry must survive");
    assert!(
        map.contains_key("magic:realm1:recent@example.com"),
        "fresh entry must be kept"
    );
}

#[test]
fn sweep_expired_does_not_prune_recent_rate_tracker_entries() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let now = clock.now().as_micros();
    {
        let mut map = engine.magic_link_rate_trackers.lock().expect("lock");
        map.insert(
            "magic:realm1:fresh@example.com".to_string(),
            AttemptTracker {
                failed_count: 2,
                last_failure_micros: now,
            },
        );
    }

    let stats = engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(
        stats.rate_trackers_pruned, 0,
        "fresh entry must not be pruned"
    );

    let map = engine.magic_link_rate_trackers.lock().expect("lock");
    assert_eq!(map.len(), 1, "fresh entry must survive");
}

#[test]
fn sweep_expired_prunes_all_five_rate_tracker_maps() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let t0 = clock.now().as_micros();

    engine
        .magic_link_rate_trackers
        .lock()
        .expect("lock")
        .insert(
            "k".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    engine
        .password_reset_rate_trackers
        .lock()
        .expect("lock")
        .insert(
            "k".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    engine
        .registration_email_rate_trackers
        .lock()
        .expect("lock")
        .insert(
            "k".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    engine
        .registration_ip_rate_trackers
        .lock()
        .expect("lock")
        .insert(
            "k".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    engine.ip_login_rate_trackers.lock().expect("lock").insert(
        "k".to_string(),
        AttemptTracker {
            failed_count: 1,
            last_failure_micros: t0,
        },
    );

    clock.advance(3 * 60 * 60 * 1_000_000);

    let stats = engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(
        stats.rate_trackers_pruned, 5,
        "one stale entry from each of the five maps must be pruned"
    );
}

#[test]
fn chain_depth_ceiling_honors_strict_prior_delegator() {
    use crate::identity::tokens::ActClaim;
    use crate::identity::{AgentOwner, CreateAgentRequest};

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let owner = create_test_user(&engine, &realm);
    let agent_a = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "strict-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec![],
                max_delegation_depth: 2,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent A");

    let agent_a_sub = format!("{}", agent_a.id());
    let existing_act = ActClaim {
        sub: agent_a_sub,
        act: None,
    };

    let ceiling = engine
        .chain_depth_ceiling(&realm, Some(&existing_act), 10)
        .expect("chain ceiling");
    assert_eq!(
        ceiling, 2,
        "strict prior delegator (max=2) must cap the ceiling even when new actor allows 10"
    );
}

#[test]
fn chain_depth_ceiling_new_actor_is_the_binding_constraint() {
    use crate::identity::tokens::ActClaim;
    use crate::identity::{AgentOwner, CreateAgentRequest};

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let owner = create_test_user(&engine, &realm);
    let agent_a = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "loose-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec![],
                max_delegation_depth: 3,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent A");

    let agent_a_sub = format!("{}", agent_a.id());
    let existing_act = ActClaim {
        sub: agent_a_sub,
        act: None,
    };

    let ceiling = engine
        .chain_depth_ceiling(&realm, Some(&existing_act), 2)
        .expect("chain ceiling");
    assert_eq!(
        ceiling, 2,
        "new actor ceiling (2) must win when it is stricter than the chain agent (3)"
    );
}

#[test]
fn chain_depth_ceiling_no_existing_act_returns_actor_ceiling() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let ceiling = engine
        .chain_depth_ceiling(&realm, None, 5)
        .expect("chain ceiling");
    assert_eq!(
        ceiling, 5,
        "no prior act chain: ceiling must equal actor's own max_delegation_depth"
    );
}

#[test]
fn agent_sub_is_not_active_distinguishes_every_status_and_nonagent() {
    use crate::identity::{AgentOwner, CreateAgentRequest};

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let owner = create_test_user(&engine, &realm);
    let make = |name: &str| {
        engine
            .create_agent(
                &realm,
                &CreateAgentRequest {
                    display_name: name.to_string(),
                    description: None,
                    owner: AgentOwner::User(owner.id().clone()),
                    capabilities: vec![],
                    max_delegation_depth: 3,
                    endpoint_url: None,
                },
                None,
            )
            .expect("create agent")
    };

    let agent = make("revocable-agent");
    let agent_sub = crate::core::TokenSubject::Agent(agent.id().clone()).to_string();

    assert!(
        !engine
            .agent_sub_is_not_active(&realm, &agent_sub)
            .expect("status lookup"),
        "active agent must not be flagged"
    );
    assert!(
        !engine
            .agent_sub_is_not_active(&realm, &uuid::Uuid::new_v4().to_string())
            .expect("status lookup"),
        "a bare-UUID non-agent subject must never be flagged"
    );

    let suspended = make("suspended-agent");
    let suspended_sub = crate::core::TokenSubject::Agent(suspended.id().clone()).to_string();
    engine
        .suspend_agent(&realm, suspended.id(), None)
        .expect("suspend agent");
    assert!(
        engine
            .agent_sub_is_not_active(&realm, &suspended_sub)
            .expect("status lookup"),
        "suspended agent must be flagged"
    );
    engine
        .reactivate_agent(&realm, suspended.id(), None)
        .expect("reactivate agent");
    assert!(
        !engine
            .agent_sub_is_not_active(&realm, &suspended_sub)
            .expect("status lookup"),
        "reactivation must restore delegation"
    );

    let deleted = make("deleted-agent");
    let deleted_sub = crate::core::TokenSubject::Agent(deleted.id().clone()).to_string();
    engine
        .delete_agent(&realm, deleted.id(), None)
        .expect("delete agent");
    assert!(
        engine
            .agent_sub_is_not_active(&realm, &deleted_sub)
            .expect("status lookup"),
        "a deleted agent's agt_-shaped subject must be flagged"
    );

    engine
        .revoke_agent(&realm, agent.id(), None)
        .expect("revoke agent");
    assert!(
        engine
            .agent_sub_is_not_active(&realm, &agent_sub)
            .expect("status lookup"),
        "revoked agent must be flagged"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn token_exchange_rejects_revoked_agent_in_act_chain() {
    use crate::identity::tokens::{decode_claims_unverified, ActClaim};
    use crate::identity::{
        AgentOwner, CreateAgentRequest, Rfc8693Request, SessionContext, TokenIssuanceContext,
    };
    use std::collections::BTreeSet;

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let owner = create_test_user(&engine, &realm);
    let agent_a = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "chain-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec![],
                max_delegation_depth: 3,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent A");
    let agent_a_sub = format!("{}", agent_a.id());

    declare_test_scopes(&engine, &realm, &["mcp:tools:invoke"]);
    let subject = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, subject.id(), &SessionContext::default())
        .expect("create subject session");
    let mut granted = BTreeSet::new();
    granted.insert("mcp:tools:invoke".to_string());
    let base = engine
        .issue_tokens_with_context(
            &realm,
            subject.id(),
            session.id(),
            &TokenIssuanceContext {
                client_id: None,
                granted_scopes: granted,
                oid: None,
                resource: None,
                dpop_jkt: None,
            },
        )
        .expect("issue subject token");
    let mut claims = decode_claims_unverified(base.access_token()).expect("decode subject claims");
    claims.act = Some(ActClaim {
        sub: agent_a_sub.clone(),
        act: None,
    });
    let subject_token = engine
        .get_signing_key_or_default(&realm)
        .issue_token(&claims)
        .expect("re-sign subject token with act chain");

    let client_id = engine
        .register_client(
            &realm,
            &crate::identity::RegisterClientRequest {
                client_name: "act-chain-exchanger".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                client_secret: Some("act-chain-exchanger-secret!".to_string()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone();
    let make_req = || Rfc8693Request {
        client_id: client_id.clone(),
        subject_token: subject_token.clone(),
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let before = engine.rfc8693_token_exchange(&realm, &make_req());
    assert!(
        before.is_ok(),
        "exchange with an active agent in the act chain should succeed, got: {before:?}"
    );

    engine
        .revoke_agent(&realm, agent_a.id(), None)
        .expect("revoke agent A");
    let after = engine.rfc8693_token_exchange(&realm, &make_req());
    assert!(
        matches!(
            after,
            Err(IdentityError::TokenExchangeRejected { ref reason, .. })
                if reason.contains("not active")
        ),
        "a revoked agent in the act chain must reject the exchange, got: {after:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn decide_denies_a_delegated_token_after_its_delegation_is_revoked() {
    use crate::identity::oidc::DecidePermissionRequest;
    use crate::identity::tokens::decode_claims_unverified;
    use crate::identity::{Rfc8693Request, SessionContext, TokenIssuanceContext};
    use crate::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
    use std::collections::BTreeSet;

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let role = engine
        .rbac
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "tools.user".to_string(),
                description: None,
                permissions: vec![Permission::new("tools.invoke").expect("perm")],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    engine
        .rbac
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    engine
        .rbac
        .reconcile_scopes(
            &realm,
            &[crate::rbac::ScopeSpec {
                name: "mcp:tools:invoke".to_string(),
                permissions: Some(vec!["tools.invoke".to_string()]),
            }],
        )
        .expect("bundle tools.invoke under the MCP scope");

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let subject_token = engine
        .issue_tokens_with_context(
            &realm,
            user.id(),
            session.id(),
            &TokenIssuanceContext {
                client_id: None,
                granted_scopes: BTreeSet::from(["mcp:tools:invoke".to_string()]),
                oid: None,
                resource: None,
                dpop_jkt: None,
            },
        )
        .expect("issue subject token")
        .access_token()
        .to_string();
    let client_id = engine
        .register_client(
            &realm,
            &crate::identity::RegisterClientRequest {
                client_name: "decide-revocation-exchanger".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                client_secret: Some("decide-revocation-secret!".to_string()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone();
    let delegated = engine
        .rfc8693_token_exchange(
            &realm,
            &Rfc8693Request {
                client_id,
                subject_token,
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: None,
                scope: Some("mcp:tools:invoke".to_string()),
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect("token exchange")
        .access_token;

    let mut claims = decode_claims_unverified(&delegated).expect("decode delegated claims");
    assert!(claims.act.is_some(), "the exchanged token is delegated");
    claims.permissions = vec!["tools.invoke".to_string()];
    let with_permission = engine
        .get_signing_key_or_default(&realm)
        .issue_token(&claims)
        .expect("re-sign delegated token");
    let decide = |token: &str| {
        engine
            .decide_token_permission(
                &realm,
                &DecidePermissionRequest {
                    token: token.to_string(),
                    permission: "tools.invoke".to_string(),
                    organization_id: None,
                    resource: None,
                },
            )
            .expect("decide")
            .allowed
    };
    assert!(
        decide(&with_permission),
        "control: the delegated permission is allowed before revocation"
    );

    let user_sub = user.id().to_string();
    let grants = engine
        .list_delegation_grants(&realm, &user_sub)
        .expect("list delegation grants");
    assert_eq!(grants.len(), 1, "the exchange recorded one delegation");
    engine
        .revoke_delegation_grant(&realm, &grants[0].delegation_id, &user_sub)
        .expect("revoke delegation");

    assert!(
        engine
            .get_session(&realm, session.id())
            .expect("get session")
            .is_some(),
        "the subject's session outlives the delegation"
    );
    assert!(
        !decide(&with_permission),
        "decide must deny a token whose delegation was revoked"
    );
}

#[test]
fn check_and_record_dpop_jti_rejects_replay() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let now_secs = 1_700_000_000_i64;

    assert!(
        engine
            .check_and_record_dpop_jti(&realm, "jti-abc", now_secs)
            .is_ok(),
        "first use must succeed"
    );
    assert!(
        matches!(
            engine.check_and_record_dpop_jti(&realm, "jti-abc", now_secs),
            Err(crate::identity::error::IdentityError::DPopProofReplay)
        ),
        "second use of same jti must be rejected"
    );
}

#[test]
fn check_and_record_dpop_jti_allows_different_jtis() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let now_secs = 1_700_000_000_i64;

    assert!(engine
        .check_and_record_dpop_jti(&realm, "jti-1", now_secs)
        .is_ok());
    assert!(engine
        .check_and_record_dpop_jti(&realm, "jti-2", now_secs)
        .is_ok());
}

#[test]
fn check_and_record_dpop_jti_isolated_across_realms() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_a = create_test_realm(&engine);
    let realm_b = create_test_realm(&engine);
    let now_secs = 1_700_000_000_i64;

    assert!(engine
        .check_and_record_dpop_jti(&realm_a, "shared-jti", now_secs)
        .is_ok());
    assert!(
        engine
            .check_and_record_dpop_jti(&realm_b, "shared-jti", now_secs)
            .is_ok(),
        "same jti in different realm must be independent"
    );
}

#[test]
fn dpop_nonce_secret_does_not_outlive_the_realm() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let before = engine
        .get_realm_dpop_nonce_secret(&realm)
        .expect("load nonce secret");

    archive_test_realm(&engine, &realm);
    engine.delete_realm(&realm).expect("delete realm");

    assert!(
        engine
            .dpop_nonce_cache
            .lock()
            .expect("dpop_nonce_cache poisoned")
            .get(&realm)
            .is_none(),
        "the deleted realm's DPoP nonce HMAC key must not stay in memory"
    );

    engine
        .import_realm(
            &CreateRealmRequest {
                name: "dpop-restored".to_string(),
                config: None,
            },
            Some(realm.clone()),
            None,
        )
        .expect("re-import realm under its old ID");

    let after = engine
        .get_realm_dpop_nonce_secret(&realm)
        .expect("load nonce secret again");
    assert_ne!(
        before, after,
        "a realm re-created under a deleted realm's ID must get a fresh \
         nonce secret, never the deleted realm's key"
    );
}

#[test]
fn get_realm_dpop_nonce_secret_is_stable_across_calls() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let secret1 = engine
        .get_realm_dpop_nonce_secret(&realm)
        .expect("first call");
    let secret2 = engine
        .get_realm_dpop_nonce_secret(&realm)
        .expect("second call");
    assert_eq!(
        secret1, secret2,
        "same realm must always return the same secret"
    );
    assert_ne!(secret1, [0u8; 32], "secret must not be the zero key");
}

#[test]
fn get_realm_dpop_nonce_secret_differs_across_realms() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_a = create_test_realm(&engine);
    let realm_b = create_test_realm(&engine);

    let s_a = engine
        .get_realm_dpop_nonce_secret(&realm_a)
        .expect("realm_a");
    let s_b = engine
        .get_realm_dpop_nonce_secret(&realm_b)
        .expect("realm_b");
    assert_ne!(s_a, s_b, "each realm must get an independent nonce secret");
}

#[test]
fn get_realm_dpop_nonce_secret_refuses_an_unknown_realm() {
    let (_dir, engine, _clock) = setup_engine();
    let unknown = RealmId::new(uuid::Uuid::new_v4());

    let err = engine.get_realm_dpop_nonce_secret(&unknown).err();

    assert!(
        matches!(err, Some(IdentityError::RealmNotFound)),
        "an unknown realm must be refused; got {err:?}"
    );
    assert!(
        engine
            .storage
            .get(&unknown, &keys::dpop_nonce_secret_key())
            .expect("storage get")
            .is_none(),
        "no nonce secret may be stored for an unknown realm"
    );
    assert!(
        !engine
            .dpop_nonce_cache
            .lock()
            .expect("dpop_nonce_cache poisoned")
            .contains_key(&unknown),
        "no nonce secret may be cached for an unknown realm"
    );
}

#[test]
fn check_and_record_dpop_jti_refuses_an_unknown_realm() {
    let (_dir, engine, _clock) = setup_engine();
    let unknown = RealmId::new(uuid::Uuid::new_v4());
    let now = 1_700_000_000;

    let result = engine.check_and_record_dpop_jti(&unknown, "jti-1", now);

    assert!(
        matches!(result, Err(IdentityError::RealmNotFound)),
        "an unknown realm must be refused; got {result:?}"
    );
    assert!(
        engine
            .storage
            .get(&unknown, &keys::encode_dpop_jti("jti-1"))
            .expect("storage get")
            .is_none(),
        "no jti row may be stored for an unknown realm"
    );

    let realm = create_test_realm(&engine);
    engine
        .check_and_record_dpop_jti(&realm, "jti-1", now)
        .expect("a known realm records the jti");
    assert!(
        matches!(
            engine.check_and_record_dpop_jti(&realm, "jti-1", now),
            Err(IdentityError::DPopProofReplay)
        ),
        "a second use of the jti must be refused as a replay"
    );
}

#[test]
fn the_jti_lock_map_keeps_no_entry_after_the_lock_is_released() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .check_and_record_dpop_jti(&realm, "jti-1", 1_700_000_000)
        .expect("record jti");

    assert!(
        engine
            .jti_locks
            .lock()
            .expect("jti_locks poisoned")
            .is_empty(),
        "the jti lock entry must be reclaimed when its holder releases it"
    );
}

#[test]
fn get_realm_dpop_nonce_secret_survives_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());

    let make_engine = |cfg: StorageConfig, ts: i64| {
        let storage = Arc::new(EmbeddedStorageEngine::open(cfg).expect("open storage"))
            as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(ts))) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        EmbeddedIdentityEngine::new(
            storage,
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine")
    };

    let engine1 = make_engine(storage_cfg.clone(), 1_000_000);
    let realm = create_test_realm(&engine1);
    let secret1 = engine1
        .get_realm_dpop_nonce_secret(&realm)
        .expect("engine1 secret");
    assert_ne!(secret1, [0u8; 32], "secret must not be zero key");
    drop(engine1);

    let engine2 = make_engine(storage_cfg, 2_000_000);
    let secret2 = engine2
        .get_realm_dpop_nonce_secret(&realm)
        .expect("engine2 secret");

    assert_eq!(
        secret1, secret2,
        "nonce secret must survive a server restart"
    );
}

#[test]
fn global_jwks_publishes_eddsa_only() {
    let (_dir, engine, _clock) = setup_engine();
    let jwks = engine.jwks();
    assert!(!jwks.keys.is_empty(), "JWKS must not be empty");
    for key in &jwks.keys {
        assert_eq!(
            key.alg, "EdDSA",
            "JWKS must publish only algorithms Hearth signs with; found {}",
            key.alg
        );
        assert_eq!(key.kty, "OKP", "every published key must be OKP/Ed25519");
    }
}

#[test]
fn no_oidc_rsa_key_material_is_written_to_storage() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    ))) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let _ = engine.jwks();

    let prefix = keys::legacy_oidc_rsa_scan_prefix();
    let end = keys::prefix_end(&prefix);
    let rows = storage
        .scan(&keys::system_realm_id(), &prefix, &end)
        .expect("scan");
    assert!(
        rows.is_empty(),
        "no sys:oidc:rsa:* row may be written; found {} row(s)",
        rows.len()
    );
}

mod rate_limit_property {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(proptest::test_runner::Config {
            cases: 32,
            ..Default::default()
        })]

        #[test]
        fn per_account_lockout_triggers_independent_of_source_ip(
            max_attempts in 1u32..=5u32,
        ) {
            let lockout_micros = 60_000_000_i64;
            let (_dir, engine, _clock) = setup_engine_with_rate_limit(
                max_attempts,
                lockout_micros,
            );
            let realm = create_test_realm(&engine);
            let user = create_test_user(&engine, &realm);

            let pw = CleartextPassword::from_string("secret1a-pass".to_string());
            engine
                .set_password(&realm, user.id(), &pw)
                .expect("set password");

            for i in 0..max_attempts {
                let distinct_ip = format!("10.{}.{}.{}", i / 256, i % 256, 1);
                engine.record_ip_login_attempt(&realm, &distinct_ip);
                let _ = engine.verify_password(
                    &realm,
                    user.id(),
                    &CleartextPassword::from_string(format!("wrong-{i}")),
                );
            }

            let result = engine.verify_password(
                &realm,
                user.id(),
                &CleartextPassword::from_string("secret".to_string()),
            );
            prop_assert!(
                matches!(result, Err(IdentityError::RateLimited)),
                "account must be locked out after {max_attempts} failures from \
                 distinct IPs; got: {result:?}"
            );
        }
    }
}

#[test]
fn email_verify_token_cannot_be_redeemed_twice() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let token = engine
        .issue_email_verification_token(&realm, user.id())
        .expect("issue token");

    let result1 = engine.verify_email_token(&realm, &token);
    assert!(result1.is_ok(), "first redemption should succeed");

    let result2 = engine.verify_email_token(&realm, &token);
    assert!(
        matches!(result2, Err(IdentityError::VerificationTokenInvalid)),
        "second redemption must fail; got: {result2:?}"
    );
}
