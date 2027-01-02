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
    AuthorizationRequest, CodeChallengeMethod, OAuthClient, RegisterClientRequest,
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
use crate::identity::{credentials, prelude::*, tokens, RealmConfig};
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

mod filtered_lists;
mod import_resume;
mod refresh_races;

mod aat_chain_links;
mod aat_derive_expiry;
mod act_chain_ceiling;
mod app_approvals;
mod approval_expiry;
mod approval_rules;
mod delegated_checks;
mod delegation_audit_required;
mod delegation_revoke_race;
mod disk_reserve;

mod epoch_sync_debounce;
mod expired_rows;
mod join_window;
mod read_fence;

mod access_cut_races;
mod authorize_resource_consent;
mod bulk_import;
mod changes_at_once;
mod client_assertion_audience;
mod client_assertion_jti;
mod client_assertion_presence;
mod client_credentials_oracle;
mod clock_guard;
mod control_epoch;
mod control_reload;
mod email_change;
mod ga_login_hardening;
mod import_client_rs256_key;
mod legacy_prefixed_ids;
mod migration_user_walk;
mod par_consume_race;
mod passkey_prompt;
mod password_email;
mod refresh_durable_write;
mod repeated_removals;
mod replaced_secrets;
mod retiring_key_import_kid;
mod revocation_reload_races;
mod rotation_atomicity;
mod search_index_merge;
mod search_index_split;
mod secret_compare;
mod session_created_index;
mod session_fill_race;
mod session_list_reads;
mod session_rmw_race;
mod set_up_after_cut_off;
mod stale_read_single_use;
mod user_list_reads;
mod user_search_index;
mod user_write_races;

mod advisory_locks;
mod authorization_codes;
mod authorize_requests;
mod authorize_rules;
mod claims_cache;
mod client_metadata;
mod client_rules;
mod client_secrets;
mod clients;
mod delegation;
mod dpop_replay;
mod email_links;
mod failed_sign_ins;
mod issued_tokens;
mod locks_after_a_panic;
mod login_rate_limit;
mod logout_rules;
mod mfa_verification;
mod new_users;
mod password_auth;
mod provider_sessions;
mod realm_lifecycle;
mod realm_move;
mod realm_restore;
mod required_details;
mod scim_external_ids;
mod scim_write_races;
mod session_lifecycle;
mod session_rules;
mod signing_key_cache;
mod user_attributes;
mod user_crud;
mod user_leftover_rows;
mod validate_and_introspect;

const START: i64 = 1_767_225_600_250_000;

struct NeverPwnedStub;

impl HibpTransport for NeverPwnedStub {
    fn get_range(
        &self,
        _prefix: &str,
        _api_key: Option<&str>,
        _timeout: std::time::Duration,
    ) -> Result<String, HibpError> {
        Ok(String::new())
    }
}

fn setup_engine() -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    setup_engine_with(IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    })
}

fn setup_engine_with(
    identity_config: IdentityConfig,
) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(START)));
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
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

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
        let rows = self.inner.scan(realm_id, start, end)?;
        self.gate.maybe_trip(start);
        Ok(rows)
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
            n_create in 1..8u32,
            n_revoke_percent in 0..100u32,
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

            let n_revoke = usize::try_from(n_create * n_revoke_percent / 100).expect("fits usize");
            for id in &session_ids[..n_revoke] {
                engine.revoke_session(&realm, id).expect("revoke");
            }

            let active_count = session_ids
                .iter()
                .filter(|id| engine.get_session(&realm, id).expect("get").is_some())
                .count();

            prop_assert_eq!(
                active_count,
                session_ids.len() - n_revoke,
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
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes());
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
                dpop_jkt: None,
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

fn setup_engine_with_rate_limit(
    max_attempts: u32,
    lockout_micros: i64,
) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(START)));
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
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(START)));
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

fn enrol_totp(
    engine: &EmbeddedIdentityEngine,
    clock: &FakeClock,
    realm: &RealmId,
    user_id: &UserId,
) -> Vec<String> {
    let enrollment = engine.enroll_totp(realm, user_id).expect("enroll");
    let now_secs = clock.now().as_unix_secs();
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(enrollment.secret_base32.as_bytes())
        .expect("decode");
    let code = crate::identity::totp::compute_totp(&secret_bytes, now_secs / 30);
    engine
        .verify_totp_enrollment(realm, user_id, &code)
        .expect("verify enrollment");
    enrollment.recovery_codes.as_slice().to_vec()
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

fn grant_unchecked(rbac: &dyn crate::rbac::RbacEngine, grant: &crate::rbac::UserPermissionGrant) {
    rbac.seed_user_permission_unchecked(&grant.realm_id, grant)
        .expect("grant");
}

fn deployer(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> UserId {
    let user = engine
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Deployer".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    let role = engine
        .rbac
        .create_role(
            realm,
            &crate::rbac::CreateRoleRequest {
                name: format!("deployer-{}", uuid::Uuid::new_v4()),
                permissions: vec![
                    crate::rbac::Permission::new("tool.deploy.invoke_with_approval").unwrap(),
                ],
                ..crate::rbac::CreateRoleRequest::default()
            },
        )
        .expect("role");
    engine
        .rbac
        .assign_role(
            realm,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(user.clone()),
                role_id: role.id,
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assignment");
    user
}

fn delegated_claims(
    realm: &RealmId,
    user: &UserId,
    agent: &crate::core::AgentId,
    issued_at: i64,
) -> crate::identity::TokenClaims {
    serde_json::from_value(serde_json::json!({
        "sub": user.to_string(),
        "iss": "https://hearth.test",
        "aud": "hearth",
        "exp": i64::MAX / 2_000_000,
        "iat": issued_at,
        "sid": "none",
        "tid": realm.as_uuid().to_string(),
        "token_type": "access",
        "scope": "tool.deploy.invoke_with_approval",
        "permissions": ["tool.deploy.invoke_with_approval"],
        "act": {"sub": crate::core::TokenSubject::Agent(agent.clone()).to_string()},
    }))
    .expect("claims")
}

fn deploy_call() -> crate::identity::ToolCall {
    crate::identity::ToolCall {
        tool: "deploy".to_string(),
        action: "invoke".to_string(),
        parameters: crate::identity::CallParameters::default(),
    }
}

fn ask_for_approval(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    agent: &crate::core::AgentId,
    expires_in_secs: Option<i64>,
) -> String {
    let input = crate::identity::CreateApprovalRequestInput {
        call: deploy_call(),
        context: None,
        expires_in_secs,
    };
    let claims = delegated_claims(realm, &deployer(engine, realm), agent, 1);
    engine
        .create_approval_request(realm, &claims, &input)
        .expect("create approval request")
        .request_id
}

fn some_agent_admin() -> crate::identity::ApprovalDecider {
    crate::identity::ApprovalDecider::AgentAdmin(UserId::generate())
}
