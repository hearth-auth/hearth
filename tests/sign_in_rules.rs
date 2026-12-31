use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, ImportUserRequest, MfaProof,
    RawCredential, RealmConfig, Session, SessionContext, UserStatus,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;

const PASSWORD: &str = "Correct-Horse-Battery-9!";
const LIMIT: usize = 5;
const REALM_ROWS: &str = "realm:id:";

struct Server {
    engine: EmbeddedIdentityEngine,
    storage: Arc<HookedStorage>,
    clock: Arc<FakeClock>,
}

fn start(dir: &Path) -> Server {
    let disk = EmbeddedStorageEngine::open(StorageConfig::dev(dir.to_path_buf())).expect("storage");
    let storage = Arc::new(HookedStorage::new(Arc::new(disk)));
    let fake = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let clock = Arc::clone(&fake) as Arc<dyn Clock>;
    let shared = Arc::clone(&storage) as Arc<dyn StorageEngine>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&shared),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let engine = EmbeddedIdentityEngine::new(shared, clock, config, audit).expect("engine");
    Server {
        engine,
        storage,
        clock: fake,
    }
}

fn password(text: &str) -> CleartextPassword {
    CleartextPassword::from_string(text.to_string())
}

fn person() -> CreateUserRequest {
    CreateUserRequest {
        email: "ada@example.com".to_string(),
        display_name: "Ada".to_string(),
        ..CreateUserRequest::default()
    }
}

impl Server {
    fn realm(&self, config: RealmConfig) -> RealmId {
        let request = CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(config),
        };
        let realm = self.engine.create_realm(&request).expect("realm");
        realm.id().clone()
    }

    fn user(&self, realm: &RealmId) -> UserId {
        let user = self.engine.create_user(realm, &person()).expect("user");
        self.with_password(realm, user.id())
    }

    fn with_password(&self, realm: &RealmId, user: &UserId) -> UserId {
        self.engine
            .set_password(realm, user, &password(PASSWORD))
            .expect("set password");
        user.clone()
    }

    fn tries(&self, realm: &RealmId, user: &UserId, text: &str) -> Result<bool, IdentityError> {
        self.engine.verify_password(realm, user, &password(text))
    }

    fn is_locked(&self, realm: &RealmId, user: &UserId) -> bool {
        matches!(
            self.tries(realm, user, PASSWORD),
            Err(IdentityError::RateLimited)
        )
    }

    fn session(&self, realm: &RealmId, user: &UserId) -> Result<Session, IdentityError> {
        let context = SessionContext {
            mfa_proof: MfaProof::Proved,
            ..SessionContext::default()
        };
        self.engine.create_session(realm, user, &context)
    }
}

#[test]
fn wrong_passwords_at_the_same_time_stop_at_the_limit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = Arc::new(start(dir.path()));
    let realm = server.realm(RealmConfig::default());
    let user = server.user(&realm);
    let checked = Arc::new(AtomicUsize::new(0));

    let guess_on = {
        let (server, checked) = (Arc::clone(&server), Arc::clone(&checked));
        let (realm, user) = (realm.clone(), user.clone());
        move || {
            for _ in 0..2 * LIMIT {
                if matches!(server.tries(&realm, &user, "wrong-password-1"), Ok(false)) {
                    checked.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    };
    let between_the_count_and_the_check = Arc::clone(&server.storage);
    server.storage.after_next_read("cred:", move || {
        between_the_count_and_the_check.after_next_read("cred:", guess_on);
    });
    let first = server.tries(&realm, &user, "wrong-password-1");

    server.storage.assert_hook_ran();
    assert_eq!(first.ok(), Some(false));
    assert_eq!(1 + checked.load(Ordering::SeqCst), LIMIT);
    assert!(server.is_locked(&realm, &user));
    drop(server);
    assert!(start(dir.path()).is_locked(&realm, &user));
}

#[test]
fn a_right_password_gives_the_guesses_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path());
    let realm = server.realm(RealmConfig::default());
    let user = server.user(&realm);

    for _ in 0..3 {
        for _ in 1..LIMIT {
            assert_eq!(
                server.tries(&realm, &user, "wrong-password-1").ok(),
                Some(false)
            );
        }
        assert_eq!(server.tries(&realm, &user, PASSWORD).ok(), Some(true));
    }
}

#[test]
fn a_password_that_could_not_be_checked_is_no_wrong_guess() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path());
    let realm = server.realm(RealmConfig::default());
    let user = server.user(&realm);

    for _ in 0..2 * LIMIT {
        server.storage.refuse_read(0, "cred:");
        let answer = server.tries(&realm, &user, PASSWORD);
        assert!(
            matches!(answer, Err(IdentityError::Storage(_))),
            "{answer:?}"
        );
    }
    assert_eq!(server.tries(&realm, &user, PASSWORD).ok(), Some(true));
}

#[test]
fn a_locked_operator_stays_locked_after_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path());
    let realm = RealmId::system();
    let operator = server
        .engine
        .create_admin_user(&person())
        .expect("operator");
    let operator = server.with_password(&realm, operator.id());
    for _ in 0..LIMIT {
        assert_eq!(
            server.tries(&realm, &operator, "wrong-password-1").ok(),
            Some(false)
        );
    }
    assert!(server.is_locked(&realm, &operator));
    drop(server);

    assert!(start(dir.path()).is_locked(&realm, &operator));
}

fn imported(server: &Server, realm: &RealmId, text: &str) -> UserId {
    let request = ImportUserRequest {
        id: None,
        email: format!("{}@example.com", uuid::Uuid::new_v4()),
        display_name: "Ada".to_string(),
        first_name: "Ada".to_string(),
        last_name: "Example".to_string(),
        status: UserStatus::Active,
        credential: Some(RawCredential {
            phc_string: bcrypt::hash(text, 4).expect("bcrypt"),
            created_at_micros: None,
            pepper_version: None,
        }),
        attributes: std::collections::BTreeMap::new(),
        restored: None,
    };
    let user = server.engine.import_user(realm, &request).expect("import");
    user.id().clone()
}

#[test]
fn a_long_bcrypt_password_survives_a_typo_in_its_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path());
    let realm = server.realm(RealmConfig::default());
    let real = format!("{}-real", "a".repeat(72));
    let user = imported(&server, &realm, &real);

    let typo = format!("{}-raal", "a".repeat(72));
    assert_eq!(server.tries(&realm, &user, &typo).ok(), Some(true));
    assert_eq!(server.tries(&realm, &user, &real).ok(), Some(true));
}

#[test]
fn the_first_72_bytes_do_not_replace_a_longer_bcrypt_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path());
    let realm = server.realm(RealmConfig::default());
    let start_of_it = "a".repeat(72);
    let real = format!("{start_of_it}-real");
    let user = imported(&server, &realm, &real);

    assert_eq!(server.tries(&realm, &user, &start_of_it).ok(), Some(true));
    assert_eq!(server.tries(&realm, &user, &real).ok(), Some(true));
}

#[test]
fn a_bcrypt_password_is_hashed_again_only_below_72_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path());
    let realm = server.realm(RealmConfig::default());
    for (length, hashed_again) in [(71, true), (72, false)] {
        let real = "a".repeat(length);
        let user = imported(&server, &realm, &real);
        assert_eq!(server.tries(&realm, &user, &real).ok(), Some(true));
        assert_eq!(server.tries(&realm, &user, &real).ok(), Some(true));
        let key = format!("cred:user:{}", user.as_uuid());
        let row = server.storage.get(&realm, key.as_bytes()).expect("read");
        let row = String::from_utf8_lossy(&row.expect("credential")).into_owned();
        assert_eq!(row.contains("argon2id"), hashed_again, "{length}: {row}");
    }
}

fn each_lost_realm_read<T: std::fmt::Debug>(
    server: &Server,
    act: impl Fn() -> Result<T, IdentityError>,
) -> Vec<(usize, Result<T, IdentityError>)> {
    let mut answers = Vec::new();
    loop {
        let nth = answers.len();
        server.storage.refuse_read(nth, REALM_ROWS);
        let answer = act();
        if server.storage.forget_refused_read() {
            return answers;
        }
        answers.push((nth, answer));
    }
}

#[test]
fn a_sign_in_whose_realm_cannot_be_read_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path());
    let realm = server.realm(RealmConfig {
        session_ttl_micros: Some(60_000_000),
        max_concurrent_sessions: Some(1000),
        ..RealmConfig::default()
    });
    let user = server.user(&realm);

    let sessions = each_lost_realm_read(&server, || server.session(&realm, &user));
    assert!(sessions.len() >= 5, "{sessions:?}");
    for (nth, answer) in sessions {
        assert!(
            matches!(answer, Err(IdentityError::Storage(_))),
            "read {nth}: {answer:?}"
        );
    }
    let passwords = each_lost_realm_read(&server, || server.tries(&realm, &user, PASSWORD));
    assert!(passwords.len() >= 2, "{passwords:?}");
    for (nth, answer) in passwords {
        assert!(
            matches!(answer, Err(IdentityError::Storage(_))),
            "read {nth}: {answer:?}"
        );
    }
}

#[test]
fn an_app_never_gets_a_longer_lifetime_than_its_realm_allows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path());
    let realm = server.realm(RealmConfig {
        access_token_ttl_micros: Some(60_000_000),
        ..RealmConfig::default()
    });
    let user = server.user(&realm);
    let session = server.session(&realm, &user).expect("session");

    let tokens = each_lost_realm_read(&server, || {
        server.engine.issue_tokens(&realm, &user, session.id())
    });
    assert!(tokens.len() >= 2, "{}", tokens.len());
    for (nth, answer) in tokens {
        if let Ok(tokens) = answer {
            let claims = server.engine.validate_token(&realm, tokens.access_token());
            let claims = claims.expect("a token of this realm");
            assert_eq!(claims.exp - claims.iat, 60, "read {nth}");
        }
    }
}

#[test]
fn a_mailed_link_does_not_outlive_its_time_when_the_realm_cannot_be_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path());
    let minute = 60_000_000;
    let realm = server.realm(RealmConfig {
        magic_link_ttl_micros: Some(minute),
        password_reset_token_ttl_micros: Some(minute),
        ..RealmConfig::default()
    });
    server.user(&realm);
    let email = person().email;
    let magic = server.engine.request_magic_link(&realm, &email);
    let magic = magic.expect("magic link").token().to_string();
    let reset = server.engine.request_password_reset(&realm, &email);
    let reset = reset.expect("password link").expect("token");
    server.clock.advance(2 * minute);

    let signed_in =
        each_lost_realm_read(&server, || server.engine.redeem_magic_link(&realm, &magic));
    assert!(!signed_in.is_empty());
    for (nth, answer) in signed_in {
        assert!(
            matches!(answer, Err(IdentityError::Storage(_))),
            "magic link, read {nth}: {answer:?}"
        );
    }
    let kinds = each_lost_realm_read(&server, || server.engine.password_link_kind(&realm, &reset));
    assert!(!kinds.is_empty());
    for (nth, answer) in kinds {
        assert!(
            !matches!(answer, Ok(Some(_))),
            "page, read {nth}: {answer:?}"
        );
    }
    let new = password("Another-Horse-Battery-8!");
    let changed = each_lost_realm_read(&server, || {
        server
            .engine
            .reset_password_with_token(&realm, &reset, &new)
    });
    assert!(!changed.is_empty());
    for (nth, answer) in changed {
        assert!(
            matches!(answer, Err(IdentityError::Storage(_))),
            "password link, read {nth}: {answer:?}"
        );
    }
}
