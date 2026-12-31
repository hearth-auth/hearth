use std::io::Write;
use std::sync::{Arc, Mutex};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, PepperKey, RateLimitConfig, UserStatus,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const MAX_FAILURES: u32 = 2;

fn engine(storage: &Arc<dyn StorageEngine>, pepper: Option<u32>) -> EmbeddedIdentityEngine {
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = EmbeddedAuditEngine::new(Arc::clone(storage), Arc::clone(&clock));
    let key = || PepperKey::new(vec![0x55; 32]).expect("key");
    let config = IdentityConfig {
        credential: match pepper {
            Some(version) => CredentialConfig::fast_for_testing_with_pepper(version, key()),
            None => CredentialConfig::fast_for_testing(),
        },
        rate_limit: RateLimitConfig {
            max_failed_attempts: MAX_FAILURES,
            ..RateLimitConfig::default()
        },
        ..IdentityConfig::default()
    };
    let audit = Arc::new(audit) as Arc<dyn AuditEngine>;
    EmbeddedIdentityEngine::new(Arc::clone(storage), clock, config, audit).expect("engine")
}

fn password(text: &str) -> CleartextPassword {
    CleartextPassword::from_string(text.to_string())
}

struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_missing_pepper_is_named_once_and_locks_nobody() {
    const RIGHT: &str = "quartz-lantern-4717-meadow";
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()));
    let storage = Arc::new(storage.expect("storage")) as Arc<dyn StorageEngine>;

    let (realm, user): (RealmId, UserId) = {
        let engine = engine(&storage, Some(1));
        let request = CreateRealmRequest {
            name: "acme".to_string(),
            config: None,
        };
        let realm = engine.create_realm(&request).expect("realm").id().clone();
        let request = CreateUserRequest {
            email: "ada@example.com".to_string(),
            display_name: "Ada".to_string(),
            ..Default::default()
        };
        let created = engine.create_user_with_password(
            &realm,
            &request,
            &password(RIGHT),
            UserStatus::Active,
        );
        let user = created.expect("user").id().clone();
        assert!(engine
            .verify_password(&realm, &user, &password(RIGHT))
            .expect("the right pepper"));
        (realm, user)
    };

    let log = Arc::new(Mutex::new(Vec::new()));
    let logged = Arc::clone(&log);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || Lines(Arc::clone(&logged)))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        for pepper in [None, Some(2)] {
            let engine = engine(&storage, pepper);
            for _ in 0..=MAX_FAILURES {
                let answer = engine.verify_password(&realm, &user, &password(RIGHT));
                assert!(
                    matches!(answer, Err(IdentityError::InvalidCredential { .. })),
                    "{answer:?}"
                );
            }
            assert_eq!(engine.login_lockout_remaining(&realm, &user), None);
        }
    });
    let log = String::from_utf8(log.lock().expect("log").clone()).expect("UTF-8");
    let named: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("security.password.pepper"))
        .collect();
    assert_eq!(named.len(), 1, "{log}");
    assert!(named[0].contains("ERROR"), "{log}");
    assert!(named[0].contains("pepper_version=1"), "{log}");
    assert!(!log.contains(RIGHT), "{log}");

    let repaired = engine(&storage, Some(1));
    assert!(repaired
        .verify_password(&realm, &user, &password(RIGHT))
        .expect("no lock"));
}
