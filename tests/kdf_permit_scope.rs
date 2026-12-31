use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Request};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, SystemClock};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    gate, init_gate, CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, IdentityFacade, KdfGateConfig,
    RealmConfig, RegisterUserRequest, RegistrationPolicy, UpdateUserRequest, User, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;
use tower::ServiceExt as _;

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a brand new passphrase";
const SESSION_ROW: &str = "ses:id:";
const CREDENTIAL_ROW: &str = "cred:user:";
const NOT_WRITTEN: usize = usize::MAX;

struct Rig {
    _dir: tempfile::TempDir,
    storage: Arc<HookedStorage>,
    identity: Arc<dyn IdentityEngine>,
    facade: IdentityFacade,
    app: axum::Router,
    realm: hearth::identity::Realm,
    user: User,
}

fn password(cleartext: &str) -> CleartextPassword {
    CleartextPassword::from_string(cleartext.to_string())
}

fn rig() -> Rig {
    assert!(
        init_gate(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(50),
            ..KdfGateConfig::default()
        }),
        "init_gate must win the OnceLock"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(HookedStorage::new(Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    )));
    let engine_storage = Arc::clone(&storage) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&engine_storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&engine_storage),
            Arc::clone(&clock),
            config,
            Arc::clone(&audit),
        )
        .expect("engine"),
    ) as Arc<dyn IdentityEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(engine_storage, Arc::clone(&clock)))
        as Arc<dyn RbacEngine>;
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                ..RealmConfig::default()
            }),
        })
        .expect("realm");
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "ada@example.com".to_string(),
                display_name: "Ada".to_string(),
                ..Default::default()
            },
        )
        .expect("user");
    identity
        .set_password(realm.id(), user.id(), &password(PASSWORD))
        .expect("set password");
    let active = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..Default::default()
    };
    identity
        .update_user(realm.id(), user.id(), &active)
        .expect("activate");
    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .expect("email service");
    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        Arc::new(email),
        dir.path().to_path_buf(),
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        rbac,
        audit,
        onboarding,
        CookieSecret::from_bytes([3u8; 32]),
        None,
        clock,
    )
    .with_dev_mode(true);
    Rig {
        _dir: dir,
        storage,
        facade: IdentityFacade::from(Arc::clone(&identity)),
        identity,
        app: web::router(state),
        realm,
        user,
    }
}

impl Rig {
    fn free_permits_at_next_write_of(&self, row: &str) -> Arc<AtomicUsize> {
        let seen = Arc::new(AtomicUsize::new(NOT_WRITTEN));
        let at_write = Arc::clone(&seen);
        self.storage.before_next_write(row, move || {
            at_write.store(gate().available_permits(), Ordering::SeqCst);
        });
        seen
    }

    async fn sign_in(&self) {
        let sign_in = Request::builder()
            .method("POST")
            .uri("/ui/realms/acme/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "email=ada%40example.com&password={}",
                PASSWORD.replace(' ', "+")
            )))
            .expect("request");
        let answer = self.app.clone().oneshot(sign_in).await.expect("answer");
        let cookies = answer.headers().get_all(header::SET_COOKIE);
        assert!(
            cookies
                .iter()
                .any(|cookie| cookie.as_bytes().starts_with(b"hearth_ui_session=")),
            "{} without a session",
            answer.status()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_sign_in_writes_its_session_without_a_permit() {
    let rig = rig();
    let free = rig.free_permits_at_next_write_of(SESSION_ROW);

    rig.sign_in().await;

    assert_eq!(free.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_compute_metric_counts_no_session_write() {
    const SLOW_WRITE: Duration = Duration::from_millis(1500);
    let rig = rig();
    let compute = || {
        let histogram = &hearth::metrics::metrics().kdf_compute_seconds;
        (histogram.get_sample_count(), histogram.get_sample_sum())
    };
    let (hashes, seconds) = compute();
    rig.storage
        .before_next_write(SESSION_ROW, || std::thread::sleep(SLOW_WRITE));

    rig.sign_in().await;

    rig.storage.assert_hook_ran();
    let (hashes_after, seconds_after) = compute();
    assert!(hashes_after > hashes, "the sign-in ran no hash");
    assert!(
        seconds_after - seconds < SLOW_WRITE.as_secs_f64(),
        "{} s of hashing contains the session write",
        seconds_after - seconds
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_password_is_written_without_a_permit() {
    let rig = rig();
    let free = rig.free_permits_at_next_write_of(CREDENTIAL_ROW);

    let change = rig.facade.change_password(
        rig.realm.id(),
        rig.user.id(),
        password(PASSWORD),
        password(NEW_PASSWORD),
    );
    gate()
        .admitted(change)
        .await
        .expect("admitted")
        .expect("password changed");

    assert_eq!(free.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_password_is_written_without_a_permit() {
    let rig = rig();
    let token = rig
        .identity
        .request_password_reset(rig.realm.id(), "ada@example.com")
        .expect("reset")
        .expect("token");
    let free = rig.free_permits_at_next_write_of(CREDENTIAL_ROW);

    let reset =
        rig.facade
            .reset_password_with_token(rig.realm.id(), &token, password(NEW_PASSWORD));
    gate()
        .admitted(reset)
        .await
        .expect("admitted")
        .expect("password reset");

    assert_eq!(free.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registration_is_written_without_a_permit() {
    let rig = rig();
    let free = rig.free_permits_at_next_write_of(CREDENTIAL_ROW);

    let register = rig.facade.register_user(
        rig.realm.id(),
        RegisterUserRequest {
            email: "grace@example.com".to_string(),
            display_name: "Grace".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            password: password(PASSWORD),
            invitation_token: None,
            client_ip: None,
        },
    );
    gate()
        .admitted_to_create(register)
        .await
        .expect("admitted")
        .expect("registered");

    assert_eq!(free.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_administrators_password_write_holds_no_permit() {
    let rig = rig();
    let free = rig.free_permits_at_next_write_of(CREDENTIAL_ROW);

    rig.facade
        .set_password(rig.realm.id(), rig.user.id(), password(NEW_PASSWORD))
        .await
        .expect("password set");

    assert_eq!(free.load(Ordering::SeqCst), 1);
}
