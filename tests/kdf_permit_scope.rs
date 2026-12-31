use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Request};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    admin_gate, gate, init_gate, CleartextPassword, CreateRealmRequest, CreateUserRequest,
    CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, IdentityError,
    IdentityFacade, KdfGateConfig, PasswordPolicy, RealmConfig, RegisterUserRequest,
    RegistrationPolicy, UpdateRealmRequest, UpdateUserRequest, User, UserStatus,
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
const RESET_LINK_CLAIM: &str = "consumed:reset:";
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
    let rig = rig();
    let hashes = || {
        hearth::metrics::metrics()
            .kdf_compute_seconds
            .get_sample_count()
    };
    let before = hashes();
    let at_write = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&at_write);
    rig.storage.before_next_write(SESSION_ROW, move || {
        *seen.lock().expect("seen") = Some(hashes());
    });

    rig.sign_in().await;

    let at_write = at_write.lock().expect("seen").expect("a session write");
    assert!(at_write > before, "the hash is measured before the write");
    assert_eq!(hashes(), at_write, "nothing after the write is measured");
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

fn assert_shed<T: std::fmt::Debug>(call: &str, answer: &Result<T, IdentityError>) {
    assert!(
        matches!(answer, Err(IdentityError::KdfOverloaded { .. })),
        "{call}: {answer:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_hashes_asks_for_a_permit_on_its_own() {
    let rig = rig();
    let (realm, user) = (rig.realm.id(), rig.user.id());
    let facade = &rig.facade;
    let new_user = CreateUserRequest {
        email: "grace@example.com".to_string(),
        display_name: "Grace".to_string(),
        ..Default::default()
    };
    let held = gate().admit().await.expect("the only permit");

    assert_shed(
        "set_password",
        &facade
            .set_password(realm, user, password(NEW_PASSWORD))
            .await,
    );
    assert_shed(
        "verify_password",
        &facade
            .verify_password(realm, user, password(PASSWORD))
            .await,
    );
    assert_shed(
        "check_new_password",
        &facade
            .check_new_password(realm, user, password(NEW_PASSWORD))
            .await,
    );
    assert_shed(
        "create_user_with_password",
        &facade
            .create_user_with_password(realm, &new_user, password(PASSWORD), UserStatus::Active)
            .await,
    );
    assert_shed(
        "verify_totp_enrollment",
        &facade.verify_totp_enrollment(realm, user, "123456").await,
    );
    assert_shed(
        "confirm_totp_replacement",
        &facade
            .confirm_totp_replacement(realm, user, uuid::Uuid::new_v4(), "123456")
            .await,
    );
    assert_shed(
        "regenerate_recovery_codes",
        &facade.regenerate_recovery_codes(realm, user).await,
    );

    drop(held);
    assert!(facade
        .verify_password(realm, user, password(PASSWORD))
        .await
        .expect("verified"));
    assert_eq!(gate().available_permits(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operators_password_takes_a_permit_of_the_admin_gate() {
    let rig = rig();
    let operator = rig
        .identity
        .create_admin_user(&CreateUserRequest {
            email: "root@example.com".to_string(),
            display_name: "Root".to_string(),
            ..Default::default()
        })
        .expect("operator");
    let system = RealmId::new(uuid::Uuid::nil());
    let set = async || {
        rig.facade
            .set_password(&system, operator.id(), password(PASSWORD))
            .await
    };
    let flood = gate().admit().await.expect("the only shared permit");
    set()
        .await
        .expect("a tenant flood does not stop an operator");
    drop(flood);

    let mut admin = Vec::new();
    while admin_gate().available_permits() > 0 {
        admin.push(admin_gate().admit().await.expect("an admin permit"));
    }
    assert_shed("set_password of an operator", &set().await);
}

async fn assert_the_reset_link_survives_a_shed_at(
    rig: Rig,
    row: &str,
    first: impl FnOnce() + Send + 'static,
) {
    let realm = rig.realm.id();
    let policy = PasswordPolicy {
        history_depth: Some(2),
        ..PasswordPolicy::default()
    };
    let config = RealmConfig {
        password_policy: Some(policy),
        ..rig.realm.config().clone()
    };
    let update = UpdateRealmRequest {
        config: Some(config),
        ..Default::default()
    };
    rig.identity.update_realm(realm, &update).expect("policy");
    let token = rig
        .identity
        .request_password_reset(realm, "ada@example.com")
        .expect("reset")
        .expect("token");
    let reset = async || {
        let reset = rig
            .facade
            .reset_password_with_token(realm, &token, password(NEW_PASSWORD));
        gate().admitted(reset).await.expect("admitted")
    };
    let flood = Arc::new(Mutex::new(None));
    let starts = Arc::clone(&flood);
    rig.storage.before_next_write(row, move || {
        first();
        let admit = tokio::runtime::Handle::current().block_on(gate().admit());
        *starts.lock().expect("flood") = Some(admit.expect("a free permit"));
    });

    assert_shed("the next hash of the reset", &reset().await);

    rig.storage.assert_hook_ran();
    flood.lock().expect("flood").take();
    reset().await.expect("the same link sets the password");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_link_survives_a_shed_of_its_last_hash() {
    assert_the_reset_link_survives_a_shed_at(rig(), RESET_LINK_CLAIM, || ()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_link_survives_a_shed_after_a_lost_write_race() {
    let rig = rig();
    let (identity, realm, user) = (
        Arc::clone(&rig.identity),
        rig.realm.id().clone(),
        rig.user.id().clone(),
    );
    let renames = move || {
        let renamed = UpdateUserRequest {
            display_name: Some("Countess".to_string()),
            ..Default::default()
        };
        identity
            .update_user(&realm, &user, &renamed)
            .expect("another change of the user");
    };
    assert_the_reset_link_survives_a_shed_at(rig, CREDENTIAL_ROW, renames).await;
}
