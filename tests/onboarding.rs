use std::sync::{Arc, Mutex};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, SystemClock};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::onboarding::{
    consume_setup_token, ensure_setup_token, is_first_run, OnboardingError, OnboardingService,
    SETUP_TOKEN_FILENAME,
};
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, IdentityError, Realm,
    UpdateUserRequest, UserStatus,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;

#[derive(Default)]
struct RecordingEmailSender {
    messages: Mutex<Vec<EmailMessage>>,
}

impl RecordingEmailSender {
    fn last(&self) -> Option<EmailMessage> {
        self.messages.lock().expect("lock").last().cloned()
    }

    fn count(&self) -> usize {
        self.messages.lock().expect("lock").len()
    }
}

impl EmailSender for RecordingEmailSender {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.messages.lock().expect("lock").push(message.clone());
        Ok(())
    }
}

struct FailingEmailSender;

impl EmailSender for FailingEmailSender {
    fn send(&self, _message: &EmailMessage) -> Result<(), EmailError> {
        Err(EmailError::Transport {
            reason: "test-only failure".to_string(),
        })
    }
}

struct TestEnv {
    identity: Arc<dyn IdentityEngine>,
    authz: Arc<dyn RbacEngine>,
    email: Arc<RecordingEmailSender>,
    service: Arc<OnboardingService>,
    email_service: Arc<EmailService>,
    storage: Arc<HookedStorage>,
    temp: tempfile::TempDir,
}

impl TestEnv {
    fn new() -> Self {
        Self::with_email_sender(Arc::new(RecordingEmailSender::default()))
    }

    fn with_email_sender(email: Arc<RecordingEmailSender>) -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let storage_cfg = StorageConfig::dev(temp.path().to_path_buf());
        let storage = Arc::new(HookedStorage::new(Arc::new(
            EmbeddedStorageEngine::open(storage_cfg).expect("open storage"),
        )));
        let storage_dyn: Arc<dyn StorageEngine> = Arc::clone(&storage) as _;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let authz: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&storage_dyn),
            Arc::clone(&clock),
        ));
        let identity_cfg = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage_dyn),
            Arc::clone(&clock),
        ));
        let identity: Arc<dyn IdentityEngine> = Arc::new(
            EmbeddedIdentityEngine::new(
                Arc::clone(&storage_dyn),
                Arc::clone(&clock),
                identity_cfg,
                Arc::clone(&audit),
            )
            .expect("identity engine"),
        );
        let email_service = Arc::new(
            EmailService::new(
                Arc::clone(&email) as hearth::identity::SharedEmailSender,
                "Hearth".to_string(),
                None,
                EmailBranding::default(),
                String::new(),
                None,
            )
            .expect("email service"),
        );
        let service = Arc::new(OnboardingService::new(
            Arc::clone(&identity),
            Arc::clone(&authz),
            Arc::clone(&email_service),
            temp.path().to_path_buf(),
        ));
        Self {
            identity,
            authz,
            email,
            service,
            email_service,
            storage,
            temp,
        }
    }

    fn node(&self, data_dir: &std::path::Path) -> OnboardingService {
        OnboardingService::new(
            Arc::clone(&self.identity),
            Arc::clone(&self.authz),
            Arc::clone(&self.email_service),
            data_dir.to_path_buf(),
        )
    }

    fn start(&self, data_dir: &std::path::Path) -> Option<String> {
        let (identity, authz) = (self.identity.as_ref(), self.authz.as_ref());
        ensure_setup_token(identity, authz, data_dir, None, None, None, false).expect("start")
    }

    fn data_dir(&self) -> &std::path::Path {
        self.temp.path()
    }

    fn setup_token_path(&self) -> std::path::PathBuf {
        self.data_dir().join(SETUP_TOKEN_FILENAME)
    }

    fn seed_realm(&self, name: &str) -> Realm {
        self.identity
            .create_realm(&CreateRealmRequest {
                name: name.to_string(),
                config: None,
            })
            .expect("seed realm")
    }
}

#[test]
fn is_first_run_flips_after_first_realm() {
    let env = TestEnv::new();
    assert!(is_first_run(env.identity.as_ref()).expect("first-run check"));

    env.identity
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: None,
        })
        .expect("create realm");

    assert!(!is_first_run(env.identity.as_ref()).expect("first-run check"));
}

#[test]
fn ensure_setup_token_creates_file_on_first_run() {
    let env = TestEnv::new();
    let token = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        Some("https://auth.example.com"),
        None,
        None,
        false,
    )
    .expect("ensure")
    .expect("token expected on first run");

    assert_eq!(token.len(), 43, "base64url(32 bytes) = 43 chars");
    assert!(env.setup_token_path().exists());
}

#[test]
fn ensure_setup_token_is_idempotent_on_restart() {
    let env = TestEnv::new();
    let a = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("first call")
    .expect("token");
    let b = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("second call")
    .expect("token");
    assert_eq!(a, b, "restart must not rotate an uncompleted setup token");
}

#[test]
fn ensure_setup_token_preserves_file_when_realms_exist() {
    let env = TestEnv::new();
    std::fs::write(env.setup_token_path(), "existing-token").expect("seed");

    env.identity
        .create_realm(&CreateRealmRequest {
            name: "reconciled".to_string(),
            config: None,
        })
        .expect("create");

    let token = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure")
    .expect("token preserved when file exists");

    assert_eq!(token, "existing-token");
    assert!(
        env.setup_token_path().exists(),
        "token file must not be deleted"
    );
}

#[test]
fn consume_setup_token_accepts_matching_token() {
    let env = TestEnv::new();
    let token = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure")
    .expect("token");

    consume_setup_token(env.identity.as_ref(), env.data_dir(), &token).expect("match");
}

#[test]
fn consume_setup_token_rejects_mismatch() {
    let env = TestEnv::new();
    let _ = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure")
    .expect("token");

    let err = consume_setup_token(env.identity.as_ref(), env.data_dir(), "wrong-token")
        .expect_err("mismatch");
    assert!(matches!(err, OnboardingError::InvalidSetupToken));
}

#[test]
fn consume_setup_token_rejects_when_file_absent() {
    let env = TestEnv::new();
    let err = consume_setup_token(env.identity.as_ref(), env.data_dir(), "whatever")
        .expect_err("no file");
    assert!(matches!(err, OnboardingError::InvalidSetupToken));
}

#[test]
fn consume_setup_token_accepts_when_realms_exist_and_file_present() {
    let env = TestEnv::new();
    let token = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure")
    .expect("token");

    env.identity
        .create_realm(&CreateRealmRequest {
            name: "reconciled-default".to_string(),
            config: None,
        })
        .expect("create");

    consume_setup_token(env.identity.as_ref(), env.data_dir(), &token)
        .expect("token should still be valid — file exists and matches");
}

#[test]
fn setup_token_survives_realm_reconciliation() {
    let env = TestEnv::new();
    let token = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure")
    .expect("token on fresh instance");

    env.identity
        .create_realm(&CreateRealmRequest {
            name: "default".to_string(),
            config: None,
        })
        .expect("create realm");

    let token2 = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure after reconciliation")
    .expect("token should survive");

    assert_eq!(token, token2, "token must be the same across restarts");

    consume_setup_token(env.identity.as_ref(), env.data_dir(), &token)
        .expect("token still valid after reconciliation");
}

#[test]
fn complete_setup_creates_admin_and_sends_email() {
    let env = TestEnv::new();
    let _ = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure")
    .expect("token");
    let _ignored = env.seed_realm("hearth-prod");

    let pw = CleartextPassword::new(b"quartz lantern 4717 meadow orbit".to_vec());
    let outcome = env
        .service
        .complete_setup(
            "admin@example.com",
            "Root Admin",
            &pw,
            "https://auth.example.com",
        )
        .expect("complete_setup");

    assert_eq!(
        outcome.realm_id,
        hearth::core::RealmId::new(uuid::Uuid::nil()),
        "admin must land in the system realm"
    );
    let user = env
        .identity
        .get_user(&outcome.realm_id, &outcome.admin_user_id)
        .expect("get_user")
        .expect("user exists");
    assert_eq!(user.status(), UserStatus::PendingVerification);
    assert_eq!(user.email(), "admin@example.com");

    assert_eq!(env.email.count(), 1);
    let msg = env.email.last().expect("email sent");
    assert_eq!(msg.to, "admin@example.com");
    assert!(
        msg.text_body.contains(&outcome.verification_url),
        "text body should contain verification URL: {}",
        msg.text_body
    );
    assert!(
        outcome
            .verification_url
            .starts_with("https://auth.example.com/ui/admin/verify-email?token="),
        "verification URL must target admin route: {}",
        outcome.verification_url
    );

    let resolved = env
        .authz
        .resolve_permissions(&outcome.admin_user_id, &outcome.realm_id, None, None)
        .expect("resolve permissions");
    assert!(
        resolved
            .permissions
            .iter()
            .any(|p| p.as_str() == "hearth.admin"),
        "new admin should carry hearth.admin permission"
    );

    assert!(!env.setup_token_path().exists());
    assert!(!is_first_run(env.identity.as_ref()).expect("first-run check"));
}

#[test]
fn session_creation_blocked_for_pending_verification_user() {
    let env = TestEnv::new();
    let _ = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    );
    env.seed_realm("RealmX");
    let pw = CleartextPassword::new(b"a-password12".to_vec());
    let outcome = env
        .service
        .complete_setup(
            "pending@example.com",
            "Pending User",
            &pw,
            "http://localhost:8420",
        )
        .expect("complete_setup");

    let err = env
        .identity
        .create_session(
            &outcome.realm_id,
            &outcome.admin_user_id,
            &hearth::identity::SessionContext::default(),
        )
        .expect_err("pending user should not get a session");
    assert!(
        matches!(err, hearth::identity::IdentityError::UserNotVerified),
        "got {err:?}"
    );
}

#[test]
fn verify_email_token_activates_user_and_unblocks_session() {
    let env = TestEnv::new();
    let _ = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    );
    env.seed_realm("RealmY");
    let pw = CleartextPassword::new(b"another-password".to_vec());
    let outcome = env
        .service
        .complete_setup(
            "verify@example.com",
            "Verify Me",
            &pw,
            "http://localhost:8420",
        )
        .expect("complete_setup");

    let msg = env.email.last().expect("email captured");
    let token = msg
        .text_body
        .split("token=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("token in text body")
        .to_string();

    let user_id = env
        .identity
        .verify_email_token(&outcome.realm_id, &token)
        .expect("verify");
    assert_eq!(user_id, outcome.admin_user_id);

    let user = env
        .identity
        .get_user(&outcome.realm_id, &outcome.admin_user_id)
        .expect("get_user")
        .expect("user");
    assert_eq!(user.status(), UserStatus::Active);

    env.identity
        .create_session(
            &outcome.realm_id,
            &outcome.admin_user_id,
            &hearth::identity::SessionContext::default(),
        )
        .expect("active user can create sessions");
}

#[test]
fn verify_email_token_rejects_reuse() {
    let env = TestEnv::new();
    let _ = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    );
    env.seed_realm("RealmZ");
    let pw = CleartextPassword::new(b"password1-reuse".to_vec());
    let outcome = env
        .service
        .complete_setup("reuse@example.com", "Reuse", &pw, "http://localhost:8420")
        .expect("complete_setup");

    let msg = env.email.last().expect("email captured");
    let token = msg
        .text_body
        .split("token=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("token in text body")
        .to_string();

    env.identity
        .verify_email_token(&outcome.realm_id, &token)
        .expect("first use ok");

    let err = env
        .identity
        .verify_email_token(&outcome.realm_id, &token)
        .expect_err("reuse blocked");
    assert!(matches!(
        err,
        hearth::identity::IdentityError::VerificationTokenInvalid
    ));
}

#[test]
fn verify_email_token_rejects_unknown_token() {
    let env = TestEnv::new();
    let realm = env
        .identity
        .create_realm(&CreateRealmRequest {
            name: "other".to_string(),
            config: None,
        })
        .expect("create");

    let err = env
        .identity
        .verify_email_token(realm.id(), "not-a-real-token")
        .expect_err("unknown token rejected");
    assert!(matches!(
        err,
        hearth::identity::IdentityError::VerificationTokenInvalid
    ));
}

#[test]
fn complete_setup_refuses_when_setup_token_absent() {
    let env = TestEnv::new();
    env.seed_realm("pre-existing");

    let pw = CleartextPassword::new(b"pw".to_vec());
    let err = env
        .service
        .complete_setup("dup@example.com", "Dup", &pw, "http://localhost:8420")
        .expect_err("should refuse");
    assert!(
        matches!(err, OnboardingError::AlreadyConfigured),
        "got {err:?}"
    );
}

#[test]
fn a_refused_password_leaves_setup_open_for_the_same_address() {
    let env = TestEnv::new();
    ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure");
    let complete = |password: &str| {
        let password = CleartextPassword::from_string(password.to_string());
        let address = "admin@example.com";
        env.service
            .complete_setup(address, "Admin", &password, "http://localhost:8420")
    };

    let refused = complete("short");
    assert!(
        matches!(
            refused,
            Err(OnboardingError::Identity(
                IdentityError::InvalidInput { .. }
            ))
        ),
        "{refused:?}"
    );
    complete("quartz lantern 4717 meadow orbit").expect("the next try works");
}

#[test]
fn a_setup_that_is_switched_off_makes_no_administrator() {
    let env = TestEnv::new();
    let token = env.start(env.data_dir()).expect("token");
    for dev_mode in [false, true] {
        let off = env
            .node(env.data_dir())
            .with_dev_mode(dev_mode)
            .with_enabled(false);
        let page = off.verify_setup_token(&token);
        assert!(
            matches!(page, Err(OnboardingError::AlreadyConfigured)),
            "{page:?}"
        );
        let made = submit(&env, &off, "admin@example.com");
        assert!(
            matches!(made, Err(OnboardingError::AlreadyConfigured)),
            "{made:?}"
        );
    }
    assert_eq!(system_users(&env), Vec::<String>::new());
    submit(&env, &env.service, "admin@example.com").expect("switched on");
}

#[test]
fn setup_is_closed_once_an_administrator_is_active() {
    let env = TestEnv::new();
    let ensure = || {
        ensure_setup_token(
            env.identity.as_ref(),
            env.authz.as_ref(),
            env.data_dir(),
            None,
            None,
            None,
            false,
        )
        .expect("ensure")
    };
    let token = ensure().expect("token");
    env.service.verify_setup_token(&token).expect("open");
    let password = CleartextPassword::new(b"quartz lantern 4717 meadow orbit".to_vec());
    let system = hearth::core::RealmId::new(uuid::Uuid::nil());
    env.identity
        .create_user_with_password(
            &system,
            &CreateUserRequest {
                email: "admin@example.com".to_string(),
                display_name: "Admin".to_string(),
                ..Default::default()
            },
            &password,
            UserStatus::Active,
        )
        .expect("administrator");

    let closed = env.service.verify_setup_token(&token);
    assert!(
        matches!(closed, Err(OnboardingError::AlreadyConfigured)),
        "{closed:?}"
    );
    assert!(ensure().is_none(), "no new token at the next start");
    assert!(!env.setup_token_path().exists());
}

#[test]
fn complete_setup_succeeds_without_app_realms() {
    let env = TestEnv::new();
    let _ = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure")
    .expect("token");

    let pw = CleartextPassword::new(b"quartz lantern 4717 meadow orbit".to_vec());
    let outcome = env
        .service
        .complete_setup("admin@example.com", "Admin", &pw, "http://localhost:8420")
        .expect("complete_setup");

    assert_eq!(
        outcome.realm_id,
        hearth::core::RealmId::new(uuid::Uuid::nil())
    );

    assert!(!env.setup_token_path().exists());
}

#[test]
fn complete_setup_surfaces_email_delivery_failure() {
    let temp = tempfile::tempdir().expect("tempdir");
    let storage_cfg = StorageConfig::dev(temp.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(storage_cfg).expect("open storage"));
    let storage_dyn: Arc<dyn StorageEngine> = Arc::clone(&storage) as _;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let authz: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage_dyn),
        Arc::clone(&clock),
    ));
    let identity_cfg = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage_dyn),
        Arc::clone(&clock),
    ));
    let identity: Arc<dyn IdentityEngine> = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage_dyn),
            Arc::clone(&clock),
            identity_cfg,
            Arc::clone(&audit),
        )
        .expect("identity"),
    );
    let email_service = Arc::new(
        EmailService::new(
            Arc::new(FailingEmailSender) as hearth::identity::SharedEmailSender,
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    );
    let service = OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        email_service,
        temp.path().to_path_buf(),
    );

    let _ = ensure_setup_token(
        identity.as_ref(),
        authz.as_ref(),
        temp.path(),
        None,
        None,
        None,
        false,
    )
    .expect("ensure")
    .expect("token");

    identity
        .create_realm(&CreateRealmRequest {
            name: "T".to_string(),
            config: None,
        })
        .expect("seed realm");

    let pw = CleartextPassword::new(b"password1-email".to_vec());
    let err = service
        .complete_setup("boom@example.com", "B", &pw, "http://localhost:8420")
        .expect_err("email failure");
    assert!(
        matches!(err, OnboardingError::Email(_)),
        "expected Email(_), got {err:?}"
    );
    assert!(
        temp.path().join(SETUP_TOKEN_FILENAME).exists(),
        "the setup token stays until the mail is accepted, so that the form works again"
    );

    let mails = Arc::new(RecordingEmailSender::default());
    let working = EmailService::new(
        Arc::clone(&mails) as hearth::identity::SharedEmailSender,
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    let service = OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        Arc::new(working.expect("email service")),
        temp.path().to_path_buf(),
    );
    let pw = CleartextPassword::new(b"another-password-2".to_vec());
    let outcome = service
        .complete_setup("boom@example.com", "B", &pw, "http://localhost:8420")
        .expect("the same address works after the mail settings are fixed");
    assert_eq!(mails.count(), 1);
    assert!(identity
        .verify_password(&outcome.realm_id, &outcome.admin_user_id, &pw)
        .expect("verify"));
    assert!(!temp.path().join(SETUP_TOKEN_FILENAME).exists());
}

#[test]
fn ensure_setup_token_sends_notification_email_when_configured() {
    let env = TestEnv::new();
    let recording_sender = Arc::new(RecordingEmailSender::default());
    let email_service = EmailService::new(
        Arc::clone(&recording_sender) as hearth::identity::SharedEmailSender,
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .expect("email service");

    let token = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        Some("https://auth.example.com"),
        Some(&email_service),
        Some("ops@example.com"),
        false,
    )
    .expect("ensure")
    .expect("token on first run");

    assert_eq!(
        recording_sender.count(),
        1,
        "exactly one notification email sent"
    );
    let msg = recording_sender.last().expect("message recorded");
    assert_eq!(msg.to, "ops@example.com");
    assert!(
        msg.text_body.contains(&token),
        "notification text must contain the setup token: {}",
        msg.text_body
    );
}

#[test]
fn ensure_setup_token_absolute_url_when_base_url_absent() {
    let env = TestEnv::new();
    let recording_sender = Arc::new(RecordingEmailSender::default());
    let email_service = EmailService::new(
        Arc::clone(&recording_sender) as hearth::identity::SharedEmailSender,
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .expect("email service");

    ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        None,
        Some(&email_service),
        Some("ops@example.com"),
        false,
    )
    .expect("ensure")
    .expect("token on first run");

    let msg = recording_sender.last().expect("message recorded");
    assert!(
        msg.text_body.contains("http://"),
        "setup URL must be absolute even when base_url is absent: {}",
        msg.text_body
    );
}

#[test]
fn ensure_setup_token_no_email_when_sender_absent() {
    let env = TestEnv::new();
    let token = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        Some("https://auth.example.com"),
        None,
        Some("ops@example.com"),
        false,
    )
    .expect("ensure")
    .expect("token on first run");

    assert_eq!(token.len(), 43);
}

#[test]
fn ensure_setup_token_failing_email_is_non_fatal() {
    let env = TestEnv::new();
    let email_service = EmailService::new(
        Arc::new(FailingEmailSender) as hearth::identity::SharedEmailSender,
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .expect("email service");

    let token = ensure_setup_token(
        env.identity.as_ref(),
        env.authz.as_ref(),
        env.data_dir(),
        Some("https://auth.example.com"),
        Some(&email_service),
        Some("ops@example.com"),
        false,
    )
    .expect("ensure must succeed even when email fails")
    .expect("token on first run");

    assert_eq!(
        token.len(),
        43,
        "token still generated despite email failure"
    );
}

fn submit(env: &TestEnv, service: &OnboardingService, email: &str) -> Result<(), OnboardingError> {
    let password = CleartextPassword::new(b"quartz lantern 4717 meadow orbit".to_vec());
    let done = service.complete_setup(email, "Admin", &password, "http://localhost:8420")?;
    let access = env
        .authz
        .resolve_permissions(&done.admin_user_id, &done.realm_id, None, None)
        .expect("permissions");
    assert!(access
        .permissions
        .iter()
        .any(|p| p.as_str() == "hearth.admin"));
    Ok(())
}

fn system_users(env: &TestEnv) -> Vec<String> {
    let system = hearth::core::RealmId::new(uuid::Uuid::nil());
    let page = hearth::core::PageRequest::new(0, 10);
    let users = env
        .identity
        .list_users(&system, &page)
        .expect("users")
        .items;
    users.iter().map(|u| u.email().to_string()).collect()
}

#[test]
fn a_setup_that_finishes_during_another_leaves_one_administrator() {
    let env = Arc::new(TestEnv::new());
    env.start(env.data_dir())
        .expect("the first start opens setup");

    let other = Arc::clone(&env);
    env.storage
        .before_next_write("rba:first_administrator", move || {
            submit(&other, &other.service, "there@example.com").expect("the other submit");
        });
    let late = submit(&env, &env.service, "here@example.com");
    env.storage.assert_hook_ran();

    assert!(
        matches!(late, Err(OnboardingError::AlreadyConfigured)),
        "one setup token makes one administrator: {late:?}"
    );
    assert_eq!(system_users(&env), ["there@example.com"]);
}

#[test]
fn only_the_waiting_administrator_can_repeat_the_setup_on_any_node() {
    let env = TestEnv::new();
    let other_dir = tempfile::tempdir().expect("tempdir");
    let other_node = env.node(other_dir.path());
    env.start(env.data_dir())
        .expect("the first start opens setup");
    let token = env.start(other_dir.path()).expect("on both nodes");
    let password = CleartextPassword::new(b"quartz lantern 4717 meadow orbit".to_vec());
    let first = env
        .service
        .complete_setup("admin@example.com", "Admin", &password, "http://x")
        .expect("setup");

    let second = submit(&env, &other_node, "second@example.com");
    assert!(
        matches!(second, Err(OnboardingError::AlreadyConfigured)),
        "{second:?}"
    );
    assert_eq!(system_users(&env), ["admin@example.com"]);
    submit(&env, &other_node, "admin@example.com").expect("the same address asks for a new link");
    assert_eq!(system_users(&env), ["admin@example.com"]);

    let verified = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..UpdateUserRequest::default()
    };
    env.identity
        .update_user(&first.realm_id, &first.admin_user_id, &verified)
        .expect("the link was opened");
    assert_eq!(env.start(env.data_dir()), None, "closed after a restart");
    let checked = other_node.verify_setup_token(&token);
    assert!(
        matches!(checked, Err(OnboardingError::AlreadyConfigured)),
        "the other node's page stays open: {checked:?}"
    );
}

#[test]
fn setup_stays_closed_after_the_administrator_was_deleted() {
    let env = TestEnv::new();
    env.start(env.data_dir()).expect("open");
    let password = CleartextPassword::new(b"quartz lantern 4717 meadow orbit".to_vec());
    let request = CreateUserRequest {
        email: "admin@example.com".to_string(),
        display_name: "Admin".to_string(),
        ..CreateUserRequest::default()
    };
    let system = hearth::core::RealmId::new(uuid::Uuid::nil());
    let admin = env
        .identity
        .create_user_with_password(&system, &request, &password, UserStatus::Active)
        .expect("an administrator of an older version");
    let closed = submit(&env, &env.service, "new@example.com");
    assert!(
        matches!(closed, Err(OnboardingError::AlreadyConfigured)),
        "{closed:?}"
    );

    env.identity
        .delete_user(&system, admin.id())
        .expect("delete");
    let late = submit(&env, &env.service, "new@example.com");
    assert!(
        matches!(late, Err(OnboardingError::AlreadyConfigured)),
        "a page that was open all the time: {late:?}"
    );
    assert_eq!(env.start(env.data_dir()), None, "setup opens only once");
}

#[test]
fn setup_stays_closed_after_the_administrator_that_it_made_was_deleted() {
    let env = TestEnv::new();
    env.start(env.data_dir()).expect("open");
    submit(&env, &env.service, "admin@example.com").expect("setup");
    let system = hearth::core::RealmId::new(uuid::Uuid::nil());
    let admin = env
        .identity
        .get_user_by_email(&system, "admin@example.com")
        .expect("read")
        .expect("administrator");
    env.identity
        .delete_user(&system, admin.id())
        .expect("delete");
    assert_eq!(env.start(env.data_dir()), None, "setup opens only once");
}

#[test]
fn an_administrator_made_on_the_host_closes_a_setup_that_never_finished() {
    let env = TestEnv::new();
    env.start(env.data_dir()).expect("setup is open");
    env.storage
        .lose_answer_of_next_write("rba:first_administrator");
    let stuck = submit(&env, &env.service, "waiting@example.com");
    assert!(matches!(stuck, Err(OnboardingError::Authz(_))), "{stuck:?}");
    env.start(env.data_dir())
        .expect("the same address can finish the setup");

    let request = CreateUserRequest {
        email: "host@example.com".to_string(),
        display_name: "Host".to_string(),
        ..CreateUserRequest::default()
    };
    let password = CleartextPassword::new(b"quartz lantern 4717 meadow orbit".to_vec());
    env.identity
        .create_user_with_password(
            &hearth::core::RealmId::new(uuid::Uuid::nil()),
            &request,
            &password,
            UserStatus::Active,
        )
        .expect("the administrator from the host");

    assert_eq!(env.start(env.data_dir()), None);
    assert!(matches!(
        submit(&env, &env.service, "waiting@example.com"),
        Err(OnboardingError::InvalidSetupToken | OnboardingError::AlreadyConfigured)
    ));
}
