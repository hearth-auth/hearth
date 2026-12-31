use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::{Arc, Mutex};

use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, EmailBranding, EmailError, EmailMessage, EmailSender,
    MailedCodeUse, RealmConfig, RequiredAction, UpdateUserRequest,
};

struct CapturingEmailSender {
    messages: Mutex<Vec<EmailMessage>>,
}

impl CapturingEmailSender {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            messages: Mutex::new(Vec::new()),
        })
    }

    fn last_otp_code(&self) -> Option<String> {
        let guard = self.messages.lock().unwrap();
        let body = guard.last()?.text_body.clone();
        body.rsplit_once(": ")
            .map(|(_, rest)| rest.trim().chars().take(6).collect())
    }
}

impl EmailSender for CapturingEmailSender {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.messages.lock().unwrap().push(message.clone());
        Ok(())
    }
}

const HMAC_KEY: &[u8] = b"test-email-otp-hmac-key-not-for-prod";

fn now_unix_ts() -> u64 {
    u64::try_from(SystemClock.now().as_secs()).unwrap_or_default()
}

fn make_email_service(sender: Arc<CapturingEmailSender>) -> hearth::identity::EmailService {
    hearth::identity::EmailService::new(
        sender,
        "Hearth Test".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .expect("EmailService::new")
}

#[tokio::test]
async fn email_otp_does_not_verify_for_a_different_address() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("email-otp-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let sender = CapturingEmailSender::new();
    let svc = make_email_service(sender.clone());
    let now = now_unix_ts();

    let nonce = harness
        .identity()
        .issue_email_otp(
            realm.id(),
            "mallory@example.com",
            HMAC_KEY,
            &svc,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect("issue_email_otp");
    let code = sender.last_otp_code().expect("code");

    let err = harness
        .identity()
        .verify_email_otp(
            realm.id(),
            &nonce,
            "victim@example.com",
            &code,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect_err("a code mailed to mallory must not verify for victim");
    assert!(
        matches!(err, hearth::identity::IdentityError::InvalidEmailOtp),
        "expected InvalidEmailOtp, got {err:?}"
    );
}

#[tokio::test]
async fn email_otp_issue_verify_round_trip() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("email-otp-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let sender = CapturingEmailSender::new();
    let svc = make_email_service(sender.clone());
    let now = now_unix_ts();

    let nonce = harness
        .identity()
        .issue_email_otp(
            realm.id(),
            "alice@example.com",
            HMAC_KEY,
            &svc,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect("issue_email_otp should succeed");

    assert!(!nonce.is_empty(), "nonce must be non-empty");

    let code = sender
        .last_otp_code()
        .expect("capturing sender must have a code");
    assert_eq!(code.len(), 6, "OTP code must be 6 digits");
    assert!(
        code.chars().all(|c| c.is_ascii_digit()),
        "OTP must be numeric"
    );

    harness
        .identity()
        .verify_email_otp(
            realm.id(),
            &nonce,
            "alice@example.com",
            &code,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect("verify_email_otp with correct code must succeed");
}

#[tokio::test]
async fn email_otp_wrong_code_returns_invalid() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("email-otp-wrong-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let sender = CapturingEmailSender::new();
    let svc = make_email_service(sender.clone());
    let now = now_unix_ts();

    let nonce = harness
        .identity()
        .issue_email_otp(
            realm.id(),
            "bob@example.com",
            HMAC_KEY,
            &svc,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect("issue_email_otp");

    let code = sender.last_otp_code().expect("code");
    let wrong = if code == "000000" { "000001" } else { "000000" };

    let err = harness
        .identity()
        .verify_email_otp(
            realm.id(),
            &nonce,
            "bob@example.com",
            wrong,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect_err("wrong code must fail");

    assert!(
        matches!(err, hearth::identity::IdentityError::InvalidEmailOtp),
        "expected InvalidEmailOtp, got {err:?}"
    );
}

#[tokio::test]
async fn email_otp_expired_returns_invalid() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("email-otp-exp-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let sender = CapturingEmailSender::new();
    let svc = make_email_service(sender.clone());
    let issue_ts = 100u64;

    let nonce = harness
        .identity()
        .issue_email_otp(
            realm.id(),
            "carol@example.com",
            HMAC_KEY,
            &svc,
            MailedCodeUse::SecondFactor,
            issue_ts,
        )
        .expect("issue_email_otp");

    let code = sender.last_otp_code().expect("code");

    let verify_ts = issue_ts + 10 * 60 + 1;

    let err = harness
        .identity()
        .verify_email_otp(
            realm.id(),
            &nonce,
            "carol@example.com",
            &code,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            verify_ts,
        )
        .expect_err("expired OTP must fail");

    assert!(
        matches!(err, hearth::identity::IdentityError::EmailOtpSpent),
        "expected EmailOtpSpent for expired OTP, got {err:?}"
    );
}

#[tokio::test]
async fn email_otp_replay_fails() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("email-otp-replay-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let sender = CapturingEmailSender::new();
    let svc = make_email_service(sender.clone());
    let now = now_unix_ts();

    let nonce = harness
        .identity()
        .issue_email_otp(
            realm.id(),
            "dave@example.com",
            HMAC_KEY,
            &svc,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect("issue_email_otp");

    let code = sender.last_otp_code().expect("code");

    harness
        .identity()
        .verify_email_otp(
            realm.id(),
            &nonce,
            "dave@example.com",
            &code,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect("first verify must succeed");

    let err = harness
        .identity()
        .verify_email_otp(
            realm.id(),
            &nonce,
            "dave@example.com",
            &code,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect_err("replay must fail");

    assert!(
        matches!(err, hearth::identity::IdentityError::EmailOtpSpent),
        "expected EmailOtpSpent for replay, got {err:?}"
    );
}

#[tokio::test]
async fn email_otp_attempt_exhaustion_returns_invalid() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("email-otp-exhaust-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let sender = CapturingEmailSender::new();
    let svc = make_email_service(sender.clone());
    let now = now_unix_ts();

    let nonce = harness
        .identity()
        .issue_email_otp(
            realm.id(),
            "eve@example.com",
            HMAC_KEY,
            &svc,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect("issue_email_otp");

    let code = sender.last_otp_code().expect("code");
    let wrong = if code == "000000" {
        "000001".to_string()
    } else {
        "000000".to_string()
    };

    for _ in 0..5 {
        let _ = harness.identity().verify_email_otp(
            realm.id(),
            &nonce,
            "eve@example.com",
            &wrong,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            now,
        );
    }

    let err = harness
        .identity()
        .verify_email_otp(
            realm.id(),
            &nonce,
            "eve@example.com",
            &code,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect_err("exhausted OTP must fail even with correct code");

    assert!(
        matches!(err, hearth::identity::IdentityError::EmailOtpSpent),
        "expected EmailOtpSpent after exhaustion, got {err:?}"
    );
}

#[tokio::test]
async fn email_otp_realm_expiry_override() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("email-otp-cfg-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                email_otp_expiry_seconds: Some(60),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let sender = CapturingEmailSender::new();
    let svc = make_email_service(sender.clone());
    let issue_ts = 1_000u64;

    let nonce = harness
        .identity()
        .issue_email_otp(
            realm.id(),
            "frank@example.com",
            HMAC_KEY,
            &svc,
            MailedCodeUse::SecondFactor,
            issue_ts,
        )
        .expect("issue_email_otp");

    let code = sender.last_otp_code().expect("code");

    let err = harness
        .identity()
        .verify_email_otp(
            realm.id(),
            &nonce,
            "frank@example.com",
            &code,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            issue_ts + 61,
        )
        .expect_err("OTP must expire after realm-configured 60 s");

    assert!(
        matches!(err, hearth::identity::IdentityError::EmailOtpSpent),
        "expected EmailOtpSpent after realm-level expiry, got {err:?}"
    );
}

#[tokio::test]
async fn a_realm_without_email_codes_still_confirms_an_address() {
    use hearth::identity::IdentityError;

    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let request = CreateRealmRequest {
        name: format!("passkeys-only-{}", uuid::Uuid::new_v4()),
        config: Some(RealmConfig {
            mfa_methods: Some(vec!["webauthn".to_string()]),
            ..RealmConfig::default()
        }),
    };
    let realm = identity.create_realm(&request).expect("create realm");
    let sender = CapturingEmailSender::new();
    let svc = make_email_service(sender.clone());
    let to = "grace@example.com";
    let issue = |purpose| identity.issue_email_otp(realm.id(), to, HMAC_KEY, &svc, purpose, 1_000);

    let refused = issue(MailedCodeUse::SecondFactor).expect_err("not a second factor here");
    let only_named = matches!(
        refused,
        IdentityError::MfaMethodNotAllowed {
            method: "email_otp"
        }
    );
    assert!(only_named, "{refused:?}");
    assert_eq!(sender.last_otp_code(), None);

    let nonce = issue(MailedCodeUse::Address).expect("the address can be confirmed");
    let code = sender.last_otp_code().expect("code");
    let redeem = |purpose| {
        identity.verify_email_otp(realm.id(), &nonce, to, &code, HMAC_KEY, purpose, 1_001)
    };
    let elsewhere = redeem(MailedCodeUse::SecondFactor).expect_err("not a second factor");
    assert!(matches!(elsewhere, IdentityError::InvalidEmailOtp));
    redeem(MailedCodeUse::Address).expect("the code confirms the address");
}

#[test]
fn required_action_enroll_email_otp_serde_round_trip() {
    let action = RequiredAction::EnrollEmailOtp;
    let json = serde_json::to_string(&action).expect("serialize");
    assert_eq!(
        json, "\"ENROLL_EMAIL_OTP\"",
        "EnrollEmailOtp must serialize to ENROLL_EMAIL_OTP"
    );
    let back: RequiredAction = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back, RequiredAction::EnrollEmailOtp);
}

#[test]
fn required_action_enroll_email_otp_path_segment() {
    assert_eq!(
        RequiredAction::EnrollEmailOtp.as_path_segment(),
        "ENROLL_EMAIL_OTP"
    );
    assert_eq!(
        RequiredAction::from_path_segment("ENROLL_EMAIL_OTP"),
        Some(RequiredAction::EnrollEmailOtp)
    );
}

#[tokio::test]
async fn user_email_otp_enabled_starts_false_and_set_on_enrollment() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("email-otp-flag-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let user = harness
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("grace-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Grace".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    assert!(
        !user.email_otp_enabled(),
        "email_otp_enabled must be false on a fresh user"
    );

    let sender = CapturingEmailSender::new();
    let svc = make_email_service(sender.clone());
    let now = now_unix_ts();
    let nonce = harness
        .identity()
        .issue_email_otp(
            realm.id(),
            user.email(),
            HMAC_KEY,
            &svc,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect("issue_email_otp");

    let code = sender
        .last_otp_code()
        .expect("CapturingEmailSender must have received the code");
    harness
        .identity()
        .verify_email_otp(
            realm.id(),
            &nonce,
            user.email(),
            &code,
            HMAC_KEY,
            MailedCodeUse::SecondFactor,
            now,
        )
        .expect("verify_email_otp must succeed with the correct code");

    let updated = harness
        .identity()
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                email_otp_enabled: Some(true),
                ..UpdateUserRequest::default()
            },
        )
        .expect("update_user");

    assert!(
        updated.email_otp_enabled(),
        "email_otp_enabled must be true after completing the enrollment flow"
    );
}

#[tokio::test]
async fn the_code_mail_names_the_configured_lifetime() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    for (name, configured, expected) in [
        ("ttl-default", None, "expires in 10 minutes."),
        ("ttl-minute", Some(60), "expires in 1 minute."),
        ("ttl-seconds", Some(90), "expires in 90 seconds."),
    ] {
        let config = RealmConfig {
            email_otp_expiry_seconds: configured,
            ..RealmConfig::default()
        };
        let realm = harness
            .identity()
            .create_realm(&CreateRealmRequest {
                name: name.to_string(),
                config: Some(config),
            })
            .expect("create realm");
        let sender = CapturingEmailSender::new();
        let svc = make_email_service(sender.clone());
        harness
            .identity()
            .issue_email_otp(
                realm.id(),
                "t@example.com",
                HMAC_KEY,
                &svc,
                MailedCodeUse::SecondFactor,
                1_000,
            )
            .expect("issue");
        let sent = sender.messages.lock().unwrap();
        let mail = sent.last().expect("one mail");
        assert!(mail.text_body.contains(expected), "{}", mail.text_body);
        assert!(mail.html_body.contains(expected), "{}", mail.html_body);
    }
}
