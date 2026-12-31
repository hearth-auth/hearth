use hearth_test_support::common;

use hearth::core::RealmId;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, IdentityError, RealmConfig, RegisterUserRequest,
    RegistrationMail, RegistrationPolicy, SessionContext, UserStatus, VerificationOrigin,
};

fn create_realm_with_policy(
    harness: &common::TestHarness,
    policy: Option<RegistrationPolicy>,
) -> RealmId {
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("reg-test-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: policy,
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");
    realm.id().clone()
}

fn default_request(email: &str) -> RegisterUserRequest {
    RegisterUserRequest {
        email: email.to_string(),
        display_name: email.to_string(),
        first_name: String::new(),
        last_name: String::new(),
        password: CleartextPassword::from_string("quartz-lantern-4717-meadow-orbit".to_string()),
        client_ip: Some("203.0.113.1".to_string()),
        invitation_token: None,
    }
}

#[tokio::test]
async fn full_signup_verify_login_flow() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(&harness, Some(RegistrationPolicy::Open));

    let email = format!("alice-{}@example.com", uuid::Uuid::new_v4());
    let resp = harness
        .identity()
        .register_user(&realm, &default_request(&email))
        .expect("register_user");
    assert!(
        resp.verification_token
            .as_deref()
            .is_some_and(|t| !t.is_empty()),
        "token must be returned"
    );

    let user = harness
        .identity()
        .get_user(&realm, &resp.user_id)
        .expect("get_user")
        .expect("user exists");
    assert_eq!(user.status(), UserStatus::PendingVerification);

    let pre_verify =
        harness
            .identity()
            .create_session(&realm, user.id(), &SessionContext::default());
    assert!(
        matches!(pre_verify, Err(IdentityError::UserNotVerified)),
        "unverified user must not be able to log in, got: {pre_verify:?}"
    );

    let verified_user_id = harness
        .identity()
        .verify_email_token_from(
            &realm,
            resp.verification_token.as_deref().expect("token"),
            hearth::identity::VerificationOrigin::SameBrowser,
        )
        .expect("verify token");
    assert_eq!(verified_user_id, resp.user_id);

    let user = harness
        .identity()
        .get_user(&realm, &resp.user_id)
        .expect("get_user")
        .expect("user exists");
    assert_eq!(user.status(), UserStatus::Active);

    let verified = harness
        .identity()
        .verify_password(
            &realm,
            user.id(),
            &CleartextPassword::from_string("quartz-lantern-4717-meadow-orbit".to_string()),
        )
        .expect("verify_password");
    assert!(verified, "password must verify after registration");
}

#[tokio::test]
async fn signup_rejected_when_policy_disabled() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(&harness, None);

    let email = format!("blocked-{}@example.com", uuid::Uuid::new_v4());
    let result = harness
        .identity()
        .register_user(&realm, &default_request(&email));
    assert!(
        matches!(result, Err(IdentityError::RegistrationDisabled)),
        "expected RegistrationDisabled, got: {result:?}"
    );
}

#[tokio::test]
async fn signup_domain_restricted_accepts_allowed_domain() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(
        &harness,
        Some(RegistrationPolicy::DomainRestricted(vec![
            "example.com".to_string()
        ])),
    );

    let email = format!("ok-{}@example.com", uuid::Uuid::new_v4());
    harness
        .identity()
        .register_user(&realm, &default_request(&email))
        .expect("allowed domain should register");
}

#[tokio::test]
async fn signup_domain_restricted_rejects_other_domain() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(
        &harness,
        Some(RegistrationPolicy::DomainRestricted(vec![
            "example.com".to_string()
        ])),
    );

    let email = format!("nope-{}@gmail.com", uuid::Uuid::new_v4());
    let result = harness
        .identity()
        .register_user(&realm, &default_request(&email));
    assert!(
        matches!(
            result,
            Err(IdentityError::RegistrationDomainNotAllowed { .. })
        ),
        "expected RegistrationDomainNotAllowed, got: {result:?}"
    );
}

#[tokio::test]
async fn signup_duplicate_email_returns_generic_success() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(&harness, Some(RegistrationPolicy::Open));

    let email = format!("dup-{}@example.com", uuid::Uuid::new_v4());
    let first = harness
        .identity()
        .register_user(&realm, &default_request(&email))
        .expect("first register");

    let second = harness
        .identity()
        .register_user(&realm, &default_request(&email))
        .expect("second register must not error");
    assert_eq!(second.mail, RegistrationMail::VerificationLink);
    assert_ne!(second.user_id, first.user_id, "the answer names nobody");
    let verified = harness
        .identity()
        .verify_email_token_from(
            &realm,
            second.verification_token.as_deref().expect("token"),
            VerificationOrigin::SameBrowser,
        )
        .expect("the link of the second registration works");
    assert_eq!(verified, first.user_id);

    let third = harness
        .identity()
        .register_user(&realm, &default_request(&email))
        .expect("third register must not error");
    assert_eq!(third.mail, RegistrationMail::AccountExists);
    let made_up = harness.identity().verify_email_token_from(
        &realm,
        third.verification_token.as_deref().expect("token"),
        VerificationOrigin::SameBrowser,
    );
    assert!(
        matches!(made_up, Err(IdentityError::VerificationTokenInvalid)),
        "an active account gets no working token, got: {made_up:?}"
    );
}

#[tokio::test]
async fn verification_link_single_use() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(&harness, Some(RegistrationPolicy::Open));
    let email = format!("once-{}@example.com", uuid::Uuid::new_v4());
    let resp = harness
        .identity()
        .register_user(&realm, &default_request(&email))
        .expect("register");

    harness
        .identity()
        .verify_email_token_from(
            &realm,
            resp.verification_token.as_deref().expect("token"),
            hearth::identity::VerificationOrigin::SameBrowser,
        )
        .expect("first verify");

    let second = harness.identity().verify_email_token_from(
        &realm,
        resp.verification_token.as_deref().expect("token"),
        hearth::identity::VerificationOrigin::SameBrowser,
    );
    assert!(
        matches!(second, Err(IdentityError::VerificationTokenInvalid)),
        "second verify must fail, got: {second:?}"
    );
}

#[tokio::test]
async fn signup_rate_limited_per_email() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(&harness, Some(RegistrationPolicy::Open));

    let email = format!("burst-{}@example.com", uuid::Uuid::new_v4());
    for attempt in 0..3 {
        let _ = harness
            .identity()
            .register_user(&realm, &default_request(&email))
            .unwrap_or_else(|e| panic!("attempt {attempt} failed: {e:?}"));
    }
    let fourth = harness
        .identity()
        .register_user(&realm, &default_request(&email));
    assert!(
        matches!(fourth, Err(IdentityError::RateLimited)),
        "4th attempt must be rate-limited, got: {fourth:?}"
    );
}

#[tokio::test]
async fn signup_rate_limited_per_ip() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(&harness, Some(RegistrationPolicy::Open));

    let ip = "198.51.100.42".to_string();
    for attempt in 0..10 {
        let email = format!("ip-{attempt}-{}@example.com", uuid::Uuid::new_v4());
        let mut req = default_request(&email);
        req.client_ip = Some(ip.clone());
        harness
            .identity()
            .register_user(&realm, &req)
            .unwrap_or_else(|e| panic!("attempt {attempt} failed: {e:?}"));
    }
    let email = format!("ip-overflow-{}@example.com", uuid::Uuid::new_v4());
    let mut req = default_request(&email);
    req.client_ip = Some(ip);
    let overflow = harness.identity().register_user(&realm, &req);
    assert!(
        matches!(overflow, Err(IdentityError::RateLimited)),
        "11th attempt from same IP must be rate-limited, got: {overflow:?}"
    );
}

#[tokio::test]
async fn signup_enforces_realm_password_policy() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm_obj = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("reg-pw-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                password_policy: Some(hearth::identity::PasswordPolicy {
                    min_length: Some(12),
                    require_uppercase: Some(true),
                    require_number: Some(true),
                    require_special: None,
                    not_email: None,
                    not_username: None,
                    history_depth: None,
                    max_age_days: None,
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("realm");
    let realm = realm_obj.id().clone();

    let email = format!("weak-{}@example.com", uuid::Uuid::new_v4());
    let mut req = default_request(&email);
    req.password = CleartextPassword::from_string("short".to_string());
    let result = harness.identity().register_user(&realm, &req);
    assert!(
        matches!(result, Err(IdentityError::InvalidInput { .. })),
        "weak password must be rejected, got: {result:?}"
    );
}

#[tokio::test]
async fn blank_display_name_synthesized_from_first_last() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(&harness, Some(RegistrationPolicy::Open));

    let email = format!("jane-{}@example.com", uuid::Uuid::new_v4());
    let req = RegisterUserRequest {
        email: email.clone(),
        display_name: String::new(),
        first_name: "Jane".to_string(),
        last_name: "Doe".to_string(),
        password: CleartextPassword::from_string("quartz-lantern-4717-meadow-orbit".to_string()),
        client_ip: Some("203.0.113.2".to_string()),
        invitation_token: None,
    };
    let resp = harness
        .identity()
        .register_user(&realm, &req)
        .expect("blank display_name with first+last must succeed");
    assert!(
        resp.verification_token
            .as_deref()
            .is_some_and(|t| !t.is_empty()),
        "verification token must be issued"
    );

    let user = harness
        .identity()
        .get_user(&realm, &resp.user_id)
        .expect("get_user")
        .expect("user must exist");
    assert_eq!(
        user.display_name(),
        "Jane Doe",
        "display name must be synthesized from first+last"
    );
}

#[tokio::test]
async fn blank_display_name_and_blank_first_last_rejected() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm_with_policy(&harness, Some(RegistrationPolicy::Open));

    let email = format!("nobody-{}@example.com", uuid::Uuid::new_v4());
    let req = RegisterUserRequest {
        email: email.clone(),
        display_name: String::new(),
        first_name: String::new(),
        last_name: String::new(),
        password: CleartextPassword::from_string("quartz-lantern-4717-meadow-orbit".to_string()),
        client_ip: Some("203.0.113.3".to_string()),
        invitation_token: None,
    };
    let result = harness.identity().register_user(&realm, &req);
    assert!(
        matches!(result, Err(IdentityError::InvalidInput { .. })),
        "all-blank names must be rejected, got: {result:?}"
    );
}

#[tokio::test]
async fn an_address_registers_ten_times_in_any_hour() {
    const MINUTE: i64 = 60 * 1_000_000;
    let clock = std::sync::Arc::new(hearth::core::FakeClock::new(
        hearth::core::Timestamp::from_micros(1_700_000_000_000_000),
    ));
    let shared = std::sync::Arc::clone(&clock) as std::sync::Arc<dyn hearth::core::Clock>;
    let harness = common::TestHarness::in_process_with_clock(shared)
        .await
        .expect("harness");
    let realm = create_realm_with_policy(&harness, Some(RegistrationPolicy::Open));
    let register = |n: usize| {
        let request = default_request(&format!("person-{n}@example.com"));
        harness.identity().register_user(&realm, &request)
    };

    for n in 0..12 {
        register(n).expect("one registration every 50 minutes is far below the limit");
        clock.advance(50 * MINUTE);
    }
    clock.advance(60 * MINUTE);
    for n in 20..30 {
        register(n).expect("ten in one hour");
        clock.advance(MINUTE);
    }
    let refused = register(30);
    assert!(
        matches!(refused, Err(IdentityError::RateLimited)),
        "{refused:?}"
    );
    clock.advance(50 * MINUTE);
    register(31).expect("the first of the ten is an hour old");
}
