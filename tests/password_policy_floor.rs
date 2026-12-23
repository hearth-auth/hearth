use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, IdentityError, PasswordPolicy,
    RealmConfig, RegisterUserRequest, RegistrationPolicy, SessionContext,
};

fn plain_session_context() -> SessionContext {
    SessionContext {
        limit_address: None,
        ip_address: None,
        user_agent_raw: None,
        device_label: None,
        mfa_proof: hearth::identity::MfaProof::None,
        sign_in: hearth::identity::SignInMethod::Unknown,
        ..SessionContext::default()
    }
}

#[tokio::test]
async fn empty_password_rejected_without_policy() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("floor-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let user = harness
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let err = harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string(String::new()),
        )
        .expect_err("empty password must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput for empty password, got: {err}"
    );
}

#[tokio::test]
async fn short_password_rejected_without_policy() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("floor-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let user = harness
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let err = harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("short11char".to_string()),
        )
        .expect_err("11-char password must be rejected by floor");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput for short password, got: {err}"
    );
}

#[tokio::test]
async fn twelve_char_password_accepted_without_policy() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("floor-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let user = harness
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("exactly12pwd".to_string()),
        )
        .expect("12-char password must be accepted at the floor");
}

#[tokio::test]
async fn policy_min_length_below_floor_still_enforces_floor() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("floor-test-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_policy: Some(PasswordPolicy {
                    min_length: Some(4),
                    ..PasswordPolicy::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let user = harness
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let err = harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("five5".to_string()),
        )
        .expect_err("5-char password must be rejected even with min_length=4 policy");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got: {err}"
    );

    harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("exactly12pwd".to_string()),
        )
        .expect("12-char password must be accepted when policy min_length < 12");
}

#[tokio::test]
async fn policy_min_length_above_floor_is_respected() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("floor-test-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_policy: Some(PasswordPolicy {
                    min_length: Some(15),
                    ..PasswordPolicy::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let user = harness
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let err = harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("exactly12pwd".to_string()),
        )
        .expect_err("12-char password must fail when policy requires 15");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got: {err}"
    );

    harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("longenoughpwd15".to_string()),
        )
        .expect("15-char password must be accepted when policy min_length=15");
}

#[tokio::test]
async fn self_registration_short_password_rejected_without_policy() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("floor-test-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let err = harness
        .identity()
        .register_user(
            realm.id(),
            &RegisterUserRequest {
                email: format!("new-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "New User".to_string(),
                password: CleartextPassword::from_string("short".to_string()),
                first_name: String::new(),
                last_name: String::new(),
                invitation_token: None,
                client_ip: None,
            },
        )
        .expect_err("5-char registration password must be rejected by floor");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got: {err}"
    );
}

#[tokio::test]
async fn system_realm_session_succeeds_without_mfa_when_not_configured() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let sys_realm = RealmId::new(uuid::Uuid::nil());

    let user = harness
        .identity()
        .create_admin_user(&CreateUserRequest {
            email: format!("admin-{}@hearth.test", uuid::Uuid::new_v4()),
            display_name: "Admin".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create admin user in system realm");

    harness
        .identity()
        .set_password(
            &sys_realm,
            user.id(),
            &CleartextPassword::from_string("Adm1nP@ssw0rd!".to_string()),
        )
        .expect("set password");

    harness
        .identity()
        .create_session(&sys_realm, user.id(), &plain_session_context())
        .expect("session without MFA must succeed when mfa_required is not configured");
}

#[tokio::test]
async fn realm_session_requires_mfa_when_explicitly_configured() {
    let harness = common::TestHarness::in_process().await.expect("harness");

    let realm = harness
        .identity()
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: format!("mfa-test-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required: Some(true).into(),
                ..Default::default()
            }),
        })
        .expect("create realm with mfa_required");
    let realm_id = realm.id().clone();

    let user = harness
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("user-{}@hearth.test", uuid::Uuid::new_v4()),
                display_name: "User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    harness
        .identity()
        .set_password(
            &realm_id,
            user.id(),
            &CleartextPassword::from_string("Adm1nP@ssw0rd!".to_string()),
        )
        .expect("set password");

    let err = harness
        .identity()
        .create_session(&realm_id, user.id(), &plain_session_context())
        .expect_err("session without MFA must be rejected when mfa_required=true");

    assert!(
        matches!(err, IdentityError::MfaRequired),
        "expected MfaRequired, got: {err}"
    );
}
