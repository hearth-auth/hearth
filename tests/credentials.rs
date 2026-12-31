use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::identity::{
    CleartextPassword, CreateUserRequest, IdentityError, StoredCredential, User,
};

fn create_user(harness: &common::TestHarness, realm: &RealmId) -> User {
    harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("user-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
}

fn load_stored_credential(
    harness: &common::TestHarness,
    realm: &RealmId,
    user_id: &hearth::core::UserId,
) -> StoredCredential {
    let key = format!("cred:user:{}", user_id.as_uuid());
    let bytes = harness
        .storage()
        .get(realm, key.as_bytes())
        .expect("load credential bytes")
        .expect("credential exists");
    hearth::codec::decode(&bytes).expect("credential binary")
}

#[tokio::test]
async fn credential_lifecycle_set_verify_change() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);

    let pw = CleartextPassword::from_string("initial-password".to_string());
    let err = harness
        .identity()
        .verify_password(&realm, user.id(), &pw)
        .expect_err("should fail — no credential");
    assert!(
        matches!(err, IdentityError::InvalidCredential { .. }),
        "no credential should return generic InvalidCredential, got: {err}"
    );

    let pw = CleartextPassword::from_string("initial-password".to_string());
    harness
        .identity()
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let pw = CleartextPassword::from_string("initial-password".to_string());
    let result = harness
        .identity()
        .verify_password(&realm, user.id(), &pw)
        .expect("verify");
    assert!(result, "correct password should verify");

    let wrong = CleartextPassword::from_string("wrong-password".to_string());
    let result = harness
        .identity()
        .verify_password(&realm, user.id(), &wrong)
        .expect("verify");
    assert!(!result, "wrong password should not verify");

    let new_pw = CleartextPassword::from_string("replaced-password".to_string());
    harness
        .identity()
        .set_password(&realm, user.id(), &new_pw)
        .expect("overwrite password");

    let old = CleartextPassword::from_string("initial-password".to_string());
    let result = harness
        .identity()
        .verify_password(&realm, user.id(), &old)
        .expect("verify old");
    assert!(!result, "old password should no longer verify");

    let new_check = CleartextPassword::from_string("replaced-password".to_string());
    let result = harness
        .identity()
        .verify_password(&realm, user.id(), &new_check)
        .expect("verify new");
    assert!(result, "new password should verify");
}

#[tokio::test]
async fn change_password_flow() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);

    let pw = CleartextPassword::from_string("original-pass!".to_string());
    harness
        .identity()
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let pw = CleartextPassword::from_string("original-pass!".to_string());
    let ok = harness
        .identity()
        .verify_password(&realm, user.id(), &pw)
        .expect("verify");
    assert!(ok, "original password should authenticate");

    let old = CleartextPassword::from_string("original-pass!".to_string());
    let new = CleartextPassword::from_string("updated-pass!".to_string());
    harness
        .identity()
        .change_password(&realm, user.id(), &old, &new)
        .expect("change password");

    let new_check = CleartextPassword::from_string("updated-pass!".to_string());
    let ok = harness
        .identity()
        .verify_password(&realm, user.id(), &new_check)
        .expect("verify new");
    assert!(ok, "new password should authenticate");

    let old_check = CleartextPassword::from_string("original-pass!".to_string());
    let ok = harness
        .identity()
        .verify_password(&realm, user.id(), &old_check)
        .expect("verify old");
    assert!(!ok, "old password should no longer authenticate");

    let wrong_old = CleartextPassword::from_string("not-the-password".to_string());
    let bad_new = CleartextPassword::from_string("doesnt-matter".to_string());
    let err = harness
        .identity()
        .change_password(&realm, user.id(), &wrong_old, &bad_new)
        .expect_err("should fail");
    assert!(
        matches!(err, IdentityError::InvalidCredential { .. }),
        "wrong old password should return InvalidCredential, got: {err}"
    );
}

#[tokio::test]
async fn credentials_are_realm_isolated() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm_a = harness.create_realm();
    let realm_b = harness.create_realm();

    let user_a = create_user(&harness, &realm_a);

    let pw = CleartextPassword::from_string("realm-a-password".to_string());
    harness
        .identity()
        .set_password(&realm_a, user_a.id(), &pw)
        .expect("set password");

    let pw = CleartextPassword::from_string("realm-a-password".to_string());
    let err = harness
        .identity()
        .verify_password(&realm_b, user_a.id(), &pw)
        .expect_err("should fail");
    assert!(
        matches!(err, IdentityError::InvalidCredential { .. }),
        "cross-realm verify should return generic InvalidCredential, got: {err}"
    );
}

#[tokio::test]
async fn not_username_policy_rejected() {
    use hearth::identity::{
        CreateRealmRequest, PasswordPolicy, RealmConfig, RegisterUserRequest, RegistrationPolicy,
    };

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("not-uname-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                password_policy: Some(PasswordPolicy {
                    not_username: Some(true),
                    ..PasswordPolicy::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let err = harness
        .identity()
        .register_user(
            realm.id(),
            &RegisterUserRequest {
                email: format!("alice-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Alice".to_string(),
                first_name: "Alice".to_string(),
                last_name: String::new(),
                password: CleartextPassword::from_string("my-alice-password".to_string()),
                client_ip: None,
                invitation_token: None,
            },
        )
        .expect_err("should reject password containing username");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("username")),
        "not_username violation should return InvalidInput mentioning username, got: {err}"
    );

    harness
        .identity()
        .register_user(
            realm.id(),
            &RegisterUserRequest {
                email: format!("bob-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Alice".to_string(),
                first_name: "Alice".to_string(),
                last_name: String::new(),
                password: CleartextPassword::from_string("unrelated-passphrase-42".to_string()),
                client_ip: None,
                invitation_token: None,
            },
        )
        .expect("clean password should pass not_username policy");
}

#[tokio::test]
async fn not_email_policy_rejected() {
    use hearth::identity::{
        CreateRealmRequest, PasswordPolicy, RealmConfig, RegisterUserRequest, RegistrationPolicy,
    };

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("not-email-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                password_policy: Some(PasswordPolicy {
                    not_email: Some(true),
                    ..PasswordPolicy::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let email = format!("carol-{}@example.com", uuid::Uuid::new_v4());

    let bad_pw = CleartextPassword::from_string(format!("prefix-{email}-suffix"));
    let err = harness
        .identity()
        .register_user(
            realm.id(),
            &RegisterUserRequest {
                email: email.clone(),
                display_name: "Carol".to_string(),
                first_name: "Carol".to_string(),
                last_name: String::new(),
                password: bad_pw,
                client_ip: None,
                invitation_token: None,
            },
        )
        .expect_err("should reject password containing email");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("email")),
        "not_email violation should return InvalidInput mentioning email, got: {err}"
    );

    harness
        .identity()
        .register_user(
            realm.id(),
            &RegisterUserRequest {
                email: format!("carol2-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Carol".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                password: CleartextPassword::from_string("completely-unrelated-42".to_string()),
                client_ip: None,
                invitation_token: None,
            },
        )
        .expect("clean password should pass not_email policy");
}

#[tokio::test]
async fn history_depth_prevents_reuse() {
    use hearth::identity::{CreateRealmRequest, PasswordPolicy, RealmConfig, RegistrationPolicy};

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("hist-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                password_policy: Some(PasswordPolicy {
                    history_depth: Some(2),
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
                email: format!("hist-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "History Tester".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let pw_alpha = || CleartextPassword::from_string("password-alpha".to_string());
    let pw_beta = || CleartextPassword::from_string("password-beta".to_string());
    let pw_gamma = || CleartextPassword::from_string("password-gamma".to_string());
    let pw_delta = || CleartextPassword::from_string("password-delta".to_string());

    harness
        .identity()
        .set_password(realm.id(), user.id(), &pw_alpha())
        .expect("set alpha");
    harness
        .identity()
        .set_password(realm.id(), user.id(), &pw_beta())
        .expect("set beta");

    let err = harness
        .identity()
        .set_password(realm.id(), user.id(), &pw_alpha())
        .expect_err("should reject reuse of pw_alpha");
    assert!(
        matches!(err, IdentityError::PasswordReused),
        "expected PasswordReused, got: {err}"
    );

    harness
        .identity()
        .set_password(realm.id(), user.id(), &pw_gamma())
        .expect("set gamma");
    harness
        .identity()
        .set_password(realm.id(), user.id(), &pw_delta())
        .expect("set delta");

    harness
        .identity()
        .set_password(realm.id(), user.id(), &pw_alpha())
        .expect("pw_alpha should be reusable once rotated out of history");
}

#[tokio::test]
async fn password_expiry_enforced() {
    use hearth::audit::EmbeddedAuditEngine;
    use hearth::core::{FakeClock, Timestamp};
    use hearth::identity::prelude::*;
    use hearth::identity::{
        CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig,
        PasswordPolicy, RealmConfig, RegistrationPolicy,
    };
    use hearth::rbac::EmbeddedRbacEngine;
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    use std::sync::Arc;

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp_dir.path().to_path_buf()))
            .expect("open storage"),
    );
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn hearth::core::Clock>,
    ));
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn hearth::core::Clock>,
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn hearth::core::Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac) as Arc<dyn hearth::rbac::RbacEngine>,
        Arc::clone(&audit) as Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine creation");

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("expiry-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                password_policy: Some(PasswordPolicy {
                    max_age_days: Some(30),
                    ..PasswordPolicy::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let user = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("expiry-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Expiry Tester".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let pw = CleartextPassword::from_string("not-yet-expired".to_string());
    engine
        .set_password(realm.id(), user.id(), &pw)
        .expect("set password");

    let ok = engine
        .verify_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("not-yet-expired".to_string()),
        )
        .expect("verify within window");
    assert!(ok, "correct password should verify before expiry");
    assert!(!engine
        .password_has_expired(realm.id(), user.id())
        .expect("password age"));

    clock.advance(31_i64 * 24 * 60 * 60 * 1_000_000);

    let known = engine
        .verify_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("not-yet-expired".to_string()),
        )
        .expect("verify after expiry");
    assert!(known, "an expired password still proves who the user is");
    assert!(engine
        .password_has_expired(realm.id(), user.id())
        .expect("password age"));
}

#[tokio::test]
async fn a_very_long_password_age_does_not_stop_the_sign_in() {
    use hearth::identity::{CreateRealmRequest, PasswordPolicy, RealmConfig};

    let harness = common::TestHarness::in_process().await.expect("harness");
    let engine = harness.identity();
    let request = CreateRealmRequest {
        name: "acme".to_string(),
        config: Some(RealmConfig {
            password_policy: Some(PasswordPolicy {
                max_age_days: Some(u32::MAX),
                ..PasswordPolicy::default()
            }),
            ..RealmConfig::default()
        }),
    };
    let realm = engine
        .import_realm(&request, None, None, None)
        .expect("a realm of an earlier version");
    let user = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "ada@example.com".to_string(),
                display_name: "Ada".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let password = CleartextPassword::from_string("never-too-old-1234".to_string());
    engine
        .set_password(realm.id(), user.id(), &password)
        .expect("set password");

    assert!(engine
        .verify_password(realm.id(), user.id(), &password)
        .expect("the age must not overflow"));
}

#[tokio::test]
async fn set_password_uses_realm_argon2_parameters() {
    use hearth::identity::{CreateRealmRequest, RealmConfig};

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("hash-params-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_memory_cost: Some(1024),
                password_time_cost: Some(3),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let user = create_user(&harness, realm.id());
    harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("RealmAwarePassword123!".to_string()),
        )
        .expect("set password");

    let stored = load_stored_credential(&harness, realm.id(), user.id());
    let hash = &stored.hash;
    assert!(
        hash.starts_with("$argon2id$"),
        "expected argon2id hash, got: {hash}"
    );
    assert!(
        hash.contains("m=1024"),
        "expected realm memory cost in hash params, got: {hash}"
    );
    assert!(
        hash.contains("t=3"),
        "expected realm time cost in hash params, got: {hash}"
    );
}

#[tokio::test]
async fn legacy_verify_rehash_uses_realm_argon2_parameters_and_keeps_age() {
    use hearth::identity::{
        CreateRealmRequest, ImportUserRequest, RawCredential, RealmConfig, UserStatus,
    };
    use std::collections::BTreeMap;

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("legacy-rehash-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_memory_cost: Some(1536),
                password_time_cost: Some(2),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let legacy_hash =
        bcrypt::hash("legacy-password", 4).expect("create bcrypt hash for import fixture");
    let imported_created_at = 1_700_000_000_000_000_i64;

    let user = harness
        .identity()
        .import_user(
            realm.id(),
            &ImportUserRequest {
                id: None,
                email: format!("legacy-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Legacy User".to_string(),
                first_name: "Legacy".to_string(),
                last_name: "User".to_string(),
                status: UserStatus::Active,
                credential: Some(RawCredential {
                    phc_string: legacy_hash,
                    created_at_micros: Some(imported_created_at),
                    pepper_version: None,
                }),
                attributes: BTreeMap::new(),
                restored: None,
            },
        )
        .expect("import user");

    let ok = harness
        .identity()
        .verify_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("legacy-password".to_string()),
        )
        .expect("verify imported legacy credential");
    assert!(ok, "legacy credential should verify");

    let stored = load_stored_credential(&harness, realm.id(), user.id());
    let hash = &stored.hash;
    assert!(
        hash.starts_with("$argon2id$"),
        "expected upgrade to argon2id after verify, got: {hash}"
    );
    assert!(
        hash.contains("m=1536"),
        "expected realm memory override in upgraded hash, got: {hash}"
    );
    assert!(
        hash.contains("t=2"),
        "expected realm time override in upgraded hash, got: {hash}"
    );
    assert_eq!(
        stored.created_at, imported_created_at,
        "rehash should preserve original credential age for expiry policy"
    );
}

#[tokio::test]
async fn change_and_reset_paths_enforce_realm_password_policy() {
    use hearth::identity::{CreateRealmRequest, PasswordPolicy, RealmConfig, RegistrationPolicy};

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("policy-paths-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                password_policy: Some(PasswordPolicy {
                    min_length: Some(12),
                    require_uppercase: Some(true),
                    require_number: Some(true),
                    not_email: Some(true),
                    ..PasswordPolicy::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let user = create_user(&harness, realm.id());
    harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("InitialStrongPass1!".to_string()),
        )
        .expect("set initial password");

    let change_err = harness
        .identity()
        .change_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("InitialStrongPass1!".to_string()),
            &CleartextPassword::from_string("weak".to_string()),
        )
        .expect_err("weak replacement password should be rejected");
    assert!(
        matches!(change_err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput on weak change_password, got: {change_err}"
    );

    let reset_token = harness
        .identity()
        .request_password_reset(realm.id(), user.email())
        .expect("request reset")
        .expect("known user should produce token");
    let reset_err = harness
        .identity()
        .reset_password_with_token(
            realm.id(),
            &reset_token,
            &CleartextPassword::from_string("short1A".to_string()),
        )
        .expect_err("weak reset password should be rejected");
    assert!(
        matches!(reset_err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput on weak reset_password_with_token, got: {reset_err}"
    );
}

#[tokio::test]
async fn delete_user_removes_credential() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);

    let pw = CleartextPassword::from_string("delete-mepass!".to_string());
    harness
        .identity()
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    harness
        .identity()
        .delete_user(&realm, user.id())
        .expect("delete user");

    let pw = CleartextPassword::from_string("delete-mepass!".to_string());
    let err = harness
        .identity()
        .verify_password(&realm, user.id(), &pw)
        .expect_err("should fail");
    assert!(
        matches!(err, IdentityError::InvalidCredential { .. }),
        "verify after deletion should return generic InvalidCredential, got: {err}"
    );
}

#[tokio::test]
async fn argon2_param_change_triggers_lazy_rehash_on_login() {
    use hearth::identity::{CreateRealmRequest, RealmConfig, UpdateRealmRequest};

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("argon2-rehash-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_memory_cost: Some(512),
                password_time_cost: Some(1),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let user = create_user(&harness, realm.id());
    let password = CleartextPassword::from_string("Rehash!Password1".to_string());
    harness
        .identity()
        .set_password(realm.id(), user.id(), &password)
        .expect("set password");

    let stored = load_stored_credential(&harness, realm.id(), user.id());
    let original_hash = stored.hash.clone();
    let original_created_at = stored.created_at;
    assert!(
        original_hash.contains("m=512"),
        "expected m=512 in hash, got: {original_hash}"
    );

    harness
        .identity()
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                name: None,
                config: Some(RealmConfig {
                    password_memory_cost: Some(1024),
                    password_time_cost: Some(2),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("update realm config");

    let password2 = CleartextPassword::from_string("Rehash!Password1".to_string());
    let ok = harness
        .identity()
        .verify_password(realm.id(), user.id(), &password2)
        .expect("verify after config change");
    assert!(ok, "login should succeed with unchanged password");

    let stored_after = load_stored_credential(&harness, realm.id(), user.id());
    let new_hash = &stored_after.hash;
    assert!(
        new_hash.contains("m=1024"),
        "expected m=1024 after lazy rehash, got: {new_hash}"
    );
    assert!(
        new_hash.contains("t=2"),
        "expected t=2 after lazy rehash, got: {new_hash}"
    );
    assert_eq!(
        stored_after.created_at, original_created_at,
        "lazy rehash must preserve original credential age"
    );

    let password3 = CleartextPassword::from_string("Rehash!Password1".to_string());
    let ok2 = harness
        .identity()
        .verify_password(realm.id(), user.id(), &password3)
        .expect("verify after rehash");
    assert!(ok2, "login should succeed after lazy rehash");
}

#[tokio::test]
async fn a_password_change_needs_another_password() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let password = |text: &str| CleartextPassword::from_string(text.to_string());
    let (now, wrong) = ("the-password-of-today", "not-the-password");
    let identity = harness.identity();
    identity
        .set_password(&realm, user.id(), &password(now))
        .expect("password");
    let change = |old: &str, new: &str| {
        identity.change_password(&realm, user.id(), &password(old), &password(new))
    };
    assert!(matches!(
        change(now, now),
        Err(IdentityError::PasswordReused)
    ));
    assert!(matches!(
        change(wrong, wrong),
        Err(IdentityError::InvalidCredential { .. })
    ));
    change(now, "the-password-of-tomorrow").expect("another password");
}
