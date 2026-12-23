use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::identity::{
    ClientExtensionResults, CreateUserRequest, RegistrationOptions, SessionContext,
    UpdateUserRequest, UserStatus,
};
use hearth_test_support::webauthn_helper::TestAuthenticator;

#[tokio::test]
async fn create_and_read_user_by_id() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();

    let created = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice Smith".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    let fetched = harness
        .identity()
        .get_user(&realm, created.id())
        .expect("get")
        .expect("should exist");

    assert_eq!(fetched.email(), "alice@example.com");
    assert_eq!(fetched.display_name(), "Alice Smith");
    assert_eq!(fetched.status(), UserStatus::Active);
}

#[tokio::test]
async fn create_and_read_user_by_email() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();

    let created = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "Bob@Example.COM".to_string(),
                display_name: "Bob".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    let fetched = harness
        .identity()
        .get_user_by_email(&realm, "BOB@EXAMPLE.COM")
        .expect("get")
        .expect("should exist");

    assert_eq!(fetched.id(), created.id());
    assert_eq!(fetched.email(), "bob@example.com");
}

#[tokio::test]
async fn update_user_fields() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();

    let created = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    let updated = harness
        .identity()
        .update_user(
            &realm,
            created.id(),
            &UpdateUserRequest {
                display_name: Some("Alice Smith".to_string()),
                status: Some(UserStatus::Disabled),
                ..UpdateUserRequest::default()
            },
        )
        .expect("update");

    assert_eq!(updated.display_name(), "Alice Smith");
    assert_eq!(updated.status(), UserStatus::Disabled);
    assert_eq!(updated.email(), "alice@example.com");
    assert!(updated.updated_at() >= created.updated_at());
}

#[tokio::test]
async fn email_index_resolves_after_email_change() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();

    let created = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "old@example.com".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    let by_old = harness
        .identity()
        .get_user_by_email(&realm, "old@example.com")
        .expect("lookup by original email must not error")
        .expect("user must be resolvable by its creation email");
    assert_eq!(by_old.id(), created.id());

    harness
        .identity()
        .update_user(
            &realm,
            created.id(),
            &UpdateUserRequest {
                email: Some("new@example.com".to_string()),
                ..UpdateUserRequest::default()
            },
        )
        .expect("update email");

    let by_new = harness
        .identity()
        .get_user_by_email(&realm, "new@example.com")
        .expect("lookup by new email must not error")
        .expect("user must be resolvable by its new email");
    assert_eq!(by_new.id(), created.id());
    assert_eq!(by_new.email(), "new@example.com");

    assert!(harness
        .identity()
        .get_user_by_email(&realm, "old@example.com")
        .expect("lookup by stale email must not error")
        .is_none());
}

#[tokio::test]
async fn delete_user_removes_from_both_indexes() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();

    let created = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    harness
        .identity()
        .delete_user(&realm, created.id())
        .expect("delete");

    assert!(harness
        .identity()
        .get_user(&realm, created.id())
        .expect("get")
        .is_none());
    assert!(harness
        .identity()
        .get_user_by_email(&realm, "alice@example.com")
        .expect("get")
        .is_none());
}

#[tokio::test]
async fn duplicate_email_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();

    harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("first create");

    let err = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "Alice@Example.COM".to_string(),
                display_name: "Other".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect_err("should fail");

    assert!(
        format!("{err}").contains("already exists"),
        "error should indicate duplicate: {err}"
    );
}

#[tokio::test]
async fn delete_frees_email_for_reuse() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();

    let first = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice 1".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    harness
        .identity()
        .delete_user(&realm, first.id())
        .expect("delete");

    let err = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice 2".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect_err("email must be reserved after delete");
    assert!(
        matches!(err, hearth::identity::IdentityError::EmailReserved),
        "expected EmailReserved, got {err:?}"
    );
    let second = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice2@example.com".to_string(),
                display_name: "Alice 2".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("re-create with different email should succeed");

    assert_ne!(first.id(), second.id());
}

#[tokio::test]
async fn cross_realm_isolation() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm_a = harness.create_realm();
    let realm_b = harness.create_realm();

    let alice_a = harness
        .identity()
        .create_user(
            &realm_a,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice A".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create in realm A");

    let alice_b = harness
        .identity()
        .create_user(
            &realm_b,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice B".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create in realm B should succeed");

    assert_ne!(alice_a.id(), alice_b.id());

    assert!(harness
        .identity()
        .get_user(&realm_b, alice_a.id())
        .expect("get")
        .is_none());
}

fn give_passkey_totp_and_session(
    harness: &common::TestHarness,
    realm: &hearth::core::RealmId,
    user: &hearth::core::UserId,
) {
    const RP_ID: &str = "example.com";
    const ORIGIN: &str = "https://example.com";
    let identity = harness.identity();
    identity
        .create_session(realm, user, &SessionContext::default())
        .expect("session");
    identity.enroll_totp(realm, user).expect("start TOTP");
    let options = RegistrationOptions {
        rp_id: RP_ID.to_string(),
        discoverable: true,
    };
    let challenge = identity
        .start_webauthn_registration(realm, user, &options)
        .expect("start passkey");
    let (client_data, attestation) =
        TestAuthenticator::new(RP_ID).build_verified_registration_response(&challenge, ORIGIN);
    identity
        .complete_webauthn_registration(
            realm,
            user,
            &client_data,
            &attestation,
            ORIGIN,
            true,
            &ClientExtensionResults::default(),
        )
        .expect("passkey");
}

#[tokio::test]
async fn delete_user_leaves_no_residual_pii() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let identity = harness.identity();
    let storage = harness.storage();

    let realm = harness.create_realm();

    let user = identity
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "pii-test@example.com".to_string(),
                display_name: "PII Test User".to_string(),
                first_name: "PII".to_string(),
                last_name: "Test".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let user_id = user.id().clone();
    let user_email = user.email().to_string();

    let rows = |prefix: &str| {
        let start = prefix.as_bytes().to_vec();
        let mut end = start.clone();
        *end.last_mut().expect("non-empty prefix") += 1;
        storage.scan(&realm, &start, &end).expect("scan")
    };
    give_passkey_totp_and_session(&harness, &realm, &user_id);
    for prefix in [
        "webauthn:cred:",
        "webauthn:disc:",
        "mfa:totp:",
        "ses:id:",
        "ses:user:",
    ] {
        assert!(!rows(prefix).is_empty(), "setup must write '{prefix}'");
    }

    identity.delete_user(&realm, &user_id).expect("delete user");

    let assert_empty = |prefix: &str, label: &str| {
        let entries = rows(prefix);
        assert!(
            entries.is_empty(),
            "residual PII after delete_user: prefix '{}' must be empty, found {} entries",
            label,
            entries.len()
        );
    };

    assert_empty("usr:id:", "user primary record");
    assert_empty("usr:email:", "user email index");
    assert_empty("cred:user:", "credentials");
    assert_empty("mfa:totp:", "TOTP secrets");
    assert_empty("webauthn:cred:", "WebAuthn credentials");
    assert_empty("webauthn:disc:", "WebAuthn discoverable index");
    assert_empty("ses:id:", "sessions");
    assert_empty("ses:user:", "session user index");
    assert_empty("orgm:user:", "org memberships (user→org side)");
    assert_empty("dfp:user:", "device fingerprints");
    assert_empty("email:change:", "pending email-change tokens");
    assert_empty("fed:ext_fwd:", "federated identity forward index");
    assert_empty("scim:ext_user_fwd:", "SCIM user forward mapping");
    assert_empty("oauth:consent:", "OAuth consent records");

    let reserved_key = format!("email:reserved:{user_email}");
    let start = reserved_key.as_bytes().to_vec();
    let mut end = start.clone();
    *end.last_mut().expect("non-empty key") += 1;
    let tombstones = storage.scan(&realm, &start, &end).unwrap_or_default();
    assert_eq!(
        tombstones.len(),
        1,
        "A-20 tombstone must be present at email:reserved:{{email}} after delete_user"
    );
}

#[tokio::test]
async fn delete_realm_leaves_no_residual_pii() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let identity = harness.identity();
    let storage = harness.storage();

    let realm_id = harness.create_realm();

    let user = identity
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "realm-pii-test@example.com".to_string(),
                display_name: "Realm PII Test".to_string(),
                first_name: "Realm".to_string(),
                last_name: "Test".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let user_email = user.email().to_string();

    identity
        .delete_user(&realm_id, user.id())
        .expect("delete user");

    let reserved_key = format!("email:reserved:{user_email}");
    let ts_start = reserved_key.as_bytes().to_vec();
    let mut ts_end = ts_start.clone();
    *ts_end.last_mut().expect("non-empty key") += 1;
    let tombstones_before = storage
        .scan(&realm_id, &ts_start, &ts_end)
        .unwrap_or_default();
    assert_eq!(
        tombstones_before.len(),
        1,
        "tombstone must exist before realm delete (test pre-condition)"
    );

    harness.archive_realm(&realm_id);
    identity.delete_realm(&realm_id).expect("delete realm");

    let assert_empty = |prefix: &str, label: &str| {
        let start = prefix.as_bytes().to_vec();
        let mut end = start.clone();
        *end.last_mut().expect("non-empty prefix") += 1;
        let entries = storage.scan(&realm_id, &start, &end).unwrap_or_default();
        assert!(
            entries.is_empty(),
            "residual PII after delete_realm: prefix '{}' must be empty, found {} entries",
            label,
            entries.len()
        );
    };

    assert_empty("email:reserved:", "A-20 email tombstones");

    assert_empty("usr:id:", "user records");
    assert_empty("usr:email:", "user email index");
    assert_empty("cred:user:", "credentials");
    assert_empty("ses:id:", "sessions");
    assert_empty("mfa:totp:", "TOTP secrets");
    assert_empty("webauthn:cred:", "WebAuthn credentials");
    assert_empty("org:id:", "org records");
    assert_empty("slug:org:", "org slug reservation tombstones");
    assert_empty("dfp:user:", "device fingerprints");
    assert_empty("email:change:", "pending email-change tokens");
    assert_empty("orgm:org:", "org memberships (org→user side)");
    assert_empty("orgm:user:", "user memberships (user→org side)");
    assert_empty("oauth:client:", "OAuth clients");
    assert_empty("rel:", "RBAC relation tuples");
    assert_empty("usr:srch:", "search index (trigrams of emails and names)");
}

#[tokio::test]
async fn delete_user_leaves_no_key_naming_the_user() {
    use hearth::identity::{CleartextPassword, CreateRealmRequest, PasswordPolicy, RealmConfig};

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "user-residue".to_string(),
            config: Some(RealmConfig {
                password_policy: Some(PasswordPolicy {
                    history_depth: Some(2),
                    ..PasswordPolicy::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");
    let realm_id = realm.id().clone();
    harness.rbac().seed_realm(&realm_id).expect("seed rbac");

    let user = harness
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "residue@user-residue.test".to_string(),
                display_name: "Residue".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let user_id = user.id().clone();
    let user_uuid = user_id.as_uuid().to_string();
    let user_email = user.email().to_string();

    for secret in ["valid-password123", "valid-password456"] {
        harness
            .identity()
            .set_password(
                &realm_id,
                &user_id,
                &CleartextPassword::from_string(secret.to_string()),
            )
            .expect("set password");
    }

    harness
        .identity()
        .delete_user(&realm_id, &user_id)
        .expect("delete user");

    let keys: Vec<String> = harness
        .storage()
        .scan(&realm_id, &[], &[0xFF; 256])
        .expect("full key-space scan")
        .iter()
        .map(|e| String::from_utf8_lossy(&e.key).into_owned())
        .collect();

    let tombstone = format!("email:reserved:{user_email}");
    assert!(
        keys.iter().any(|k| k == &tombstone),
        "the A-20 tombstone must survive delete_user"
    );

    let residue: Vec<&String> = keys
        .iter()
        .filter(|k| *k != &tombstone)
        .filter(|k| k.contains(&user_uuid) || k.contains(&user_email))
        .collect();
    assert!(
        residue.is_empty(),
        "keys still naming the deleted user: {residue:?}"
    );

    harness
        .identity()
        .merge_search_index(&realm_id, 1_024)
        .expect("merge search index");
    let raw = user_id.as_uuid().as_bytes();
    let binary_residue: Vec<String> = harness
        .storage()
        .scan(&realm_id, &[], &[0xFF; 256])
        .expect("full key-space scan")
        .iter()
        .filter(|e| {
            e.key.windows(raw.len()).any(|w| w == raw)
                || e.value.windows(raw.len()).any(|w| w == raw)
        })
        .map(|e| String::from_utf8_lossy(&e.key).into_owned())
        .collect();
    assert!(
        binary_residue.is_empty(),
        "entries still holding the deleted user's UUID bytes: {binary_residue:?}"
    );
}
