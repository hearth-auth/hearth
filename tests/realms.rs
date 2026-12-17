use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, IdentityError, RealmConfig, RealmStatus,
    UpdateRealmRequest,
};

#[tokio::test]
async fn full_realm_lifecycle() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "lifecycle-corp".to_string(),
            config: Some(RealmConfig {
                session_ttl_micros: Some(3_600_000_000),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    assert_eq!(realm.name(), "lifecycle-corp");
    assert_eq!(realm.status(), RealmStatus::Active);
    assert_eq!(realm.config().session_ttl_micros, Some(3_600_000_000));

    let updated = identity
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                name: Some("updated-corp".to_string()),
                config: Some(RealmConfig {
                    session_ttl_micros: Some(7_200_000_000),
                    password_memory_cost: Some(32768),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("update realm");
    assert_eq!(updated.name(), "updated-corp");

    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "alice@lifecycle.com".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let session = identity
        .create_session(
            realm.id(),
            user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("create session");

    harness.archive_realm(realm.id());
    identity.delete_realm(realm.id()).expect("delete realm");

    assert!(
        identity.get_realm(realm.id()).expect("get").is_none(),
        "realm record should be gone"
    );
    assert!(
        identity
            .get_user(realm.id(), user.id())
            .expect("get")
            .is_none(),
        "user should be gone"
    );
    assert!(
        identity
            .get_session(realm.id(), session.id())
            .expect("get")
            .is_none(),
        "session should be gone"
    );
}

#[tokio::test]
async fn multi_realm_token_isolation() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm_a = identity
        .create_realm(&CreateRealmRequest {
            name: "realm-a".to_string(),
            config: None,
        })
        .expect("create realm A");
    let realm_b = identity
        .create_realm(&CreateRealmRequest {
            name: "realm-b".to_string(),
            config: None,
        })
        .expect("create realm B");

    let user_a = identity
        .create_user(
            realm_a.id(),
            &CreateUserRequest {
                email: "alice@a.com".to_string(),
                display_name: "Alice A".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user A");

    let session_a = identity
        .create_session(
            realm_a.id(),
            user_a.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("create session A");

    let tokens_a = identity
        .issue_tokens(realm_a.id(), user_a.id(), session_a.id())
        .expect("issue tokens A");

    let claims = identity
        .validate_token(realm_a.id(), tokens_a.access_token())
        .expect("validate in A");
    assert_eq!(claims.sub, user_a.id().to_string());

    let result_b = identity.validate_token(realm_b.id(), tokens_a.access_token());
    assert!(
        matches!(result_b, Err(hearth::identity::IdentityError::InvalidToken)),
        "token from realm A must be rejected with InvalidToken in realm B, got: {result_b:?}"
    );

    let jwks_a = identity.realm_jwks(realm_a.id()).expect("jwks A");
    let jwks_b = identity.realm_jwks(realm_b.id()).expect("jwks B");
    assert_ne!(
        jwks_a.keys[0].kid, jwks_b.keys[0].kid,
        "realm signing keys must be different"
    );
}

#[tokio::test]
async fn realm_scoped_oidc_discovery_and_jwks() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm_a = identity
        .create_realm(&CreateRealmRequest {
            name: "oidc-realm-a".to_string(),
            config: None,
        })
        .expect("create realm A");
    let realm_b = identity
        .create_realm(&CreateRealmRequest {
            name: "oidc-realm-b".to_string(),
            config: None,
        })
        .expect("create realm B");

    let jwks_a = identity.realm_jwks(realm_a.id()).expect("jwks A");
    let jwks_b = identity.realm_jwks(realm_b.id()).expect("jwks B");

    assert_eq!(jwks_a.keys.len(), 1, "realm A should have 1 key");
    assert_eq!(jwks_b.keys.len(), 1, "realm B should have 1 key");

    assert_ne!(
        jwks_a.keys[0].x, jwks_b.keys[0].x,
        "public keys must differ between realms"
    );

    assert_eq!(jwks_a.keys[0].alg, "EdDSA");
    assert_eq!(jwks_b.keys[0].alg, "EdDSA");

    let err = identity.realm_jwks(&RealmId::generate());
    assert!(
        matches!(&err, Err(IdentityError::RealmNotFound)),
        "JWKS for nonexistent realm must return RealmNotFound"
    );
}

#[tokio::test]
async fn adversarial_cross_realm_session_injection() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm_a = identity
        .create_realm(&CreateRealmRequest {
            name: "realm-a".to_string(),
            config: None,
        })
        .expect("create A");
    let realm_b = identity
        .create_realm(&CreateRealmRequest {
            name: "realm-b".to_string(),
            config: None,
        })
        .expect("create B");

    let user = identity
        .create_user(
            realm_a.id(),
            &CreateUserRequest {
                email: "victim@a.com".to_string(),
                display_name: "Victim".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = identity
        .create_session(
            realm_a.id(),
            user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("create session");

    let found = identity
        .get_session(realm_a.id(), session.id())
        .expect("get A");
    assert!(found.is_some(), "session valid in its own realm");

    let injected = identity
        .get_session(realm_b.id(), session.id())
        .expect("get B");
    assert!(
        injected.is_none(),
        "cross-realm session injection must be rejected"
    );
}

#[tokio::test]
async fn adversarial_realm_id_spoofing() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "real-realm".to_string(),
            config: None,
        })
        .expect("create realm");

    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "alice@real.com".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let forged_realm = RealmId::generate();

    let result = identity
        .get_user(&forged_realm, user.id())
        .expect("get user");
    assert!(
        result.is_none(),
        "user should not be accessible via forged realm ID"
    );

    let session_result = identity.create_session(
        &forged_realm,
        user.id(),
        &hearth::identity::SessionContext::default(),
    );
    assert!(
        matches!(
            session_result,
            Err(hearth::identity::IdentityError::RealmNotFound)
        ),
        "create_session with forged realm must return RealmNotFound, got: {session_result:?}"
    );

    let fake_session = identity
        .create_session(
            realm.id(),
            user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("real session");
    let token_result = identity.issue_tokens(&forged_realm, user.id(), fake_session.id());
    assert!(
        matches!(
            token_result,
            Err(hearth::identity::IdentityError::UserNotFound
                | hearth::identity::IdentityError::RealmNotFound)
        ),
        "issue_tokens with forged realm must be rejected, got: {token_result:?}"
    );
}

#[tokio::test]
async fn adversarial_realm_enumeration_resistance() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let real_realm = identity
        .create_realm(&CreateRealmRequest {
            name: "real-corp".to_string(),
            config: None,
        })
        .expect("create realm");

    let fake_realm = RealmId::generate();

    let real_result = identity
        .get_user(real_realm.id(), &hearth::core::UserId::generate())
        .expect("get from real");
    let fake_result = identity
        .get_user(&fake_realm, &hearth::core::UserId::generate())
        .expect("get from fake");

    assert!(real_result.is_none());
    assert!(fake_result.is_none());

    let _suspended = identity
        .update_realm(
            real_realm.id(),
            &UpdateRealmRequest {
                status: Some(RealmStatus::Suspended),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("suspend");

    let update_fake = identity.update_realm(
        &fake_realm,
        &UpdateRealmRequest {
            name: Some("probe".to_string()),
            ..UpdateRealmRequest::default()
        },
    );
    assert!(
        matches!(
            update_fake,
            Err(hearth::identity::IdentityError::RealmNotFound)
        ),
        "updating fake realm returns RealmNotFound"
    );

    let delete_fake = identity.delete_realm(&fake_realm);
    assert!(
        matches!(
            delete_fake,
            Err(hearth::identity::IdentityError::RealmNotFound)
        ),
        "deleting fake realm returns RealmNotFound"
    );
}

async fn set_realm_status(
    identity: &dyn hearth::identity::IdentityEngine,
    realm_id: &hearth::core::RealmId,
    status: RealmStatus,
) {
    identity
        .update_realm(
            realm_id,
            &UpdateRealmRequest {
                status: Some(status),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("update realm status");
}

#[tokio::test]
async fn suspended_realm_blocks_create_user() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "suspended-create-user".to_string(),
            config: None,
        })
        .expect("create realm");

    identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "a@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("create user while active");

    set_realm_status(identity, realm.id(), RealmStatus::Suspended).await;

    let err = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "b@example.com".to_string(),
                display_name: "Bob".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect_err("create user on suspended realm");
    assert!(
        matches!(err, hearth::identity::IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[tokio::test]
async fn archived_realm_blocks_create_user() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "archived-create-user".to_string(),
            config: None,
        })
        .expect("create realm");

    set_realm_status(identity, realm.id(), RealmStatus::Archived).await;

    let err = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "c@example.com".to_string(),
                display_name: "Carol".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect_err("create user on archived realm");
    assert!(
        matches!(err, hearth::identity::IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[tokio::test]
async fn suspended_realm_blocks_update_user() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "suspended-update-user".to_string(),
            config: None,
        })
        .expect("create realm");

    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "d@example.com".to_string(),
                display_name: "Dave".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("create user");

    set_realm_status(identity, realm.id(), RealmStatus::Suspended).await;

    let err = identity
        .update_user(
            realm.id(),
            user.id(),
            &hearth::identity::UpdateUserRequest {
                display_name: Some("Changed".to_string()),
                ..hearth::identity::UpdateUserRequest::default()
            },
        )
        .expect_err("update user on suspended realm");
    assert!(
        matches!(err, hearth::identity::IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[tokio::test]
async fn suspended_realm_blocks_create_session() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "suspended-create-session".to_string(),
            config: None,
        })
        .expect("create realm");

    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "e@example.com".to_string(),
                display_name: "Eve".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("create user");

    set_realm_status(identity, realm.id(), RealmStatus::Suspended).await;

    let err = identity
        .create_session(
            realm.id(),
            user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect_err("create session on suspended realm");
    assert!(
        matches!(err, hearth::identity::IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[tokio::test]
async fn suspended_realm_blocks_create_organization() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "suspended-create-org".to_string(),
            config: None,
        })
        .expect("create realm");

    set_realm_status(identity, realm.id(), RealmStatus::Suspended).await;

    let err = identity
        .create_organization(
            realm.id(),
            &hearth::identity::CreateOrganizationRequest {
                name: "Test Org".to_string(),
                slug: "test-org".to_string(),
                description: None,
                config: None,
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .expect_err("create org on suspended realm");
    assert!(
        matches!(err, hearth::identity::IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[tokio::test]
async fn archived_realm_blocks_create_organization() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "archived-create-org".to_string(),
            config: None,
        })
        .expect("create realm");

    set_realm_status(identity, realm.id(), RealmStatus::Archived).await;

    let err = identity
        .create_organization(
            realm.id(),
            &hearth::identity::CreateOrganizationRequest {
                name: "Test Org".to_string(),
                slug: "test-org-archived".to_string(),
                description: None,
                config: None,
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .expect_err("create org on archived realm");
    assert!(
        matches!(err, hearth::identity::IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[tokio::test]
async fn suspended_realm_allows_reads() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "suspended-reads".to_string(),
            config: None,
        })
        .expect("create realm");

    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "f@example.com".to_string(),
                display_name: "Frank".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("create user");

    set_realm_status(identity, realm.id(), RealmStatus::Suspended).await;

    let fetched = identity
        .get_user(realm.id(), user.id())
        .expect("get_user on suspended realm");
    assert!(fetched.is_some(), "user readable from suspended realm");
}
