use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, RealmConfig, RegisterClientRequest, UpdateClientRequest,
    UpdateRealmRequest,
};
use hearth::rbac::{AssignRoleRequest, Scope as RbacScope, Subject};

fn create_realm(harness: &common::TestHarness) -> hearth::identity::Realm {
    harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("cond-mfa-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
}

fn create_user(harness: &common::TestHarness, realm: &RealmId) -> hearth::identity::User {
    harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
}

#[tokio::test]
async fn client_mfa_required_true_persists() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test harness");
    let realm = create_realm(&harness);

    let client = harness
        .identity()
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "MFA App".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                mfa_required: Some(true),
                ..Default::default()
            },
        )
        .expect("register_client");

    assert_eq!(
        client.mfa_required(),
        hearth::identity::MfaSetting::from(Some(true)),
        "mfa_required must be stored on registration"
    );

    let loaded = harness
        .identity()
        .get_client(realm.id(), client.client_id())
        .expect("get_client")
        .expect("client must exist");

    assert_eq!(
        loaded.mfa_required(),
        hearth::identity::MfaSetting::from(Some(true)),
        "mfa_required must survive a storage round-trip"
    );
}

#[tokio::test]
async fn client_mfa_required_update_persists() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test harness");
    let realm = create_realm(&harness);

    let client = harness
        .identity()
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "Plain App".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                ..Default::default()
            },
        )
        .expect("register_client");

    assert_eq!(
        client.mfa_required(),
        hearth::identity::MfaSetting::default(),
        "mfa_required must default to None"
    );

    let updated = harness
        .identity()
        .update_client(
            realm.id(),
            client.client_id(),
            &UpdateClientRequest {
                mfa_required: Some(Some(true)),
                ..Default::default()
            },
        )
        .expect("update_client");

    assert_eq!(
        updated.mfa_required(),
        hearth::identity::MfaSetting::from(Some(true)),
        "mfa_required must be updatable to true"
    );

    let disabled = harness
        .identity()
        .update_client(
            realm.id(),
            client.client_id(),
            &UpdateClientRequest {
                mfa_required: Some(Some(false)),
                ..Default::default()
            },
        )
        .expect("update_client disable");

    assert_eq!(
        disabled.mfa_required(),
        hearth::identity::MfaSetting::from(Some(false)),
        "mfa_required must be updatable to false"
    );
}

#[tokio::test]
async fn realm_mfa_required_roles_persists() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test harness");

    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("roles-mfa-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required_roles: Some(vec!["realm.admin".to_string()]),
                ..Default::default()
            }),
        })
        .expect("create realm with mfa_required_roles");

    assert_eq!(
        realm.config().mfa_required_roles,
        Some(vec!["realm.admin".to_string()]),
        "mfa_required_roles must be stored on realm creation"
    );

    let loaded = harness
        .identity()
        .get_realm(realm.id())
        .expect("get_realm")
        .expect("realm must exist");

    assert_eq!(
        loaded.config().mfa_required_roles,
        Some(vec!["realm.admin".to_string()]),
        "mfa_required_roles must survive a storage round-trip"
    );
}

#[tokio::test]
async fn realm_mfa_required_roles_update_persists() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test harness");
    let realm = create_realm(&harness);

    assert!(
        realm.config().mfa_required_roles.is_none(),
        "mfa_required_roles must default to None"
    );

    let updated = harness
        .identity()
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    mfa_required_roles: Some(vec!["admin".to_string(), "finance".to_string()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("update_realm");

    assert_eq!(
        updated.config().mfa_required_roles,
        Some(vec!["admin".to_string(), "finance".to_string()]),
        "mfa_required_roles update must persist"
    );
}

#[tokio::test]
async fn realm_wide_mfa_required_blocks_session_for_any_user_without_mfa() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("realm-mfa-block-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required: Some(true).into(),
                ..Default::default()
            }),
        })
        .expect("create realm");

    let user = create_user(&harness, realm.id());

    let err = harness
        .identity()
        .create_session(
            realm.id(),
            user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect_err("create_session must fail when mfa_required is true and user has no MFA");
    assert!(
        matches!(err, hearth::identity::IdentityError::MfaRequired),
        "expected MfaRequired, got: {err:?}"
    );
}

#[tokio::test]
async fn mfa_required_roles_blocks_engine_create_session() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("role-gate-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required_roles: Some(vec!["realm.admin".to_string()]),
                mfa_required: hearth::identity::MfaSetting::default(),
                ..Default::default()
            }),
        })
        .expect("create realm");

    harness.rbac().seed_realm(realm.id()).expect("seed_realm");
    let user = create_user(&harness, realm.id());
    let admin_role = harness
        .rbac()
        .get_role_by_name(realm.id(), "realm.admin")
        .expect("get_role_by_name")
        .expect("realm.admin must exist after seed");
    harness
        .rbac()
        .assign_role(
            realm.id(),
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: admin_role.id.clone(),
                scope: RbacScope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign_role");

    let err = harness
        .identity()
        .create_session(
            realm.id(),
            user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect_err("a listed role needs a proved second factor");
    assert!(
        matches!(err, hearth::identity::IdentityError::MfaRequired),
        "{err:?}"
    );
}
