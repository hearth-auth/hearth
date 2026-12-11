#![allow(clippy::unwrap_used)]

mod common;

use hearth::core::{ClientId, RealmId};
use hearth::identity::{
    ClientTrustLevel, CreateRealmRequest, IdentityError, ImportClientRequest, RealmStatus,
    RegisterClientRequest, UpdateRealmRequest,
};

fn create_realm(h: &common::TestHarness, name: &str) -> RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: name.to_string(),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn archive(h: &common::TestHarness, realm: &RealmId) {
    h.identity()
        .update_realm(
            realm,
            &UpdateRealmRequest {
                status: Some(RealmStatus::Archived),
                ..Default::default()
            },
        )
        .expect("archive realm");
}

#[tokio::test]
async fn deleting_an_active_realm_is_refused_by_the_engine() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&h, "gate-active");

    let err = h
        .identity()
        .delete_realm(&realm)
        .expect_err("an active realm must not be permanently deletable");
    assert!(
        matches!(err, IdentityError::RealmNotArchived),
        "expected RealmNotArchived, got {err:?}"
    );

    assert!(
        h.identity().get_realm(&realm).expect("get realm").is_some(),
        "the refused delete must leave the realm intact"
    );
}

#[tokio::test]
async fn deleting_a_suspended_realm_is_refused_by_the_engine() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&h, "gate-suspended");
    h.identity()
        .update_realm(
            &realm,
            &UpdateRealmRequest {
                status: Some(RealmStatus::Suspended),
                ..Default::default()
            },
        )
        .expect("suspend realm");

    let err = h
        .identity()
        .delete_realm(&realm)
        .expect_err("a suspended realm must not be permanently deletable");
    assert!(
        matches!(err, IdentityError::RealmNotArchived),
        "expected RealmNotArchived, got {err:?}"
    );
}

#[tokio::test]
async fn deleting_an_archived_realm_succeeds() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&h, "gate-archived");
    archive(&h, &realm);

    h.identity()
        .delete_realm(&realm)
        .expect("an archived realm must be deletable");

    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(
        h.identity().get_realm(&realm).expect("get realm").is_none(),
        "the cascade must remove the realm record"
    );
}

#[tokio::test]
async fn the_gate_does_not_block_a_retry_on_a_realm_with_no_record() {
    let h = common::TestHarness::in_process().await.expect("harness");

    let err = h
        .identity()
        .delete_realm(&RealmId::generate())
        .expect_err("a realm that never existed is not found");
    assert!(
        matches!(err, IdentityError::RealmNotFound),
        "a missing realm must read as RealmNotFound, never as the archival gate, \
         or a half-finished cascade can never be retried; got {err:?}"
    );
}

#[tokio::test]
async fn deleting_a_yaml_managed_application_is_refused_by_the_engine() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&h, "gate-yaml-app");

    let managed_id = ClientId::new(uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_URL,
        b"gate-yaml-app/managed",
    ));
    let client = h
        .identity()
        .import_client(
            &realm,
            &ImportClientRequest {
                id: Some(managed_id),
                client_name: "Managed App".to_string(),
                redirect_uris: vec!["https://app.test/callback".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                slug: None,
                trust_level: ClientTrustLevel::default(),
                declared_scopes: Vec::new(),
                consent_spans_orgs: false,
                id_token_signed_response_alg: None,
                ..Default::default()
            },
        )
        .expect("import client under a YAML-shaped ID");
    assert!(
        client.is_yaml_managed(),
        "precondition: the imported client must read as YAML-managed"
    );

    let err = h
        .identity()
        .delete_client(&realm, client.client_id())
        .expect_err("a YAML-managed application must not be deletable at runtime");
    assert!(
        matches!(err, IdentityError::YamlManagedResource { .. }),
        "expected YamlManagedResource, got {err:?}"
    );

    assert!(
        h.identity()
            .get_client(&realm, client.client_id())
            .expect("get client")
            .is_some(),
        "the refused delete must leave the application intact"
    );
}

#[tokio::test]
async fn deleting_a_runtime_application_succeeds() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&h, "gate-runtime-app");

    let client = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Runtime App".to_string(),
                redirect_uris: vec!["https://app.test/callback".to_string()],
                ..Default::default()
            },
        )
        .expect("register client");

    h.identity()
        .delete_client(&realm, client.client_id())
        .expect("a runtime-registered application must be deletable");
}
