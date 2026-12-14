#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::{
    ClientCredentialsRequest, CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityError, RegisterClientRequest,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const DUMMY_JKT: &str = "OKVsYiUkGsOrgWxWpGpzDRzZpISBgekj0RvDqxNYors";

async fn issue_dpop_bound_token(
    harness: &common::TestHarness,
    realm_id: &RealmId,
) -> (String, String) {
    let client = harness
        .identity()
        .register_client(
            realm_id,
            &RegisterClientRequest {
                client_name: format!("dpop-blocklist-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec![],
                client_secret: Some("test-secret-42!".to_string()),
                grant_types: vec!["client_credentials".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    let resp = harness
        .identity()
        .client_credentials_token(
            realm_id,
            &ClientCredentialsRequest {
                client_id: client.client_id().clone(),
                client_secret: Some("test-secret-42!".to_string()),
                scope: Some("openid".to_string()),
                dpop_jkt: Some(DUMMY_JKT.to_string()),
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("client_credentials with dpop_jkt");

    (resp.access_token().to_string(), DUMMY_JKT.to_string())
}

#[tokio::test]
async fn block_dpop_jkt_rejects_bound_token() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm_id = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("dpop-block-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let (token, jkt) = issue_dpop_bound_token(&h, &realm_id).await;

    h.identity()
        .validate_token(&realm_id, &token)
        .expect("token valid before block");

    h.identity()
        .block_dpop_jkt(&realm_id, &jkt)
        .expect("block_dpop_jkt");

    let err = h
        .identity()
        .validate_token(&realm_id, &token)
        .expect_err("token must be rejected after block");

    assert!(
        matches!(err, IdentityError::DPopJktBlocked),
        "expected DPopJktBlocked, got {err:?}"
    );
}

#[tokio::test]
async fn unblock_dpop_jkt_restores_validity() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm_id = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("dpop-unblock-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let (token, jkt) = issue_dpop_bound_token(&h, &realm_id).await;

    h.identity().block_dpop_jkt(&realm_id, &jkt).unwrap();
    assert!(
        matches!(
            h.identity().validate_token(&realm_id, &token),
            Err(IdentityError::DPopJktBlocked)
        ),
        "token must be blocked"
    );

    h.identity().unblock_dpop_jkt(&realm_id, &jkt).unwrap();

    h.identity()
        .validate_token(&realm_id, &token)
        .expect("token valid after unblock");
}

#[tokio::test]
async fn non_dpop_token_unaffected_by_blocklist() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm_id = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("dpop-plain-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let client = h
        .identity()
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: format!("plain-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec![],
                client_secret: Some("plain-secret!".to_string()),
                grant_types: vec!["client_credentials".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .unwrap();

    let resp = h
        .identity()
        .client_credentials_token(
            &realm_id,
            &ClientCredentialsRequest {
                client_id: client.client_id().clone(),
                client_secret: Some("plain-secret!".to_string()),
                scope: Some("openid".to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .unwrap();

    h.identity()
        .block_dpop_jkt(&realm_id, "some-unrelated-thumbprint")
        .unwrap();

    h.identity()
        .validate_token(&realm_id, resp.access_token())
        .expect("non-DPoP token unaffected by blocklist");
}

#[tokio::test]
async fn block_dpop_jkt_is_idempotent() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm_id = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("dpop-idem-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    h.identity()
        .block_dpop_jkt(&realm_id, DUMMY_JKT)
        .expect("first block");
    h.identity()
        .block_dpop_jkt(&realm_id, DUMMY_JKT)
        .expect("second block is idempotent");
}

#[test]
fn blocked_jkt_survives_engine_restart() {
    let dir = tempfile::tempdir().expect("tempdir");

    let open_engine = |storage_config: StorageConfig| {
        let storage = Arc::new(EmbeddedStorageEngine::open(storage_config).expect("storage"))
            as Arc<dyn StorageEngine>;
        let clock = Arc::new(hearth::core::FakeClock::new(Timestamp::from_micros(
            1_000_000_000,
        ))) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )) as Arc<dyn AuditEngine>;
        EmbeddedIdentityEngine::new(
            storage,
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit,
        )
        .expect("engine")
    };

    let engine1 = open_engine(StorageConfig::dev(dir.path().to_path_buf()));
    let realm_id = engine1
        .create_realm(&CreateRealmRequest {
            name: "restart-jkt-test".to_string(),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let client = engine1
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "restart-jkt-client".to_string(),
                redirect_uris: vec![],
                client_secret: Some("restart-secret-99!".to_string()),
                grant_types: vec!["client_credentials".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");
    let token = engine1
        .client_credentials_token(
            &realm_id,
            &ClientCredentialsRequest {
                client_id: client.client_id().clone(),
                client_secret: Some("restart-secret-99!".to_string()),
                scope: Some("openid".to_string()),
                dpop_jkt: Some(DUMMY_JKT.to_string()),
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("client_credentials with dpop_jkt")
        .access_token()
        .to_string();

    engine1
        .validate_token(&realm_id, &token)
        .expect("token valid before block");

    engine1.block_dpop_jkt(&realm_id, DUMMY_JKT).expect("block");

    drop(engine1);
    let engine2 = open_engine(StorageConfig::dev(dir.path().to_path_buf()));

    let err = engine2
        .validate_token(&realm_id, &token)
        .expect_err("JKT-bound token must be rejected after restart");
    assert!(
        matches!(err, IdentityError::DPopJktBlocked),
        "expected DPopJktBlocked after restart, got {err:?}"
    );

    engine2
        .unblock_dpop_jkt(&realm_id, DUMMY_JKT)
        .expect("unblock after restart — entry must survive from storage");
    engine2
        .validate_token(&realm_id, &token)
        .expect("token valid after unblock");
}
