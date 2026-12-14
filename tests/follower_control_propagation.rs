#![allow(clippy::unwrap_used)]

mod common;
#[path = "common/poll.rs"]
mod poll;

use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, RealmConfig, SessionContext, UpdateRealmRequest,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const PAST_THE_EPOCH_WINDOW_MICROS: i64 = 1_000_000;

const RELOAD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

fn open_storage(dir: &tempfile::TempDir) -> Arc<dyn StorageEngine> {
    let config = StorageConfig::dev(dir.path().to_path_buf());
    Arc::new(EmbeddedStorageEngine::open(config).unwrap()) as Arc<dyn StorageEngine>
}

fn engine_over(storage: &Arc<dyn StorageEngine>, clock: &Arc<FakeClock>) -> EmbeddedIdentityEngine {
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(storage),
        Arc::clone(clock) as Arc<dyn Clock>,
    ));
    EmbeddedIdentityEngine::new(
        Arc::clone(storage),
        Arc::clone(clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .unwrap()
}

fn realm_with_live_token(engine: &EmbeddedIdentityEngine, name: &str) -> (RealmId, String) {
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: name.to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap();
    let user = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("user@{name}.test"),
                display_name: "Node Test".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                ..Default::default()
            },
        )
        .unwrap();
    let session = engine
        .create_session(realm.id(), user.id(), &SessionContext::default())
        .unwrap();
    let tokens = engine
        .issue_tokens(realm.id(), user.id(), session.id())
        .unwrap();
    (realm.id().clone(), tokens.access_token().to_string())
}

#[test]
fn suspending_a_realm_on_one_node_binds_on_the_other() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000_000)));

    let node_a = engine_over(&storage, &clock);
    let node_b = engine_over(&storage, &clock);

    let (realm_id, token) = realm_with_live_token(&node_a, "suspendme");

    assert!(
        node_b.validate_token(&realm_id, &token).is_ok(),
        "node B must accept the token before the realm is suspended"
    );

    node_a
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                status: Some(hearth::identity::RealmStatus::Suspended),
                ..Default::default()
            },
        )
        .unwrap();

    let _ = node_b.validate_token(&realm_id, &token);

    clock.advance(PAST_THE_EPOCH_WINDOW_MICROS);

    poll::blocking::eventually(RELOAD_DEADLINE, || {
        match node_b.validate_token(&realm_id, &token) {
            Err(rejected) => Ok(rejected),
            Ok(_) => Err("a realm suspended on node A must stop node B validating its tokens"),
        }
    });
}

#[test]
fn revoking_a_token_on_one_node_binds_on_the_other() {
    use hearth::identity::oidc::TokenRevocationRequest;

    let dir = tempfile::tempdir().unwrap();
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000_000)));

    let node_a = engine_over(&storage, &clock);
    let node_b = engine_over(&storage, &clock);

    let (realm_id, token) = realm_with_live_token(&node_a, "revokeme");

    assert!(
        node_b.validate_token(&realm_id, &token).is_ok(),
        "node B must accept the token before it is revoked"
    );

    node_a
        .revoke_token(
            &realm_id,
            &TokenRevocationRequest {
                token: token.clone(),
                token_type_hint: None,
                revoking_client_id: None,
            },
        )
        .unwrap();

    let _ = node_b.validate_token(&realm_id, &token);

    clock.advance(PAST_THE_EPOCH_WINDOW_MICROS);

    poll::blocking::eventually(RELOAD_DEADLINE, || {
        match node_b.validate_token(&realm_id, &token) {
            Err(rejected) => Ok(rejected),
            Ok(_) => Err("a token revoked on node A must stop validating on node B"),
        }
    });
}
