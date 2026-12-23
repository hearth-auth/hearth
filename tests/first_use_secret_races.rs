use std::sync::Arc;

use hearth::audit::{AuditAction, AuditEngine, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::cluster::ReplicatedWriteObserver;
use hearth::core::{Clock, FakeClock, RealmId, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityError,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;

const START_SECS: u64 = 1_700_000_000;

struct Nodes {
    storage: Arc<HookedStorage>,
    clock: Arc<FakeClock>,
    _dir: tempfile::TempDir,
}

impl Nodes {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = StorageConfig::dev(dir.path().to_path_buf());
        Self {
            storage: Arc::new(HookedStorage::new(Arc::new(
                EmbeddedStorageEngine::open(config).unwrap(),
            ))),
            clock: Arc::new(FakeClock::new(Timestamp::from_micros(
                i64::try_from(START_SECS * 1_000_000).unwrap(),
            ))),
            _dir: dir,
        }
    }

    fn audit(&self) -> Arc<EmbeddedAuditEngine> {
        Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&self.storage) as Arc<dyn StorageEngine>,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
        ))
    }

    fn start(&self) -> Arc<EmbeddedIdentityEngine> {
        Arc::new(
            EmbeddedIdentityEngine::new(
                Arc::clone(&self.storage) as Arc<dyn StorageEngine>,
                Arc::clone(&self.clock) as Arc<dyn Clock>,
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                self.audit() as Arc<dyn AuditEngine>,
            )
            .unwrap(),
        )
    }
}

fn realm(engine: &EmbeddedIdentityEngine) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: "shared".to_string(),
            config: None,
        })
        .unwrap()
        .id()
        .clone()
}

fn enrol(engine: &EmbeddedIdentityEngine, realm: &RealmId, email: &str) {
    let user = engine
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Someone".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap();
    engine.enroll_totp(realm, user.id()).unwrap();
}

fn active_kid(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> String {
    engine.realm_jwks(realm).unwrap().keys[0].kid.clone()
}

fn all_kids(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> Vec<String> {
    let keys = engine.realm_jwks(realm).unwrap().keys;
    keys.into_iter().map(|key| key.kid).collect()
}

#[test]
fn two_nodes_that_need_the_second_factor_key_first_share_one() {
    let nodes = Nodes::new();
    let (here, there) = (nodes.start(), nodes.start());
    let realm = realm(&here);

    let (other, r) = (Arc::clone(&there), realm.clone());
    nodes.storage.after_next_read("mfa:dek:key", move || {
        enrol(&other, &r, "there@example.com")
    });
    enrol(&here, &realm, "here@example.com");
    nodes.storage.assert_hook_ran();

    let restarted = nodes.start();
    for email in ["here@example.com", "there@example.com"] {
        let user = here.get_user_by_email(&realm, email).unwrap().unwrap();
        for node in [&here, &there, &restarted] {
            let answer = node.verify_totp(&realm, user.id(), "000000");
            assert!(
                matches!(
                    answer,
                    Err(IdentityError::MfaNotEnabled | IdentityError::InvalidMfaCode)
                ),
                "{email}: a node cannot read the second factor: {answer:?}"
            );
        }
    }
}

#[test]
fn two_nodes_that_need_the_nonce_secret_first_share_one() {
    let nodes = Nodes::new();
    let (here, there) = (nodes.start(), nodes.start());
    let realm = realm(&here);

    let (other, r) = (Arc::clone(&there), realm.clone());
    nodes
        .storage
        .after_next_read("agt:dpop:nonce-secret", move || {
            other.get_realm_dpop_nonce_secret(&r).unwrap();
        });
    let here_secret = here.get_realm_dpop_nonce_secret(&realm).unwrap();
    nodes.storage.assert_hook_ran();

    assert!(
        here_secret == there.get_realm_dpop_nonce_secret(&realm).unwrap(),
        "a nonce of one node is refused by the other"
    );
    assert!(here_secret == nodes.start().get_realm_dpop_nonce_secret(&realm).unwrap());
}

#[test]
fn two_nodes_that_write_the_first_audit_event_share_one_key() {
    let nodes = Nodes::new();
    let _realm_rows = nodes.start();
    let realm = RealmId::new(uuid::Uuid::nil());
    let event = CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "system".to_string(),
        action: AuditAction::RealmCreated,
        resource_type: "realm".to_string(),
        resource_id: "first".to_string(),
        metadata: None,
    };
    let (here, there) = (nodes.audit(), nodes.audit());

    let (other, e) = (Arc::clone(&there), event.clone());
    nodes
        .storage
        .after_next_read("audit:hmac", move || drop(other.append(&e).unwrap()));
    here.append(&event).unwrap();
    nodes.storage.assert_hook_ran();

    assert!(
        nodes.audit().verify_integrity(&realm, None, None).unwrap(),
        "one key covers the events of both nodes"
    );
}

#[test]
fn two_nodes_that_start_on_an_empty_store_share_the_signing_key() {
    let nodes = Arc::new(Nodes::new());
    let first = Arc::new(std::sync::Mutex::new(None));

    let (other, slot) = (Arc::clone(&nodes), Arc::clone(&first));
    nodes.storage.after_next_read("sys:global:key", move || {
        *slot.lock().unwrap() = Some(other.start());
    });
    let second = nodes.start();
    nodes.storage.assert_hook_ran();

    let first = first.lock().unwrap().take().unwrap();
    assert_eq!(
        first.signing_key().key_id(),
        second.signing_key().key_id(),
        "each node signs with a key that the other does not know"
    );
}

#[test]
fn a_rotation_during_a_rotation_leaves_one_key_on_every_node() {
    let nodes = Nodes::new();
    let (here, there, third) = (nodes.start(), nodes.start(), nodes.start());
    let realm = realm(&here);
    let before = active_kid(&here, &realm);
    for node in [&there, &third] {
        assert_eq!(active_kid(node, &realm), before);
    }

    let between = Arc::new(std::sync::Mutex::new(String::new()));
    let (a, c, r, seen) = (
        Arc::clone(&there),
        Arc::clone(&third),
        realm.clone(),
        Arc::clone(&between),
    );
    let clock = Arc::clone(&nodes.clock);
    let row = format!("realm:key:{}", realm.as_uuid());
    nodes.storage.before_next_write(&row, move || {
        a.rotate_realm_signing_key(&r, 3600).unwrap();
        clock.advance(5_000_000);
        *seen.lock().unwrap() = active_kid(&a, &r);
        assert_eq!(active_kid(&c, &r), *seen.lock().unwrap());
    });
    here.rotate_realm_signing_key(&realm, 3600).unwrap();
    nodes.storage.assert_hook_ran();
    nodes.clock.advance(5_000_000);

    let between = between.lock().unwrap().clone();
    let stored = nodes.start();
    let active = active_kid(&stored, &realm);
    assert_ne!(active, before);
    for node in [&here, &there, &third] {
        assert_eq!(
            active_kid(node, &realm),
            active,
            "a node signs with another key"
        );
    }
    for kid in [&before, &between] {
        assert!(
            all_kids(&stored, &realm).contains(kid),
            "tokens signed before the rotation stay valid for the grace period"
        );
    }
}

#[test]
fn a_node_forgets_the_secrets_of_a_realm_that_another_node_deleted() {
    let nodes = Nodes::new();
    let node = nodes.start();
    let realm = realm(&node);
    let old = node.get_realm_dpop_nonce_secret(&realm).unwrap();

    for told in ["delete", "snapshot"] {
        let row = b"agt:dpop:nonce-secret";
        nodes.storage.delete(&realm, row).unwrap();
        let cached = node.get_realm_dpop_nonce_secret(&realm).unwrap();
        if told == "delete" {
            assert!(cached == old, "the node still has the secret in memory");
            node.on_replicated_delete(&realm, row);
        } else {
            node.on_replicated_reset(nodes.storage.as_ref()).unwrap();
        }
        assert!(
            node.get_realm_dpop_nonce_secret(&realm).unwrap() != cached,
            "after a {told} the node still uses a secret that is not stored"
        );
    }
}
