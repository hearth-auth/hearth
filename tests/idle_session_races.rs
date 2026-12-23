use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, SessionId, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, RealmConfig, SessionContext,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;

const SECOND: i64 = 1_000_000;
const SESSION_ROW: &str = "ses:id:";

struct Node {
    engine: EmbeddedIdentityEngine,
    clock: Arc<FakeClock>,
}

struct TwoNodes {
    storage: Arc<HookedStorage>,
    here: Node,
    there: Arc<Node>,
    realm: RealmId,
    session: SessionId,
    _dir: tempfile::TempDir,
}

fn node(storage: Arc<dyn StorageEngine>) -> Node {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(SECOND)));
    let shared: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&shared),
    ));
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let engine =
        EmbeddedIdentityEngine::new(storage, shared, config, audit as Arc<dyn AuditEngine>)
            .expect("engine");
    Node { engine, clock }
}

impl TwoNodes {
    fn with_a_session_that_ends_after_a_minute() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
            .expect("storage");
        let store: Arc<dyn StorageEngine> = Arc::new(store);
        let storage = Arc::new(HookedStorage::new(Arc::clone(&store)));
        let here = node(Arc::clone(&storage) as Arc<dyn StorageEngine>);
        let there = Arc::new(node(store));
        let realm = CreateRealmRequest {
            name: "idle".to_string(),
            config: Some(RealmConfig {
                idle_timeout_secs: Some(60),
                ..RealmConfig::default()
            }),
        };
        let realm = here
            .engine
            .create_realm(&realm)
            .expect("realm")
            .id()
            .clone();
        let user = CreateUserRequest {
            email: "a@example.com".to_string(),
            display_name: "A".to_string(),
            ..CreateUserRequest::default()
        };
        let user = here.engine.create_user(&realm, &user).expect("user");
        let session = here
            .engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("session")
            .id()
            .clone();
        Self {
            storage,
            here,
            there,
            realm,
            session,
            _dir: dir,
        }
    }

    fn here_is_one_second_too_late_and_there_one_second_early(&self) {
        self.here.clock.advance(61 * SECOND);
        self.there.clock.advance(59 * SECOND);
    }

    fn extend_there_before_the_next_session_write_here(&self) {
        let (there, realm, session) = (
            Arc::clone(&self.there),
            self.realm.clone(),
            self.session.clone(),
        );
        self.storage.before_next_write(SESSION_ROW, move || {
            there
                .engine
                .refresh_session(&realm, &session)
                .expect("extended on the other node");
        });
    }

    fn lives_on(&self, node: &Node) -> bool {
        let session = node.engine.get_session(&self.realm, &self.session);
        session.expect("read").is_some()
    }
}

#[test]
fn a_session_that_another_node_extended_is_not_refused_from_the_cache() {
    let nodes = TwoNodes::with_a_session_that_ends_after_a_minute();
    assert!(nodes.lives_on(&nodes.here), "cached here");
    nodes.here_is_one_second_too_late_and_there_one_second_early();
    nodes
        .there
        .engine
        .refresh_session(&nodes.realm, &nodes.session)
        .expect("extended on the other node");

    assert!(nodes.lives_on(&nodes.here));
    nodes.here.clock.advance(60 * SECOND);
    assert!(!nodes.lives_on(&nodes.here), "idle since the last use");
}

#[test]
fn the_sweep_spares_a_session_that_is_extended_while_it_runs() {
    let nodes = TwoNodes::with_a_session_that_ends_after_a_minute();
    nodes.here_is_one_second_too_late_and_there_one_second_early();
    nodes.extend_there_before_the_next_session_write_here();

    let swept = nodes.here.engine.sweep_expired_sessions(&nodes.realm);
    nodes.storage.assert_hook_ran();
    assert_eq!(swept.expect("sweep"), 0);
    assert!(nodes.lives_on(&nodes.here));
    assert!(nodes.lives_on(&nodes.there));

    nodes.here.clock.advance(60 * SECOND);
    let swept = nodes.here.engine.sweep_expired_sessions(&nodes.realm);
    assert_eq!(swept.expect("sweep"), 1);
}

#[test]
fn a_refresh_that_finds_an_older_idle_time_reads_the_session_again() {
    let nodes = TwoNodes::with_a_session_that_ends_after_a_minute();
    nodes.here_is_one_second_too_late_and_there_one_second_early();
    nodes.extend_there_before_the_next_session_write_here();

    nodes
        .here
        .engine
        .refresh_session(&nodes.realm, &nodes.session)
        .expect("the session was extended a moment ago");
    nodes.storage.assert_hook_ran();
    assert!(nodes.lives_on(&nodes.there));
}
