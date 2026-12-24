use std::sync::{mpsc, Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::cluster::ReplicatedWriteObserver;
use hearth::core::{Clock, FakeClock, RealmId, SessionId, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityError, SessionContext, TokenPair,
};
use hearth::storage::{
    Precondition, ScanEntry, StorageDurabilityHandle, StorageEngine, StorageError,
};
use hearth_test_support::cluster_fixture::{blocking, ThreeNodes};
use hearth_test_support::poll;

type Rows = [(Vec<u8>, Vec<u8>)];

struct Gate {
    key: Vec<u8>,
    reached: mpsc::Sender<()>,
    resume: mpsc::Receiver<()>,
}

struct HeldWrites {
    inner: Arc<dyn StorageEngine>,
    gate: Mutex<Option<Gate>>,
}

impl HeldWrites {
    fn hold(&self, key: Vec<u8>) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (reached, at_gate) = mpsc::channel();
        let (go, resume) = mpsc::channel();
        *self.gate.lock().unwrap() = Some(Gate {
            key,
            reached,
            resume,
        });
        (at_gate, go)
    }

    fn pass(&self, rows: &Rows) {
        let gate = self
            .gate
            .lock()
            .unwrap()
            .take_if(|gate| rows.iter().any(|(key, _)| *key == gate.key));
        if let Some(gate) = gate {
            gate.reached.send(()).unwrap();
            gate.resume
                .recv_timeout(Duration::from_secs(60))
                .expect("the held write is released");
        }
    }
}

impl StorageEngine for HeldWrites {
    fn get(&self, r: &RealmId, k: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(r, k)
    }
    fn put(&self, r: &RealmId, k: &[u8], v: &[u8]) -> Result<(), StorageError> {
        self.inner.put(r, k, v)
    }
    fn delete(&self, r: &RealmId, k: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(r, k)
    }
    fn scan(&self, r: &RealmId, a: &[u8], b: &[u8]) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(r, a, b)
    }
    fn put_batch(&self, r: &RealmId, rows: &Rows) -> Result<(), StorageError> {
        self.inner.put_batch(r, rows)
    }
    fn write_batch(
        &self,
        r: &RealmId,
        puts: &Rows,
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.inner.write_batch(r, puts, deletes)
    }
    fn enqueue_batch_if_absent(
        &self,
        r: &RealmId,
        guard_key: &[u8],
        guard_value: &[u8],
        rows: &Rows,
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        if !self.inner.put_if_absent(r, guard_key, guard_value)? {
            return Ok(None);
        }
        self.pass(rows);
        self.inner.enqueue_batch(r, rows).map(Some)
    }
    fn enqueue_write_batch_if(
        &self,
        r: &RealmId,
        conditions: &[Precondition],
        puts: &Rows,
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        self.pass(puts);
        self.inner
            .enqueue_write_batch_if(r, conditions, puts, deletes)
    }
    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        self.inner.await_batch_durable(handle)
    }
    fn put_if_absent(&self, r: &RealmId, k: &[u8], v: &[u8]) -> Result<bool, StorageError> {
        self.inner.put_if_absent(r, k, v)
    }
    fn increment_u64(&self, r: &RealmId, k: &[u8]) -> Result<u64, StorageError> {
        self.inner.increment_u64(r, k)
    }
    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }
    fn begin_snapshot_restore(&self, id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(id)
    }
    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

fn engine_over(
    storage: &Arc<dyn StorageEngine>,
    clock: &Arc<FakeClock>,
) -> Arc<EmbeddedIdentityEngine> {
    let clock = Arc::clone(clock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(storage),
        Arc::clone(&clock),
    ));
    Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(storage),
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .unwrap(),
    )
}

struct Rig {
    cluster: ThreeNodes,
    clock: Arc<FakeClock>,
    held: Arc<HeldWrites>,
    leader: Arc<EmbeddedIdentityEngine>,
    follower: Arc<EmbeddedIdentityEngine>,
    follower_id: u64,
    third_id: u64,
    realm: RealmId,
    session: SessionId,
    pair: TokenPair,
}

impl Rig {
    async fn start() -> Self {
        let cluster = ThreeNodes::start().await;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
            1_800_000_000_000_000,
        )));
        let leader_storage = Arc::clone(&cluster.leader().storage);
        let (follower_id, third_id) = {
            let followers = cluster.followers();
            (followers[0].id, followers[1].id)
        };
        let held = Arc::new(HeldWrites {
            inner: Arc::clone(&cluster.node(follower_id).storage),
            gate: Mutex::new(None),
        });
        let setup_clock = Arc::clone(&clock);
        let (leader, realm, session, pair) = blocking(move || {
            let leader = engine_over(&leader_storage, &setup_clock);
            let realm = leader
                .create_realm(&CreateRealmRequest {
                    name: "refresh-race".to_string(),
                    config: None,
                })
                .unwrap()
                .id()
                .clone();
            let user = leader
                .create_user(
                    &realm,
                    &CreateUserRequest {
                        email: "u@refresh.test".to_string(),
                        display_name: "U".to_string(),
                        ..CreateUserRequest::default()
                    },
                )
                .unwrap()
                .id()
                .clone();
            let session = leader
                .create_session(&realm, &user, &SessionContext::default())
                .unwrap()
                .id()
                .clone();
            let pair = leader.issue_tokens(&realm, &user, &session).unwrap();
            (leader, realm, session, pair)
        })
        .await;
        cluster.converge().await;
        let storage = Arc::clone(&held) as Arc<dyn StorageEngine>;
        let follower_clock = Arc::clone(&clock);
        let follower = blocking(move || engine_over(&storage, &follower_clock)).await;
        clock.advance(1_000_000);
        Self {
            cluster,
            clock,
            held,
            leader,
            follower,
            follower_id,
            third_id,
            realm,
            session,
            pair,
        }
    }

    fn refresh_on_follower(
        &self,
        token: &str,
    ) -> tokio::task::JoinHandle<Result<TokenPair, IdentityError>> {
        let engine = Arc::clone(&self.follower);
        let (realm, token) = (self.realm.clone(), token.to_string());
        tokio::task::spawn_blocking(move || engine.refresh_tokens(&realm, &token, None, None))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_revoke_on_the_leader_survives_a_refresh_under_way_on_a_follower() {
    let r = Rig::start().await;
    let session_key = format!("ses:id:{}", r.session.as_uuid()).into_bytes();
    let (at_gate, go) = r.held.hold(session_key);
    let refresh = r.refresh_on_follower(r.pair.refresh_token());
    blocking(move || {
        at_gate
            .recv_timeout(Duration::from_secs(30))
            .expect("the refresh reaches its write");
    })
    .await;

    let (leader, realm, session) = (Arc::clone(&r.leader), r.realm.clone(), r.session.clone());
    blocking(move || leader.revoke_session(&realm, &session))
        .await
        .expect("the revoke is acknowledged");
    go.send(()).unwrap();
    let refreshed = refresh.await.unwrap();
    assert!(
        matches!(refreshed, Err(IdentityError::InvalidGrant { .. })),
        "a refresh written after the acknowledged revoke answered {:?}",
        refreshed.map(|_| "a token pair")
    );

    r.cluster.converge().await;
    for node in &r.cluster.nodes {
        let (storage, clock) = (Arc::clone(&node.storage), Arc::clone(&r.clock));
        let (realm, session) = (r.realm.clone(), r.session.clone());
        let live = blocking(move || {
            engine_over(&storage, &clock)
                .get_session(&realm, &session)
                .unwrap()
                .is_some()
        })
        .await;
        assert!(!live, "node {} serves the revoked session", node.id);
    }
    r.cluster.shutdown();
}

struct RowsAtClaim {
    storage: Weak<dyn StorageEngine>,
    session_key: Vec<u8>,
    session_row: OnceLock<Vec<u8>>,
}

impl ReplicatedWriteObserver for RowsAtClaim {
    fn on_replicated_put(&self, realm_id: &RealmId, key: &[u8], _value: &[u8]) {
        if key.starts_with(b"consumed:refresh:") {
            let storage = self.storage.upgrade().unwrap();
            let row = storage.get(realm_id, &self.session_key).unwrap();
            let _ = self.session_row.set(row.unwrap());
        }
    }
    fn on_replicated_delete(&self, _realm_id: &RealmId, _key: &[u8]) {}
    fn on_replicated_reset(
        &self,
        _store: &dyn StorageEngine,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }
    fn on_leadership_acquired(&self) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_refresh_spends_its_token_and_stores_the_new_one_in_one_log_entry() {
    let r = Rig::start().await;
    let third = r.cluster.node(r.third_id);
    let session_key = format!("ses:id:{}", r.session.as_uuid()).into_bytes();
    let seen = Arc::new(RowsAtClaim {
        storage: Arc::downgrade(&third.storage),
        session_key: session_key.clone(),
        session_row: OnceLock::new(),
    });
    third
        .cluster
        .set_replicated_write_observer(&(Arc::clone(&seen) as Arc<dyn ReplicatedWriteObserver>));

    r.refresh_on_follower(r.pair.refresh_token())
        .await
        .unwrap()
        .expect("refresh");
    r.cluster.converge().await;

    let at_claim = poll::eventually(Duration::from_secs(10), async || {
        seen.session_row.get().cloned().ok_or("no claim applied")
    })
    .await;
    let (storage, realm) = (Arc::clone(&third.storage), r.realm.clone());
    let rotated = blocking(move || storage.get(&realm, &session_key))
        .await
        .unwrap()
        .expect("session row");
    assert!(
        at_claim == rotated,
        "the token was spent in an entry before the one that stored its successor"
    );
    r.cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_refresh_refused_as_unavailable_can_be_retried_with_the_same_token() {
    let r = Rig::start().await;
    let session_key = format!("ses:id:{}", r.session.as_uuid()).into_bytes();
    let (at_gate, go) = r.held.hold(session_key);
    let refresh = r.refresh_on_follower(r.pair.refresh_token());
    blocking(move || {
        at_gate
            .recv_timeout(Duration::from_secs(30))
            .expect("the refresh reaches its write");
    })
    .await;
    r.cluster
        .node(r.follower_id)
        .faults
        .isolate(r.cluster.leader_id);
    go.send(()).unwrap();
    let refused = refresh.await.unwrap();
    let Err(IdentityError::Storage(source)) = &refused else {
        panic!(
            "a cut-off follower refuses the refresh: {:?}",
            refused.map(|_| ())
        );
    };
    assert!(matches!(
        source.downcast_ref::<StorageError>(),
        Some(StorageError::ClusterUnavailable { .. })
    ));

    r.cluster.heal();
    r.cluster.converge().await;
    r.refresh_on_follower(r.pair.refresh_token())
        .await
        .unwrap()
        .expect("nothing was written, so the same token still works");
    r.cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_client_that_lost_the_answer_gets_the_same_refresh_token_from_another_node() {
    let r = Rig::start().await;
    let lost = r
        .refresh_on_follower(r.pair.refresh_token())
        .await
        .unwrap()
        .expect("the refresh whose answer never arrives");
    r.cluster
        .partition(&[r.follower_id], &[r.cluster.leader_id, r.third_id]);

    let third = Arc::clone(&r.cluster.node(r.third_id).storage);
    let clock = Arc::clone(&r.clock);
    let third = blocking(move || engine_over(&third, &clock)).await;
    let (realm, first) = (r.realm.clone(), r.pair.refresh_token().to_string());
    let repeated = blocking(move || third.refresh_tokens(&realm, &first, None, None))
        .await
        .expect("the repeat on another node");
    assert_eq!(repeated.refresh_token(), lost.refresh_token());

    let (leader, realm) = (Arc::clone(&r.leader), r.realm.clone());
    blocking(move || {
        leader
            .refresh_tokens(&realm, repeated.refresh_token(), None, None)
            .expect("the user stays signed in");
    })
    .await;
    r.cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn twenty_refreshes_at_once_on_three_nodes_get_one_successor() {
    let r = Rig::start().await;
    let third = Arc::clone(&r.cluster.node(r.third_id).storage);
    let clock = Arc::clone(&r.clock);
    let third = blocking(move || engine_over(&third, &clock)).await;
    let nodes = [Arc::clone(&r.leader), Arc::clone(&r.follower), third];
    let start = Arc::new(std::sync::Barrier::new(20));
    let refreshes: Vec<_> = (0..20)
        .map(|i| {
            let (node, start) = (Arc::clone(&nodes[i % 3]), Arc::clone(&start));
            let (realm, token) = (r.realm.clone(), r.pair.refresh_token().to_string());
            tokio::task::spawn_blocking(move || {
                start.wait();
                node.refresh_tokens(&realm, &token, None, None)
            })
        })
        .collect();
    let mut successors = std::collections::BTreeSet::new();
    for refresh in refreshes {
        let pair = refresh.await.unwrap().expect("each refresh is answered");
        successors.insert(pair.refresh_token().to_string());
    }
    assert_eq!(successors.len(), 1, "one refresh token got two successors");
    r.cluster.shutdown();
}
