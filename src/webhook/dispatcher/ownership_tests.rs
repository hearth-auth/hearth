use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::audit::AuditAction;
use crate::core::{FakeClock, RealmId};
use crate::storage::{
    ClusterUnavailableCause, EmbeddedStorageEngine, Precondition, ScanEntry, StorageConfig,
    StorageEngine, StorageError,
};
use crate::webhook::{CreateWebhookRequest, DeliveryQuery, EmbeddedWebhookEngine, WebhookDelivery};

struct NodeStore {
    shared: Arc<EmbeddedStorageEngine>,
    in_contact: AtomicBool,
    takes_writes: AtomicBool,
    loses_the_next_answer: AtomicBool,
}

impl NodeStore {
    fn contact(&self) -> Result<(), StorageError> {
        Self::check(&self.in_contact)
    }

    fn takes_a_write(&self) -> Result<(), StorageError> {
        self.contact()?;
        Self::check(&self.takes_writes)
    }

    fn check(flag: &AtomicBool) -> Result<(), StorageError> {
        if flag.load(Ordering::SeqCst) {
            return Ok(());
        }
        Err(StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::NotInContact,
            reason: "the test cut this node off".to_string(),
        })
    }
}

impl StorageEngine for NodeStore {
    fn write_window(&self) -> Duration {
        self.shared.write_window()
    }

    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.contact()?;
        self.shared.get(realm, key)
    }

    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.contact()?;
        self.shared.put(realm, key, value)
    }

    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.contact()?;
        self.shared.delete(realm, key)
    }

    fn scan(
        &self,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.contact()?;
        self.shared.scan(realm, start, end)
    }

    fn write_batch(
        &self,
        realm: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.contact()?;
        self.shared.write_batch(realm, puts, deletes)
    }

    fn write_batch_if(
        &self,
        realm: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<bool, StorageError> {
        self.takes_a_write()?;
        let written = self
            .shared
            .write_batch_if(realm, conditions, puts, deletes)?;
        Self::check(&(!self.loses_the_next_answer.swap(false, Ordering::SeqCst)).into())?;
        Ok(written)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.shared.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.shared.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.shared.complete_snapshot_restore()
    }
}

struct Cluster {
    _dir: tempfile::TempDir,
    shared: Arc<EmbeddedStorageEngine>,
    clock: Arc<FakeClock>,
    engine: Arc<dyn WebhookEngine>,
    sub: WebhookSubscription,
}

struct Running {
    events: AuditEventSender,
    store: Arc<NodeStore>,
    leads: Arc<AtomicBool>,
    stop: tokio::sync::watch::Sender<()>,
}

impl Cluster {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let shared = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
        );
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = Arc::new(EmbeddedWebhookEngine::new(
            Arc::clone(&shared) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        )) as Arc<dyn WebhookEngine>;
        let sub = engine
            .create(&CreateWebhookRequest {
                realm_id: RealmId::generate(),
                url: "https://127.0.0.1:9/hook".to_string(),
                secret: "a-secret-of-enough-length".to_string(),
                enabled: true,
                event_filters: Vec::new(),
            })
            .expect("webhook");
        Self {
            _dir: dir,
            shared,
            clock,
            engine,
            sub,
        }
    }

    fn start(&self, id: u64, leads: bool, in_contact: bool) -> Running {
        let store = Arc::new(NodeStore {
            shared: Arc::clone(&self.shared),
            in_contact: in_contact.into(),
            takes_writes: true.into(),
            loses_the_next_answer: false.into(),
        });
        let engine = Arc::new(EmbeddedWebhookEngine::new(
            Arc::clone(&store) as Arc<dyn StorageEngine>,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
        ));
        let leads = Arc::new(AtomicBool::new(leads));
        let node = {
            let leads = Arc::clone(&leads);
            DeliveringNode::of_cluster(Some(id), move || leads.load(Ordering::SeqCst))
        };
        let (events, rx) = audit_event_channel();
        let (stop, stopped) = tokio::sync::watch::channel(());
        tokio::spawn(run_dispatcher(
            engine,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            node,
            rx,
            stopped,
        ));
        Running {
            events,
            store,
            leads,
            stop,
        }
    }

    fn event(&self) -> AuditEvent {
        AuditEvent {
            id: AuditEventId::generate(),
            realm_id: self.sub.realm_id.clone(),
            actor: "system".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            timestamp: self.clock.now(),
            metadata: None,
            integrity_hash: "genesis".to_string(),
        }
    }

    fn waiting(&self, owner: u64) -> PendingDelivery {
        let pending = PendingDelivery {
            webhook_id: self.sub.id.clone(),
            event: self.event(),
            next_attempt: 1,
            due_at: self.clock.now(),
            owner: Some(owner),
        };
        self.engine.save_pending(&pending).expect("save");
        pending
    }

    fn attempts(&self) -> Vec<u32> {
        let query = DeliveryQuery {
            realm_id: self.sub.realm_id.clone(),
            webhook_id: Some(self.sub.id.clone()),
            limit: None,
        };
        let deliveries: Vec<WebhookDelivery> = self.engine.list_deliveries(&query).expect("list");
        let mut attempts: Vec<u32> = deliveries.iter().map(|d| d.attempt).collect();
        attempts.sort_unstable();
        attempts
    }

    async fn wait_for_attempts(&self, n: usize) {
        for _ in 0..2_000 {
            if self.attempts().len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("{:?} of {n} attempts were made", self.attempts());
    }
}

const EVERY_RETRY_IS_OVER: Duration = Duration::from_secs(1_200);

#[tokio::test(start_paused = true)]
async fn a_node_that_starts_leaves_the_deliveries_of_a_running_node_to_it() {
    let cluster = Cluster::new();
    let first = cluster.start(1, false, true);
    first.events.send(cluster.event()).expect("dispatcher runs");
    cluster.wait_for_attempts(1).await;

    let _second = cluster.start(2, true, true);
    let _third = cluster.start(3, false, true);
    tokio::time::sleep(EVERY_RETRY_IS_OVER).await;
    assert_eq!(cluster.attempts(), [1, 2, 3, 4, 5]);
}

#[tokio::test(start_paused = true)]
async fn the_leader_takes_over_the_deliveries_of_a_node_that_is_gone() {
    let cluster = Cluster::new();
    cluster.waiting(3);
    let _follower = cluster.start(1, false, true);
    let leader = cluster.start(2, false, true);
    tokio::time::sleep(EVERY_RETRY_IS_OVER).await;
    assert_eq!(
        cluster.attempts(),
        [0_u32; 0],
        "the owner may still be at work"
    );

    cluster
        .clock
        .advance((TAKE_OVER_AFTER_SECS + 1) * 1_000_000);
    tokio::time::sleep(EVERY_RETRY_IS_OVER).await;
    assert_eq!(cluster.attempts(), [0_u32; 0], "only a leader takes over");

    leader.leads.store(true, Ordering::SeqCst);
    tokio::time::sleep(EVERY_RETRY_IS_OVER).await;
    assert_eq!(cluster.attempts(), [2, 3, 4, 5]);
}

#[tokio::test(start_paused = true)]
async fn a_delivery_whose_first_save_has_no_answer_is_sent_once() {
    let cluster = Cluster::new();
    let node = cluster.start(1, false, true);
    node.store
        .loses_the_next_answer
        .store(true, Ordering::SeqCst);
    node.events.send(cluster.event()).expect("dispatcher runs");
    tokio::time::sleep(EVERY_RETRY_IS_OVER).await;
    assert_eq!(cluster.attempts(), [1, 2, 3, 4, 5]);
}

#[tokio::test(start_paused = true)]
async fn an_owner_that_is_late_asks_for_its_delivery_before_it_sends() {
    let cluster = Cluster::new();
    let owner = cluster.start(1, false, true);
    owner.events.send(cluster.event()).expect("dispatcher runs");
    cluster.wait_for_attempts(1).await;

    cluster.clock.advance((RENEW_AFTER_SECS + 60) * 1_000_000);
    let waiting = cluster.engine.list_pending().expect("list").rows;
    let taken = PendingDelivery {
        owner: Some(2),
        ..waiting[0].clone()
    };
    let claimed = cluster.engine.claim_pending(&waiting[0], &taken);
    assert!(claimed.expect("claim"));
    tokio::time::sleep(EVERY_RETRY_IS_OVER).await;
    assert_eq!(cluster.attempts(), [1], "it is not sent a second time");
}

#[tokio::test(start_paused = true)]
async fn a_node_reads_its_deliveries_again_after_a_start_without_contact() {
    let cluster = Cluster::new();
    cluster.waiting(1);
    let node = cluster.start(1, false, false);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(cluster.attempts(), [0_u32; 0]);

    node.store.in_contact.store(true, Ordering::SeqCst);
    cluster.wait_for_attempts(1).await;
}

#[tokio::test(start_paused = true)]
async fn a_delivery_that_cannot_be_claimed_yet_is_tried_again_soon() {
    let cluster = Cluster::new();
    cluster.waiting(1);
    let node = cluster.start(1, false, true);
    node.store.takes_writes.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(cluster.attempts(), [0_u32; 0]);

    node.store.takes_writes.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(cluster.attempts(), [2]);
}

#[tokio::test(start_paused = true)]
async fn an_event_of_a_node_that_loses_contact_is_delivered_when_it_is_back() {
    let cluster = Cluster::new();
    let node = cluster.start(1, false, false);
    node.events.send(cluster.event()).expect("dispatcher runs");
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(cluster.attempts(), [0_u32; 0]);

    node.store.in_contact.store(true, Ordering::SeqCst);
    tokio::time::sleep(EVERY_RETRY_IS_OVER).await;
    assert_eq!(cluster.attempts(), [1, 2, 3, 4, 5]);
}

#[tokio::test(start_paused = true)]
async fn an_owner_that_lost_its_delivery_to_the_leader_stops() {
    let cluster = Cluster::new();
    let owner = cluster.start(1, false, true);
    owner.events.send(cluster.event()).expect("dispatcher runs");
    cluster.wait_for_attempts(1).await;

    let waiting = cluster.engine.list_pending().expect("list").rows;
    let taken = PendingDelivery {
        owner: Some(2),
        ..waiting[0].clone()
    };
    assert!(cluster
        .engine
        .claim_pending(&waiting[0], &taken)
        .expect("claim"));
    assert!(
        !cluster
            .engine
            .claim_pending(&waiting[0], &taken)
            .expect("claim"),
        "a row that changed is not claimed a second time"
    );
    tokio::time::sleep(EVERY_RETRY_IS_OVER).await;
    assert_eq!(cluster.attempts(), [1, 2], "the owner sees it after a try");
    assert_eq!(
        cluster.engine.list_pending().expect("list").rows,
        [taken],
        "the row belongs to the node that took it"
    );
    drop(owner.stop);
}

#[test]
fn a_row_of_an_earlier_release_has_no_owner() {
    let cluster = Cluster::new();
    let row = PendingDelivery {
        owner: None,
        ..cluster.waiting(1)
    };
    let stored = serde_json::to_string(&row).expect("row");
    assert!(!stored.contains("owner"), "{stored}");
    let read: PendingDelivery = serde_json::from_str(&stored).expect("row");
    assert_eq!(read, row);
}
