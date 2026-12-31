use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::audit::AuditAction;
use crate::core::{AuditEventId, FakeClock, RealmId};
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use crate::webhook::{
    CreateWebhookRequest, DeliveryQuery, EmbeddedWebhookEngine, UpdateWebhookRequest,
    WebhookDelivery,
};

struct Server {
    runtime: tokio::runtime::Runtime,
    events: AuditEventSender,
    _stop: tokio::sync::watch::Sender<()>,
}

struct Node {
    _dir: tempfile::TempDir,
    storage: Arc<dyn StorageEngine>,
    clock: Arc<FakeClock>,
    engine: Arc<dyn WebhookEngine>,
    sub: WebhookSubscription,
}

impl Node {
    fn with_an_unreachable_receiver() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = Arc::new(
            EmbeddedWebhookEngine::new(Arc::clone(&storage), Arc::clone(&clock) as Arc<dyn Clock>)
                .with_known_realms_only(),
        ) as Arc<dyn WebhookEngine>;
        let realm_id = RealmId::generate();
        storage
            .put(
                &RealmId::system(),
                &crate::core::encode_realm_id(&realm_id),
                b"realm",
            )
            .expect("realm record");
        let sub = engine
            .create(&CreateWebhookRequest {
                realm_id,
                url: "https://127.0.0.1:9/hook".to_string(),
                secret: "a-secret-of-enough-length".to_string(),
                enabled: true,
                event_filters: Vec::new(),
            })
            .expect("webhook");
        Self {
            _dir: dir,
            storage,
            clock,
            engine,
            sub,
        }
    }

    fn start(&self) -> Server {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let (events, rx) = audit_event_channel();
        let (stop, stopped) = tokio::sync::watch::channel(());
        runtime.spawn(run_dispatcher(
            Arc::clone(&self.engine),
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            DeliveringNode::only_node(),
            rx,
            stopped,
        ));
        Server {
            runtime,
            events,
            _stop: stop,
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

    fn deliveries(&self) -> Vec<WebhookDelivery> {
        self.engine
            .list_deliveries(&DeliveryQuery {
                realm_id: self.sub.realm_id.clone(),
                webhook_id: Some(self.sub.id.clone()),
                limit: None,
            })
            .expect("deliveries")
    }

    fn waiting_retry(&self, webhook_id: &crate::core::WebhookId, event: AuditEvent) {
        self.storage
            .put(
                &event.realm_id.clone(),
                &crate::webhook::keys::pending_key(webhook_id, &event.id),
                &serde_json::to_vec(&PendingDelivery {
                    webhook_id: webhook_id.clone(),
                    event,
                    next_attempt: 1,
                    due_at: self.clock.now(),
                    owner: None,
                })
                .expect("row"),
            )
            .expect("pending row");
    }

    fn rows_of_the_realm(&self) -> Vec<String> {
        self.storage
            .scan(&self.sub.realm_id, &[], &[0xFF; 64])
            .expect("scan")
            .into_iter()
            .map(|row| String::from_utf8_lossy(&row.key).into_owned())
            .collect()
    }

    fn wait_until_nothing_is_pending(&self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !self.engine.list_pending().expect("list").rows.is_empty() {
            assert!(Instant::now() < deadline, "a delivery is still pending");
            std::thread::yield_now();
        }
    }

    fn wait_until_attempt_waits(&self, next_attempt: u32) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let pending = self.engine.list_pending().expect("list").rows;
            if pending.iter().any(|row| row.next_attempt == next_attempt) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "no delivery waits for attempt {next_attempt}: {pending:?}"
            );
            std::thread::yield_now();
        }
    }

    fn wait_for_attempts(&self, n: usize) -> Vec<WebhookDelivery> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let deliveries = self.deliveries();
            if deliveries.len() >= n {
                return deliveries;
            }
            assert!(
                Instant::now() < deadline,
                "{} of {n} delivery attempts were made",
                deliveries.len()
            );
            std::thread::yield_now();
        }
    }
}

#[test]
fn a_retry_that_waits_when_the_server_stops_is_made_after_the_restart() {
    let node = Node::with_an_unreachable_receiver();
    let event = node.event();

    let first = node.start();
    first.events.send(event.clone()).expect("dispatcher runs");
    node.wait_until_attempt_waits(1);
    first.runtime.shutdown_background();

    node.clock.advance(6_000_000);
    let _second = node.start();
    let deliveries = node.wait_for_attempts(2);

    let attempts: Vec<_> = deliveries
        .iter()
        .map(|d| (d.attempt, d.event_id.clone()))
        .collect();
    assert_eq!(attempts, vec![(2, event.id.clone()), (1, event.id)]);
}

#[test]
fn a_pending_delivery_of_a_disabled_webhook_is_dropped_at_the_start() {
    let node = Node::with_an_unreachable_receiver();
    node.engine
        .save_pending(&PendingDelivery {
            webhook_id: node.sub.id.clone(),
            event: node.event(),
            next_attempt: 1,
            due_at: node.clock.now(),
            owner: None,
        })
        .expect("save");
    node.engine
        .update(
            &node.sub.realm_id,
            &node.sub.id,
            &UpdateWebhookRequest {
                enabled: Some(false),
                ..UpdateWebhookRequest::default()
            },
        )
        .expect("disable");

    let _server = node.start();
    node.wait_until_nothing_is_pending();
    assert_eq!(node.deliveries(), []);
}

#[test]
fn a_pending_delivery_ends_with_a_success_or_the_last_attempt() {
    let node = Node::with_an_unreachable_receiver();
    let left_after = |next_attempt: u32, status: DeliveryStatus| {
        let pending = PendingDelivery {
            webhook_id: node.sub.id.clone(),
            event: node.event(),
            next_attempt,
            due_at: node.clock.now(),
            owner: None,
        };
        node.engine.save_pending(&pending).expect("save");
        let delivery = make_delivery(
            node.sub.id.clone(),
            node.sub.realm_id.clone(),
            pending.event.id.clone(),
            next_attempt,
            status,
            None,
            None,
            node.clock.now(),
        );
        node.engine
            .record_attempt(&delivery, Some(&pending), &pending)
            .expect("record");
        let left = node.engine.list_pending().expect("list").rows.len();
        node.engine.drop_pending(&pending).expect("drop");
        left
    };
    assert_eq!(left_after(1, DeliveryStatus::Failed), 1);
    assert_eq!(left_after(MAX_DELIVERY_ATTEMPTS, DeliveryStatus::Failed), 0);
    assert_eq!(left_after(1, DeliveryStatus::Success), 0);
}

#[test]
fn a_wait_is_never_longer_than_the_backoff_of_its_attempt() {
    let now = Timestamp::from_micros(10_000_000);
    let far = Timestamp::from_micros(10_000_000_000);
    assert_eq!(wait_before_attempt(1, far, now), Duration::from_secs(5));
    let soon = Timestamp::from_micros(12_000_000);
    assert_eq!(wait_before_attempt(1, soon, now), Duration::from_secs(2));
    let past = Timestamp::from_micros(1);
    assert_eq!(wait_before_attempt(1, past, now), Duration::ZERO);
}

#[test]
fn an_unreadable_webhook_does_not_stop_the_retries_of_others() {
    let node = Node::with_an_unreachable_receiver();
    let damaged = crate::core::WebhookId::generate();
    let other_realm = RealmId::generate();
    for realm in [&node.sub.realm_id, &other_realm] {
        node.storage
            .put(realm, &crate::webhook::keys::sub_key(&damaged), b"damaged")
            .expect("damaged webhook");
        let event = AuditEvent {
            realm_id: realm.clone(),
            ..node.event()
        };
        node.waiting_retry(&damaged, event);
    }
    node.waiting_retry(&node.sub.id, node.event());

    let server = node.start();
    node.wait_for_attempts(1);
    server.events.send(node.event()).expect("dispatcher runs");
    node.wait_for_attempts(2);
}

async fn first_failed_attempt(node: &Node) {
    let (events, rx) = audit_event_channel();
    let (_stop, stopped) = tokio::sync::watch::channel(());
    events.send(node.event()).expect("receiver");
    drop(events);
    run_dispatcher(
        Arc::clone(&node.engine),
        Arc::clone(&node.clock) as Arc<dyn Clock>,
        DeliveringNode::only_node(),
        rx,
        stopped,
    )
    .await;
    let mut poll = tokio::time::interval(Duration::from_millis(100));
    while node.deliveries().is_empty() {
        poll.tick().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_waiting_retry_uses_the_address_that_the_webhook_has_by_then() {
    let node = Node::with_an_unreachable_receiver();
    first_failed_attempt(&node).await;
    node.engine
        .update(
            &node.sub.realm_id,
            &node.sub.id,
            &UpdateWebhookRequest {
                url: Some("https://[10.9.8.7/new".to_string()),
                ..UpdateWebhookRequest::default()
            },
        )
        .expect("new address");
    let mut poll = tokio::time::interval(Duration::from_secs(1));
    while node.deliveries().len() < 2 {
        poll.tick().await;
    }
    let errors: Vec<_> = node
        .deliveries()
        .into_iter()
        .map(|d| (d.attempt, d.error_message.unwrap_or_default()))
        .collect();
    let second = errors.iter().find(|(n, _)| *n == 2).expect("attempt 2");
    assert!(second.1.contains("unclosed"), "{errors:?}");
}

#[tokio::test(start_paused = true)]
async fn a_waiting_retry_writes_nothing_into_a_removed_realm() {
    let node = Node::with_an_unreachable_receiver();
    first_failed_attempt(&node).await;
    let realm = &node.sub.realm_id;
    node.storage
        .delete(&RealmId::system(), &crate::core::encode_realm_id(realm))
        .expect("realm record");
    for row in node.storage.scan(realm, &[], &[0xFF; 64]).expect("scan") {
        node.storage.delete(realm, &row.key).expect("realm row");
    }
    let longest_wait: Duration = (0..MAX_DELIVERY_ATTEMPTS).map(backoff).sum();
    tokio::time::sleep(longest_wait * 2).await;
    assert_eq!(node.rows_of_the_realm(), Vec::<String>::new());
}

#[test]
fn an_attempt_that_ends_after_the_realm_is_removed_leaves_no_row() {
    let node = Node::with_an_unreachable_receiver();
    let pending = PendingDelivery {
        webhook_id: node.sub.id.clone(),
        event: node.event(),
        next_attempt: 1,
        due_at: node.clock.now(),
        owner: None,
    };
    node.engine.save_pending(&pending).expect("save");
    node.storage
        .delete(
            &RealmId::system(),
            &crate::core::encode_realm_id(&node.sub.realm_id),
        )
        .expect("realm record");
    let delivery = make_delivery(
        node.sub.id.clone(),
        node.sub.realm_id.clone(),
        pending.event.id.clone(),
        1,
        DeliveryStatus::Failed,
        None,
        None,
        node.clock.now(),
    );
    node.engine
        .record_attempt(&delivery, Some(&pending), &pending)
        .expect("nothing to write");
    let left = node.rows_of_the_realm();
    assert_eq!(left.len(), 1, "only the webhook's own row: {left:?}");
    assert!(left[0].starts_with("wh:sub:"), "{left:?}");
}
