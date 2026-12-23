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
        let engine = Arc::new(EmbeddedWebhookEngine::new(
            storage,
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
    node.wait_for_attempts(1);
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

    let resumed = deliveries_to_resume(node.engine.as_ref()).expect("resume");

    assert_eq!(resumed.len(), 0);
    assert_eq!(node.engine.list_pending().expect("list").len(), 0);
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
            .record_attempt(&delivery, &pending)
            .expect("record");
        let left = node.engine.list_pending().expect("list").len();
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
