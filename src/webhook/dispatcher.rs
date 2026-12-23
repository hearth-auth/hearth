use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::{broadcast, Semaphore};
use tracing::{debug, error, warn};

use crate::audit::AuditEvent;
use crate::core::{Clock, WebhookDeliveryId};

use super::engine::make_delivery;
use super::types::{DeliveryStatus, WebhookQuery, BACKOFF_SECONDS, MAX_DELIVERY_ATTEMPTS};
use super::WebhookEngine;

type HmacSha256 = Hmac<Sha256>;

pub const WEBHOOK_REPLAY_WINDOW_SECS: i64 = 300;

const MAX_CONCURRENT_DELIVERIES: usize = 64;

static DELIVERY_PERMITS: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(MAX_CONCURRENT_DELIVERIES));

pub type AuditEventSender = broadcast::Sender<AuditEvent>;
pub type AuditEventReceiver = broadcast::Receiver<AuditEvent>;

pub fn audit_event_channel() -> (AuditEventSender, AuditEventReceiver) {
    broadcast::channel(1_024)
}

pub async fn run_dispatcher(
    engine: Arc<dyn WebhookEngine>,
    clock: Arc<dyn Clock>,
    mut rx: AuditEventReceiver,
    mut shutdown: tokio::sync::watch::Receiver<()>,
) {
    loop {
        tokio::select! {
            result = rx.recv() => {
                match result {
                    Ok(event) => {
                        let dispatched = catch_unwind(AssertUnwindSafe(|| {
                            dispatch_event(&engine, &clock, &event);
                        }));
                        if dispatched.is_err() {
                            error!("webhook dispatch panicked; the event was not delivered");
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("webhook dispatcher lagged, skipped {n} events");
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        debug!("webhook audit channel closed, dispatcher exiting");
                        return;
                    }
                }
            }
            _ = shutdown.changed() => {
                debug!("webhook dispatcher received shutdown signal");
                return;
            }
        }
    }
}

fn dispatch_event(engine: &Arc<dyn WebhookEngine>, clock: &Arc<dyn Clock>, event: &AuditEvent) {
    let query = WebhookQuery {
        realm_id: event.realm_id.clone(),
        enabled_only: true,
    };

    let subs = match engine.list(&query) {
        Ok(s) => s,
        Err(e) => {
            error!("failed to list webhook subscriptions for dispatch: {e}");
            return;
        }
    };

    for sub in subs {
        if !sub.matches(&event.action) {
            continue;
        }

        let eng = Arc::clone(engine);
        let clk = Arc::clone(clock);
        let ev = event.clone();
        tokio::spawn(async move {
            deliver_with_retry(eng, clk, sub, ev).await;
        });
    }
}

async fn deliver_with_retry(
    engine: Arc<dyn WebhookEngine>,
    clock: Arc<dyn Clock>,
    sub: super::types::WebhookSubscription,
    event: AuditEvent,
) {
    let body = match serde_json::to_vec(&event) {
        Ok(b) => b,
        Err(e) => {
            error!("failed to serialize audit event for webhook delivery: {e}");
            return;
        }
    };

    for attempt in 0..MAX_DELIVERY_ATTEMPTS {
        let delay = BACKOFF_SECONDS[attempt as usize];
        if delay > 0 {
            tokio::time::sleep(Duration::from_secs(delay)).await;
        }

        let delivery_id = WebhookDeliveryId::generate();
        let sent_at_secs = clock.now().as_micros() / 1_000_000;
        let signature = sign_body(&sub.secret, &body);
        let timestamped = sign_body_with_timestamp(&sub.secret, sent_at_secs, &body);
        let event_type = event.action.as_str().to_string();
        let delivery_id_str = delivery_id.to_string();
        let url = sub.url.clone();
        let body_clone = body.clone();

        let result = {
            let _permit = DELIVERY_PERMITS.acquire().await;
            tokio::task::spawn_blocking(move || {
                deliver_once(
                    &url,
                    &body_clone,
                    &DeliveryHeaders {
                        signature: &signature,
                        timestamped_signature: &timestamped,
                        sent_at_secs,
                        event_type: &event_type,
                        delivery_id: &delivery_id_str,
                    },
                )
            })
            .await
        };

        let now = clock.now();
        let outcome = match result {
            Ok(inner) => inner,
            Err(join_err) => Err(format!("spawn_blocking panic: {join_err}")),
        };

        match outcome {
            Ok(status_code) => {
                let delivery = make_delivery(
                    sub.id.clone(),
                    sub.realm_id.clone(),
                    event.id.clone(),
                    attempt + 1,
                    DeliveryStatus::Success,
                    Some(status_code),
                    None,
                    now,
                );
                if let Err(e) = engine.record_delivery(&delivery) {
                    error!("failed to record successful webhook delivery: {e}");
                }
                debug!(
                    webhook_id = %sub.id,
                    event_id = %event.id,
                    attempt = attempt + 1,
                    "webhook delivered successfully"
                );
                return;
            }
            Err(err_msg) => {
                let is_last = attempt + 1 == MAX_DELIVERY_ATTEMPTS;
                let delivery = make_delivery(
                    sub.id.clone(),
                    sub.realm_id.clone(),
                    event.id.clone(),
                    attempt + 1,
                    DeliveryStatus::Failed,
                    None,
                    Some(err_msg.clone()),
                    now,
                );
                if let Err(e) = engine.record_delivery(&delivery) {
                    error!("failed to record failed webhook delivery: {e}");
                }

                if is_last {
                    warn!(
                        webhook_id = %sub.id,
                        event_id = %event.id,
                        "webhook delivery exhausted all {MAX_DELIVERY_ATTEMPTS} attempts: {err_msg}"
                    );
                } else {
                    debug!(
                        webhook_id = %sub.id,
                        event_id = %event.id,
                        attempt = attempt + 1,
                        "webhook delivery attempt failed, will retry: {err_msg}"
                    );
                }
            }
        }
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

fn deliver_once(url: &str, body: &[u8], hdrs: &DeliveryHeaders<'_>) -> Result<u16, String> {
    super::ssrf::check_webhook_url(url).map_err(|e| format!("SSRF guard blocked delivery: {e}"))?;

    let config = ureq::config::Config::builder()
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(REQUEST_TIMEOUT))
        .https_only(true)
        .max_redirects(super::ssrf::MAX_WEBHOOK_REDIRECTS)
        .build();
    let agent = super::ssrf::ssrf_agent(config);

    let response = agent
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-Hearth-Signature-256", hdrs.signature)
        .header("X-Hearth-Signature", hdrs.timestamped_signature)
        .header("X-Hearth-Timestamp", hdrs.sent_at_secs.to_string())
        .header("X-Hearth-Event", hdrs.event_type)
        .header("X-Hearth-Delivery", hdrs.delivery_id)
        .send(body)
        .map_err(|e| format!("HTTP error: {e}"))?;

    let status: u16 = response.status().into();
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("non-2xx response: {status}"))
    }
}

struct DeliveryHeaders<'a> {
    signature: &'a str,
    timestamped_signature: &'a str,
    sent_at_secs: i64,
    event_type: &'a str,
    delivery_id: &'a str,
}

fn sign_body(secret: &str, body: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(body);
    let result = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(result))
}

fn sign_body_with_timestamp(secret: &str, sent_at_secs: i64, body: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(sent_at_secs.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let result = mac.finalize().into_bytes();
    format!("t={sent_at_secs},v1={}", hex::encode(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_body_format() {
        let sig = sign_body("my-secret", b"hello");
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
    }

    #[test]
    fn timestamped_signature_format() {
        let sig = sign_body_with_timestamp("my-secret", 1_700_000_000, b"hello");
        assert!(sig.starts_with("t=1700000000,v1="), "got: {sig}");
        let v1 = sig.split("v1=").nth(1).expect("v1 segment");
        assert_eq!(v1.len(), 64, "v1 must be 64 hex chars");
        assert!(v1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn timestamp_is_inside_the_mac() {
        let a = sign_body_with_timestamp("secret", 1_700_000_000, b"payload");
        let b = sign_body_with_timestamp("secret", 1_700_000_060, b"payload");
        assert_ne!(
            a.split("v1=").nth(1),
            b.split("v1=").nth(1),
            "v1 must cover the timestamp, or a replayer can rewrite t freely"
        );
        let body_only = sign_body("secret", b"payload");
        assert!(body_only.starts_with("sha256="));
        assert!(
            !a.contains(&body_only[7..]) && !b.contains(&body_only[7..]),
            "the timestamped MAC must not degenerate into the body-only one"
        );
    }

    #[test]
    fn timestamped_signature_binds_body_too() {
        let a = sign_body_with_timestamp("secret", 1, b"payload-a");
        let b = sign_body_with_timestamp("secret", 1, b"payload-b");
        assert_ne!(a, b);
    }

    #[test]
    fn documented_verification_recipe_reproduces_v1() {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        let secret = "operator-secret";
        let body = br#"{"id":"audit_1"}"#;
        let t: i64 = 1_700_000_123;
        let sent = sign_body_with_timestamp(secret, t, body);

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).expect("key");
        mac.update(format!("{t}.").as_bytes());
        mac.update(body);
        let expected = hex::encode(mac.finalize().into_bytes());

        assert_eq!(sent, format!("t={t},v1={expected}"));
    }

    #[test]
    fn replay_window_is_five_minutes() {
        assert_eq!(WEBHOOK_REPLAY_WINDOW_SECS, 300);
    }

    #[tokio::test]
    async fn delivery_permits_are_a_finite_pool() {
        assert_eq!(
            DELIVERY_PERMITS.available_permits(),
            MAX_CONCURRENT_DELIVERIES
        );
        let all = DELIVERY_PERMITS
            .acquire_many(u32::try_from(MAX_CONCURRENT_DELIVERIES).expect("bound fits u32"))
            .await
            .expect("the pool is never closed");
        assert!(
            DELIVERY_PERMITS.try_acquire().is_err(),
            "a 65th concurrent delivery must not be admitted"
        );
        drop(all);
        assert!(DELIVERY_PERMITS.try_acquire().is_ok());
    }

    struct SignallingWebhookEngine {
        recorded: tokio::sync::mpsc::UnboundedSender<()>,
    }

    impl WebhookEngine for SignallingWebhookEngine {
        fn create(
            &self,
            _req: &super::super::types::CreateWebhookRequest,
        ) -> Result<super::super::types::WebhookSubscription, super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn get(
            &self,
            _realm_id: &crate::core::RealmId,
            _id: &crate::core::WebhookId,
        ) -> Result<super::super::types::WebhookSubscription, super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn update(
            &self,
            _realm_id: &crate::core::RealmId,
            _id: &crate::core::WebhookId,
            _req: &super::super::types::UpdateWebhookRequest,
        ) -> Result<super::super::types::WebhookSubscription, super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn delete(
            &self,
            _realm_id: &crate::core::RealmId,
            _id: &crate::core::WebhookId,
        ) -> Result<(), super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn list(
            &self,
            _query: &WebhookQuery,
        ) -> Result<Vec<super::super::types::WebhookSubscription>, super::super::WebhookError>
        {
            let _ = self.recorded.send(());
            panic!("simulated panic while the subscriptions are read")
        }
        fn import(
            &self,
            _realm_id: &crate::core::RealmId,
            _sub: &super::super::types::WebhookSubscription,
            _overwrite: bool,
        ) -> Result<crate::core::ImportOutcome, super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn record_delivery(
            &self,
            _delivery: &super::super::types::WebhookDelivery,
        ) -> Result<(), super::super::WebhookError> {
            let _ = self.recorded.send(());
            Ok(())
        }
        fn list_deliveries(
            &self,
            _query: &super::super::types::DeliveryQuery,
        ) -> Result<Vec<super::super::types::WebhookDelivery>, super::super::WebhookError> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn a_panic_on_one_event_does_not_stop_the_dispatcher() {
        let (recorded, mut listed) = tokio::sync::mpsc::unbounded_channel();
        let (events, rx) = audit_event_channel();
        let (_shutdown, shutdown_rx) = tokio::sync::watch::channel(());
        let dispatcher = tokio::spawn(run_dispatcher(
            Arc::new(SignallingWebhookEngine { recorded }),
            Arc::new(crate::core::SystemClock),
            rx,
            shutdown_rx,
        ));
        for nth in ["first", "second"] {
            events.send(permit_test_event()).expect("dispatcher runs");
            tokio::time::timeout(Duration::from_secs(5), listed.recv())
                .await
                .expect("no dispatch within 5 s")
                .unwrap_or_else(|| panic!("the dispatcher stopped before the {nth} event"));
        }
        dispatcher.abort();
    }

    fn permit_test_subscription() -> super::super::types::WebhookSubscription {
        super::super::types::WebhookSubscription {
            id: crate::core::WebhookId::generate(),
            realm_id: crate::core::RealmId::new(uuid::Uuid::nil()),
            url: "http://127.0.0.1:9/hook".to_string(),
            secret: "permit-test-secret".to_string(),
            enabled: true,
            event_filters: Vec::new(),
            created_at: crate::core::Timestamp::from_micros(0),
            updated_at: crate::core::Timestamp::from_micros(0),
        }
    }

    fn permit_test_event() -> AuditEvent {
        AuditEvent {
            id: crate::core::AuditEventId::generate(),
            realm_id: crate::core::RealmId::new(uuid::Uuid::nil()),
            actor: "system".to_string(),
            action: crate::audit::AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            timestamp: crate::core::Timestamp::from_micros(0),
            metadata: None,
            integrity_hash: "genesis".to_string(),
        }
    }

    #[tokio::test]
    async fn delivery_takes_a_permit_before_the_http_attempt() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let engine = Arc::new(SignallingWebhookEngine { recorded: tx });
        let clock = Arc::new(crate::core::SystemClock) as Arc<dyn Clock>;

        let hog = DELIVERY_PERMITS
            .acquire_many(u32::try_from(MAX_CONCURRENT_DELIVERIES).expect("bound fits u32"))
            .await
            .expect("the pool is never closed");
        assert_eq!(DELIVERY_PERMITS.available_permits(), 0);

        let task = tokio::spawn(deliver_with_retry(
            Arc::clone(&engine) as Arc<dyn WebhookEngine>,
            clock,
            permit_test_subscription(),
            permit_test_event(),
        ));

        let blocked = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
        assert!(
            blocked.is_err(),
            "an outbound webhook attempt was made and recorded with zero permits \
             available — the process-wide concurrency bound is not on the \
             delivery path"
        );
        assert!(
            !task.is_finished(),
            "the delivery task must still be waiting"
        );

        drop(hog);
        rx.recv()
            .await
            .expect("releasing a permit must let the delivery proceed");
        task.abort();
    }

    #[test]
    fn sign_body_deterministic() {
        let sig1 = sign_body("secret", b"payload");
        let sig2 = sign_body("secret", b"payload");
        assert_eq!(sig1, sig2);
    }

    #[test]
    fn sign_body_differs_by_key() {
        let sig1 = sign_body("key1", b"payload");
        let sig2 = sign_body("key2", b"payload");
        assert_ne!(sig1, sig2);
    }

    #[test]
    fn sign_body_differs_by_payload() {
        let sig1 = sign_body("key", b"payload1");
        let sig2 = sign_body("key", b"payload2");
        assert_ne!(sig1, sig2);
    }
}
