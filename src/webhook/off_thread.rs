use std::sync::Arc;

use crate::audit::{
    acting_as, Actor, AuditAction, AuditContext, AuditEngine, AuditMetadata, CreateAuditEvent,
};
use crate::core::{RealmId, Timestamp, WebhookId};
use crate::storage::WriteTrace;

use super::dispatcher::{sign_body, sign_body_with_timestamp};
use super::{
    CreateWebhookRequest, PendingDeliveries, PendingDelivery, UpdateWebhookRequest,
    WebhookDelivery, WebhookEngine, WebhookError, WebhookQuery, WebhookSubscription,
};

async fn off_thread<T: Send + 'static>(
    call: impl FnOnce() -> Result<T, WebhookError> + Send + 'static,
) -> Result<T, WebhookError> {
    let trace = WriteTrace::of_request();
    tokio::task::spawn_blocking(move || trace.during(call))
        .await
        .unwrap_or_else(|e| {
            Err(WebhookError::Storage {
                reason: e.to_string(),
            })
        })
}

pub async fn list(
    engine: &Arc<dyn WebhookEngine>,
    query: WebhookQuery,
) -> Result<Vec<WebhookSubscription>, WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.list(&query)).await
}

#[derive(serde::Serialize)]
struct ChangedWebhook<'a> {
    host: Option<String>,
    enabled: bool,
    event_filters: &'a [AuditAction],
}

impl<'a> ChangedWebhook<'a> {
    fn of(webhook: &'a WebhookSubscription) -> Self {
        let url = webhook.url.parse::<axum::http::Uri>().ok();
        Self {
            host: url.and_then(|url| url.host().map(str::to_string)),
            enabled: webhook.enabled,
            event_filters: &webhook.event_filters,
        }
    }
}

#[derive(Clone)]
pub struct ChangeLog {
    pub audit: Arc<dyn AuditEngine>,
    pub who: AuditContext,
}

impl ChangeLog {
    fn record(
        self,
        realm_id: &RealmId,
        action: AuditAction,
        id: &WebhookId,
        metadata: Option<AuditMetadata>,
    ) {
        let event = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: Actor::System.label(),
            action,
            resource_type: "webhook".to_string(),
            resource_id: id.as_uuid().to_string(),
            metadata,
        };
        acting_as(Some(self.who), || {
            crate::audit::record::record(self.audit.as_ref(), &event);
        });
    }
}

pub async fn create(
    engine: &Arc<dyn WebhookEngine>,
    log: ChangeLog,
    req: CreateWebhookRequest,
) -> Result<WebhookSubscription, WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || {
        let webhook = engine.create(&req)?;
        let fields = AuditMetadata::of(&ChangedWebhook::of(&webhook));
        let action = AuditAction::WebhookCreated;
        log.record(&req.realm_id, action, &webhook.id, Some(fields));
        Ok(webhook)
    })
    .await
}

pub async fn get(
    engine: &Arc<dyn WebhookEngine>,
    realm_id: RealmId,
    id: WebhookId,
) -> Result<WebhookSubscription, WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.get(&realm_id, &id)).await
}

pub async fn update(
    engine: &Arc<dyn WebhookEngine>,
    log: ChangeLog,
    realm_id: RealmId,
    id: WebhookId,
    req: UpdateWebhookRequest,
) -> Result<WebhookSubscription, WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || {
        let webhook = engine.update(&realm_id, &id, &req)?;
        let fields = AuditMetadata::of(&ChangedWebhook::of(&webhook));
        log.record(&realm_id, AuditAction::WebhookUpdated, &id, Some(fields));
        Ok(webhook)
    })
    .await
}

pub async fn delete(
    engine: &Arc<dyn WebhookEngine>,
    log: ChangeLog,
    realm_id: RealmId,
    id: WebhookId,
) -> Result<(), WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || {
        engine.delete(&realm_id, &id)?;
        log.record(&realm_id, AuditAction::WebhookDeleted, &id, None);
        Ok(())
    })
    .await
}

pub(super) async fn list_pending(
    engine: &Arc<dyn WebhookEngine>,
) -> Result<PendingDeliveries, WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.list_pending()).await
}

pub(super) async fn save_pending(
    engine: &Arc<dyn WebhookEngine>,
    pending: PendingDelivery,
) -> Result<(), WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.save_pending(&pending)).await
}

pub(super) async fn drop_pending(
    engine: &Arc<dyn WebhookEngine>,
    pending: PendingDelivery,
) -> Result<(), WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.drop_pending(&pending)).await
}

pub(super) async fn claim_pending(
    engine: &Arc<dyn WebhookEngine>,
    seen: PendingDelivery,
    claimed: PendingDelivery,
) -> Result<bool, WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.claim_pending(&seen, &claimed)).await
}

pub(super) async fn record_attempt(
    engine: &Arc<dyn WebhookEngine>,
    delivery: WebhookDelivery,
    stored: Option<PendingDelivery>,
    next: PendingDelivery,
) -> Result<bool, WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.record_attempt(&delivery, stored.as_ref(), &next)).await
}

pub async fn check_url(url: String) -> Result<(), WebhookError> {
    off_thread(move || super::OutboundPolicy::public_only().check_url(&url)).await
}

pub async fn send_test_ping(url: String, secret: Option<String>, now: Timestamp) -> (bool, String) {
    tokio::task::spawn_blocking(move || test_ping(&url, secret.as_deref(), now))
        .await
        .unwrap_or((false, "Delivery task panicked".to_string()))
}

#[derive(serde::Serialize)]
struct PingPayload {
    event: &'static str,
    realm_id: Option<String>,
    timestamp: i64,
}

fn test_ping(url: &str, secret: Option<&str>, now: Timestamp) -> (bool, String) {
    let policy = super::OutboundPolicy::public_only();
    if let Err(e) = policy.check_url(url) {
        return (false, format!("Blocked: {e}"));
    }

    let payload = PingPayload {
        event: "ping",
        realm_id: None,
        timestamp: now.as_micros(),
    };
    let payload_bytes = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(e) => return (false, format!("Failed to build payload: {e}")),
    };
    let agent = policy.agent(super::outbound::config(
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(10),
    ));
    let mut req = agent
        .post(url)
        .header("Content-Type", "application/json")
        .header("User-Agent", "Hearth-Webhook/1.0");

    if let Some(s) = secret {
        let sent_at_secs = now.as_micros() / 1_000_000;
        let timestamped = sign_body_with_timestamp(s, sent_at_secs, &payload_bytes);
        req = req
            .header("X-Hearth-Signature-256", sign_body(s, &payload_bytes))
            .header("X-Hearth-Signature", timestamped)
            .header("X-Hearth-Timestamp", sent_at_secs.to_string());
    }

    match req.send(payload_bytes.as_slice()) {
        Ok(resp) => {
            let status = resp.status();
            if status.is_success() {
                (true, format!("HTTP {}", status.as_u16()))
            } else {
                (false, format!("HTTP {}", status.as_u16()))
            }
        }
        Err(e) => (false, format!("Connection error: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditQuery, EmbeddedAuditEngine};
    use crate::core::{Clock, FakeClock, UserId};
    use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    use crate::webhook::EmbeddedWebhookEngine;

    #[test]
    fn a_change_whose_request_is_cut_off_still_has_its_event() {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_time()
            .build()
            .expect("runtime")
            .block_on(cut_off_a_change());
    }

    async fn cut_off_a_change() {
        let dir = tempfile::tempdir().expect("temp dir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1))) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )) as Arc<dyn AuditEngine>;
        let engine = Arc::new(EmbeddedWebhookEngine::new(storage, clock)) as Arc<dyn WebhookEngine>;
        let admin = Actor::User(UserId::generate());
        let log = ChangeLog {
            audit: Arc::clone(&audit),
            who: AuditContext {
                actor: admin.clone(),
                metadata: None,
            },
        };
        let realm = RealmId::generate();
        let req = CreateWebhookRequest {
            realm_id: realm.clone(),
            url: "https://example.com/hook".to_string(),
            secret: "a-secret-of-enough-length".to_string(),
            enabled: true,
            event_filters: Vec::new(),
        };

        let (release, held) = std::sync::mpsc::channel::<()>();
        let busy = tokio::task::spawn_blocking(move || held.recv());
        let mut request = Box::pin(create(&engine, log, req));
        let polled = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(request.as_mut(), cx).is_pending())
        });
        assert!(polled.await, "the write waits for the only thread");
        drop(request);
        release.send(()).expect("the thread waits");
        busy.await.expect("join").expect("released");

        let mut poll = tokio::time::interval(std::time::Duration::from_millis(5));
        let events = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                poll.tick().await;
                let events = audit
                    .query(&AuditQuery::for_realm(realm.clone()))
                    .expect("query");
                if !events.is_empty() {
                    return events;
                }
            }
        })
        .await
        .expect("the stored webhook has an event");
        assert_eq!(events[0].actor, admin.label());
        assert_eq!(events[0].action, AuditAction::WebhookCreated);
    }
}
