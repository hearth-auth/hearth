use std::sync::Arc;

use crate::core::{RealmId, Timestamp, WebhookId};

use super::{
    CreateWebhookRequest, PendingDelivery, UpdateWebhookRequest, WebhookDelivery, WebhookEngine,
    WebhookError, WebhookQuery, WebhookSubscription,
};

async fn off_thread<T: Send + 'static>(
    call: impl FnOnce() -> Result<T, WebhookError> + Send + 'static,
) -> Result<T, WebhookError> {
    tokio::task::spawn_blocking(call).await.unwrap_or_else(|e| {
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

pub async fn create(
    engine: &Arc<dyn WebhookEngine>,
    req: CreateWebhookRequest,
) -> Result<WebhookSubscription, WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.create(&req)).await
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
    realm_id: RealmId,
    id: WebhookId,
    req: UpdateWebhookRequest,
) -> Result<WebhookSubscription, WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.update(&realm_id, &id, &req)).await
}

pub async fn delete(
    engine: &Arc<dyn WebhookEngine>,
    realm_id: RealmId,
    id: WebhookId,
) -> Result<(), WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.delete(&realm_id, &id)).await
}

pub(super) async fn list_pending(
    engine: &Arc<dyn WebhookEngine>,
) -> Result<Vec<PendingDelivery>, WebhookError> {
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

pub(super) async fn record_attempt(
    engine: &Arc<dyn WebhookEngine>,
    delivery: WebhookDelivery,
    pending: PendingDelivery,
) -> Result<(), WebhookError> {
    let engine = Arc::clone(engine);
    off_thread(move || engine.record_attempt(&delivery, &pending)).await
}

pub async fn check_url(url: String) -> Result<(), WebhookError> {
    off_thread(move || super::ssrf::check_webhook_url(&url)).await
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
    if let Err(e) = super::ssrf::check_webhook_url(url) {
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
    let config = ureq::config::Config::builder()
        .timeout_connect(Some(std::time::Duration::from_secs(5)))
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .https_only(true)
        .max_redirects(super::ssrf::MAX_WEBHOOK_REDIRECTS)
        .build();
    let agent = super::ssrf::ssrf_agent(config);
    let mut req = agent
        .post(url)
        .header("Content-Type", "application/json")
        .header("User-Agent", "Hearth-Webhook/1.0");

    if let Some(s) = secret {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        if let Ok(mut mac) = HmacSha256::new_from_slice(s.as_bytes()) {
            mac.update(&payload_bytes);
            let sig = mac.finalize().into_bytes();
            let sig_hex = hex::encode(sig);
            req = req.header("X-Hearth-Signature-256", &format!("sha256={sig_hex}"));
        }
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
