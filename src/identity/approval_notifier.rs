use std::sync::Arc;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tracing::{debug, warn};

use crate::identity::types::{ApprovalWebhookConfig, ApprovalWebhookPayload};

type HmacSha256 = Hmac<Sha256>;

const EVENT_TYPE: &str = "approval_requested";

pub trait ApprovalWebhookTransport: Send + Sync {
    fn send(
        &self,
        url: &str,
        body: &[u8],
        event_type: &str,
        delivery_id: &str,
        signature: Option<&str>,
        timeout_ms: u64,
    ) -> Result<(), String>;
}

fn approval_connect_timeout(timeout_ms: u64) -> std::time::Duration {
    std::time::Duration::from_millis(timeout_ms.max(1) / 2 + 1)
}

pub(crate) fn approval_agent_config(timeout_ms: u64) -> ureq::config::Config {
    ureq::config::Config::builder()
        .timeout_connect(Some(approval_connect_timeout(timeout_ms)))
        .timeout_global(Some(std::time::Duration::from_millis(timeout_ms.max(1))))
        .https_only(true)
        .max_redirects(crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS)
        .build()
}

pub(crate) struct UreqApprovalTransport;

impl ApprovalWebhookTransport for UreqApprovalTransport {
    fn send(
        &self,
        url: &str,
        body: &[u8],
        event_type: &str,
        delivery_id: &str,
        signature: Option<&str>,
        timeout_ms: u64,
    ) -> Result<(), String> {
        let url = url.to_string();
        let body = body.to_vec();
        let event_type = event_type.to_string();
        let delivery_id = delivery_id.to_string();
        let signature = signature.map(str::to_string);

        let do_request = move || -> Result<(), String> {
            crate::webhook::ssrf::check_webhook_url(&url)
                .map_err(|e| format!("SSRF guard rejected approval webhook URL: {e}"))?;

            let config = approval_agent_config(timeout_ms);
            let agent = crate::webhook::ssrf::ssrf_agent(config);

            let mut req = agent
                .post(&url)
                .header("Content-Type", "application/json")
                .header("X-Hearth-Event", &event_type)
                .header("X-Hearth-Delivery", &delivery_id);

            if let Some(ref sig) = signature {
                req = req.header("X-Hearth-Signature-256", sig.as_str());
            }

            req.send(&body[..])
                .map_err(|e| format!("HTTP error: {e}"))
                .and_then(|resp| {
                    let status: u16 = resp.status().into();
                    if (200..300).contains(&status) {
                        Ok(())
                    } else {
                        Err(format!("non-2xx response: {status}"))
                    }
                })
        };

        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(do_request)
            }
            _ => do_request(),
        }
    }
}

pub struct ApprovalWebhookClient {
    transport: Arc<dyn ApprovalWebhookTransport>,
}

impl Default for ApprovalWebhookClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalWebhookClient {
    pub fn new() -> Self {
        Self {
            transport: Arc::new(UreqApprovalTransport),
        }
    }

    pub fn with_transport(transport: Arc<dyn ApprovalWebhookTransport>) -> Self {
        Self { transport }
    }

    pub(crate) fn deliver(
        &self,
        config: &ApprovalWebhookConfig,
        payload: &ApprovalWebhookPayload,
    ) -> Result<(), String> {
        let body = serde_json::to_vec(payload).map_err(|e| format!("serialization error: {e}"))?;
        let signature = config.secret.as_deref().map(|s| sign_body(s, &body));

        self.transport.send(
            &config.url,
            &body,
            EVENT_TYPE,
            &payload.delivery_id,
            signature.as_deref(),
            config.timeout_ms,
        )
    }
}

fn sign_body(secret: &str, body: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(body);
    let result = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(result))
}

pub(crate) fn log_delivery_failure(request_id: &str, reason: &str) {
    warn!(
        request_id = %request_id,
        reason = %reason,
        "approval webhook delivery failed; outbox record retained for retry"
    );
}

pub(crate) fn log_delivery_success(request_id: &str, url: &str) {
    debug!(
        request_id = %request_id,
        url = %url,
        "approval webhook delivered successfully"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_agent_config_bounds_both_timeouts() {
        let config = approval_agent_config(2000);
        let timeouts = config.timeouts();

        assert_eq!(
            timeouts.global,
            Some(std::time::Duration::from_secs(2)),
            "the global bound must be the operator's number, not a default"
        );
        let connect = timeouts
            .connect
            .expect("a connect bound must be set, or a half-open handshake never returns");
        assert!(
            connect > std::time::Duration::ZERO && connect <= std::time::Duration::from_secs(2),
            "the connect bound must be positive and inside the overall budget; got {connect:?}"
        );
        assert!(
            config.https_only(),
            "approval webhook egress stays https-only"
        );
        assert_eq!(
            config.max_redirects(),
            crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS,
            "approval webhook egress must use the shared redirect cap"
        );
    }

    #[test]
    fn approval_agent_config_survives_a_zero_timeout() {
        let timeouts = approval_agent_config(0).timeouts();
        assert!(
            timeouts
                .connect
                .is_some_and(|d| d > std::time::Duration::ZERO),
            "a zero budget must not become a zero connect timeout"
        );
        assert!(
            timeouts
                .global
                .is_some_and(|d| d > std::time::Duration::ZERO),
            "a zero budget must not become a zero global timeout"
        );
    }

    #[test]
    fn sign_body_format() {
        let sig = sign_body("my-secret", b"hello");
        assert!(
            sig.starts_with("sha256="),
            "signature must start with sha256="
        );
        assert_eq!(sig.len(), 7 + 64, "sha256= prefix + 64 hex chars");
    }

    #[test]
    fn sign_body_deterministic() {
        let sig1 = sign_body("secret", b"payload");
        let sig2 = sign_body("secret", b"payload");
        assert_eq!(sig1, sig2);
    }

    #[test]
    fn sign_body_differs_by_key_and_payload() {
        assert_ne!(sign_body("key1", b"payload"), sign_body("key2", b"payload"));
        assert_ne!(sign_body("key", b"a"), sign_body("key", b"b"));
    }
}
