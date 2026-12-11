use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

pub const RESERVED_CLAIM_KEYS: &[&str] = &[
    "sub",
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "sid",
    "tid",
    "oid",
    "fid",
    "token_type",
    "scope",
    "nonce",
    "roles",
    "groups",
    "org_groups",
    "permissions",
    "required_actions",
    "amr",
    "cnf",
    "sv",
    "act",
    "azp",
    "client_id",
    "auth_time",
    "acr",
];

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum PreTokenWebhookError {
    #[error("pre-token webhook transport error: {reason}")]
    TransportError { reason: String },
    #[error("pre-token webhook response parse error: {reason}")]
    ParseError { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreTokenWebhookRequest {
    pub event: &'static str,
    pub realm_id: String,
    pub user_id: String,
    pub client_id: String,
    pub grant_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub existing_claims: ExistingClaims,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExistingClaims {
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    pub permissions: Vec<String>,
    #[serde(default)]
    pub custom: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PreTokenWebhookResponse {
    #[serde(default)]
    pub extra_claims: BTreeMap<String, serde_json::Value>,
}

pub trait PreTokenWebhookTransport: Send + Sync {
    fn fire(
        &self,
        url: &str,
        timeout_ms: u64,
        body: &[u8],
        hmac_sig: Option<&str>,
    ) -> Result<PreTokenWebhookResponse, PreTokenWebhookError>;
}

pub(crate) struct UreqPreTokenWebhookTransport;

impl PreTokenWebhookTransport for UreqPreTokenWebhookTransport {
    fn fire(
        &self,
        url: &str,
        timeout_ms: u64,
        body: &[u8],
        hmac_sig: Option<&str>,
    ) -> Result<PreTokenWebhookResponse, PreTokenWebhookError> {
        let url = url.to_string();
        let timeout = Duration::from_millis(timeout_ms);
        let body = body.to_vec();
        let hmac_sig = hmac_sig.map(str::to_string);

        let do_request = move || -> Result<PreTokenWebhookResponse, PreTokenWebhookError> {
            crate::webhook::ssrf::check_webhook_url(&url).map_err(|e| {
                PreTokenWebhookError::TransportError {
                    reason: format!("SSRF guard rejected pre-token webhook URL: {e}"),
                }
            })?;

            let config = ureq::config::Config::builder()
                .timeout_global(Some(timeout))
                .https_only(true)
                .max_redirects(crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS)
                .build();
            let agent = crate::webhook::ssrf::ssrf_agent(config);

            let mut req = agent.post(&url).header("Content-Type", "application/json");

            if let Some(ref sig) = hmac_sig {
                req = req.header("X-Hearth-Signature-256", sig.as_str());
            }

            let resp =
                req.send(body.as_slice())
                    .map_err(|e| PreTokenWebhookError::TransportError {
                        reason: e.to_string(),
                    })?;

            let status: u16 = resp.status().into();
            if !(200..300).contains(&status) {
                return Err(PreTokenWebhookError::TransportError {
                    reason: format!("HTTP {status}"),
                });
            }

            let response_body = resp.into_body().read_to_string().map_err(|e| {
                PreTokenWebhookError::TransportError {
                    reason: e.to_string(),
                }
            })?;

            serde_json::from_str(&response_body).map_err(|e| PreTokenWebhookError::ParseError {
                reason: e.to_string(),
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

pub struct PreTokenWebhookClient {
    transport: Arc<dyn PreTokenWebhookTransport>,
}

impl Default for PreTokenWebhookClient {
    fn default() -> Self {
        Self::new()
    }
}

impl PreTokenWebhookClient {
    pub fn new() -> Self {
        Self {
            transport: Arc::new(UreqPreTokenWebhookTransport),
        }
    }

    pub fn with_transport(transport: Arc<dyn PreTokenWebhookTransport>) -> Self {
        Self { transport }
    }

    pub fn call(
        &self,
        url: &str,
        timeout_ms: u64,
        hmac_secret: Option<&str>,
        request: &PreTokenWebhookRequest,
    ) -> Result<BTreeMap<String, serde_json::Value>, PreTokenWebhookError> {
        let body = serde_json::to_vec(request).map_err(|e| PreTokenWebhookError::ParseError {
            reason: format!("failed to serialize request: {e}"),
        })?;

        let hmac_sig: Option<String> = hmac_secret.map(|secret| {
            use hmac::{Hmac, Mac};
            use sha2::Sha256;
            type HmacSha256 = Hmac<Sha256>;
            #[allow(clippy::expect_used)]
            let mut mac =
                HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC key must be non-empty");
            mac.update(&body);
            format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
        });

        let resp = self
            .transport
            .fire(url, timeout_ms, &body, hmac_sig.as_deref())?;

        let safe_claims: BTreeMap<String, serde_json::Value> = resp
            .extra_claims
            .into_iter()
            .filter(|(key, _)| {
                let reserved = RESERVED_CLAIM_KEYS.contains(&key.as_str());
                if reserved {
                    warn!(
                        claim_key = %key,
                        "pre-token webhook attempted to override reserved JWT claim; dropping"
                    );
                }
                !reserved
            })
            .collect();

        Ok(safe_claims)
    }
}

pub fn merge_extra_claims(
    mut base: BTreeMap<String, serde_json::Value>,
    extra: BTreeMap<String, serde_json::Value>,
) -> BTreeMap<String, serde_json::Value> {
    for (key, value) in extra {
        if !RESERVED_CLAIM_KEYS.contains(&key.as_str()) {
            base.insert(key, value);
        }
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_extra_claims_adds_non_reserved() {
        let base = BTreeMap::new();
        let mut extra = BTreeMap::new();
        extra.insert("tenant_id".to_string(), serde_json::json!("acme"));
        extra.insert("tier".to_string(), serde_json::json!("pro"));

        let merged = merge_extra_claims(base, extra);
        assert_eq!(merged["tenant_id"], serde_json::json!("acme"));
        assert_eq!(merged["tier"], serde_json::json!("pro"));
    }

    #[test]
    fn merge_extra_claims_drops_reserved_sub() {
        let base = BTreeMap::new();
        let mut extra = BTreeMap::new();
        extra.insert("sub".to_string(), serde_json::json!("evil"));
        extra.insert("legitimate".to_string(), serde_json::json!(true));

        let merged = merge_extra_claims(base, extra);
        assert!(!merged.contains_key("sub"), "sub must not be overridable");
        assert_eq!(merged["legitimate"], serde_json::json!(true));
    }

    #[test]
    fn merge_extra_claims_drops_all_reserved_keys() {
        let base = BTreeMap::new();
        let mut extra = BTreeMap::new();
        for key in RESERVED_CLAIM_KEYS {
            extra.insert((*key).to_string(), serde_json::json!("injected"));
        }
        extra.insert("custom_ok".to_string(), serde_json::json!(42));

        let merged = merge_extra_claims(base, extra);
        for key in RESERVED_CLAIM_KEYS {
            assert!(
                !merged.contains_key(*key),
                "reserved key '{key}' should have been dropped"
            );
        }
        assert_eq!(merged["custom_ok"], serde_json::json!(42));
    }

    #[test]
    fn merge_extra_claims_does_not_overwrite_existing_base_claims() {
        let mut base = BTreeMap::new();
        base.insert("existing".to_string(), serde_json::json!("original"));
        let mut extra = BTreeMap::new();
        extra.insert("existing".to_string(), serde_json::json!("overwrite"));
        extra.insert("new".to_string(), serde_json::json!("value"));

        let merged = merge_extra_claims(base, extra);
        assert_eq!(merged["existing"], serde_json::json!("overwrite"));
        assert_eq!(merged["new"], serde_json::json!("value"));
    }
}
