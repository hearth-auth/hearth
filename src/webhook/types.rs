use crate::audit::{AuditAction, AuditEvent};
use crate::core::{AuditEventId, RealmId, Timestamp, WebhookDeliveryId, WebhookId};
use serde::{Deserialize, Serialize};

pub const MIN_SECRET_LEN: usize = 16;

pub const MAX_DELIVERY_ATTEMPTS: u32 = 5;

pub const BACKOFF_SECONDS: [u64; 5] = [0, 5, 25, 125, 625];

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSubscription {
    pub id: WebhookId,
    pub realm_id: RealmId,
    pub url: String,
    pub secret: String,
    pub enabled: bool,
    pub event_filters: Vec<AuditAction>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl std::fmt::Debug for WebhookSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookSubscription")
            .field("id", &self.id)
            .field("realm_id", &self.realm_id)
            .field("url", &self.url)
            .field("secret", &"<redacted>")
            .field("enabled", &self.enabled)
            .field("event_filters", &self.event_filters)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl WebhookSubscription {
    pub fn matches(&self, action: &AuditAction) -> bool {
        self.enabled && (self.event_filters.is_empty() || self.event_filters.contains(action))
    }
}

#[derive(Clone)]
pub struct CreateWebhookRequest {
    pub realm_id: RealmId,
    pub url: String,
    pub secret: String,
    pub enabled: bool,
    pub event_filters: Vec<AuditAction>,
}

impl std::fmt::Debug for CreateWebhookRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateWebhookRequest")
            .field("realm_id", &self.realm_id)
            .field("url", &self.url)
            .field("secret", &"<redacted>")
            .field("enabled", &self.enabled)
            .field("event_filters", &self.event_filters)
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct UpdateWebhookRequest {
    pub url: Option<String>,
    pub secret: Option<String>,
    pub enabled: Option<bool>,
    pub event_filters: Option<Vec<AuditAction>>,
}

impl std::fmt::Debug for UpdateWebhookRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateWebhookRequest")
            .field("url", &self.url)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("enabled", &self.enabled)
            .field("event_filters", &self.event_filters)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    Success,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDelivery {
    pub id: WebhookDeliveryId,
    pub webhook_id: WebhookId,
    pub realm_id: RealmId,
    pub event_id: AuditEventId,
    pub attempt: u32,
    pub status: DeliveryStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub attempted_at: Timestamp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingDelivery {
    pub webhook_id: WebhookId,
    pub event: AuditEvent,
    pub next_attempt: u32,
    pub due_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct WebhookQuery {
    pub realm_id: RealmId,
    pub enabled_only: bool,
}

#[derive(Clone, Debug)]
pub struct DeliveryQuery {
    pub realm_id: RealmId,
    pub webhook_id: Option<WebhookId>,
    pub limit: Option<usize>,
}
