pub mod dispatcher;
mod engine;
mod error;
pub(crate) mod keys;
mod notifying_audit;
pub mod off_thread;
pub mod outbound;
mod outbound_policy;
pub(crate) mod ssrf;
mod types;

pub use engine::EmbeddedWebhookEngine;
pub use error::WebhookError;
pub(crate) use keys::{delivery_time_micros, dlv_scan_prefix};
pub use notifying_audit::NotifyingAuditEngine;
pub use outbound_policy::OutboundPolicy;
pub use types::{
    CreateWebhookRequest, DeliveryQuery, DeliveryStatus, PendingDeliveries, PendingDelivery,
    UpdateWebhookRequest, WebhookDelivery, WebhookQuery, WebhookSubscription,
    MAX_DELIVERY_ATTEMPTS, MIN_SECRET_LEN,
};

use crate::core::ImportOutcome;
use crate::core::RealmId;
use crate::core::WebhookId;

pub trait WebhookEngine: Send + Sync {
    fn read_view(
        &self,
        _storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
    ) -> Option<std::sync::Arc<dyn WebhookEngine>> {
        None
    }
    fn create(&self, req: &CreateWebhookRequest) -> Result<WebhookSubscription, WebhookError>;

    fn get(&self, realm_id: &RealmId, id: &WebhookId) -> Result<WebhookSubscription, WebhookError>;

    fn update(
        &self,
        realm_id: &RealmId,
        id: &WebhookId,
        req: &UpdateWebhookRequest,
    ) -> Result<WebhookSubscription, WebhookError>;

    fn delete(&self, realm_id: &RealmId, id: &WebhookId) -> Result<(), WebhookError>;

    fn list(&self, query: &WebhookQuery) -> Result<Vec<WebhookSubscription>, WebhookError>;

    fn import(
        &self,
        realm_id: &RealmId,
        sub: &WebhookSubscription,
        overwrite: bool,
    ) -> Result<ImportOutcome, WebhookError>;

    fn save_pending(&self, pending: &PendingDelivery) -> Result<(), WebhookError>;

    fn drop_pending(&self, pending: &PendingDelivery) -> Result<(), WebhookError>;

    fn list_pending(&self) -> Result<PendingDeliveries, WebhookError>;

    fn claim_pending(
        &self,
        seen: &PendingDelivery,
        claimed: &PendingDelivery,
    ) -> Result<bool, WebhookError>;

    fn record_attempt(
        &self,
        delivery: &WebhookDelivery,
        stored: Option<&PendingDelivery>,
        next: &PendingDelivery,
    ) -> Result<bool, WebhookError>;

    fn list_deliveries(&self, query: &DeliveryQuery) -> Result<Vec<WebhookDelivery>, WebhookError>;
}
