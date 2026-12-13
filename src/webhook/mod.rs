pub mod dispatcher;
mod engine;
mod error;
mod keys;
pub mod off_thread;
pub(crate) mod ssrf;
mod types;

pub use engine::EmbeddedWebhookEngine;
pub use error::WebhookError;
pub use types::{
    CreateWebhookRequest, DeliveryQuery, DeliveryStatus, UpdateWebhookRequest, WebhookDelivery,
    WebhookQuery, WebhookSubscription, MAX_DELIVERY_ATTEMPTS, MIN_SECRET_LEN,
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

    fn record_delivery(&self, delivery: &WebhookDelivery) -> Result<(), WebhookError>;

    fn list_deliveries(&self, query: &DeliveryQuery) -> Result<Vec<WebhookDelivery>, WebhookError>;
}

pub struct NotifyingAuditEngine {
    inner: std::sync::Arc<dyn crate::audit::AuditEngine>,
    sender: dispatcher::AuditEventSender,
}

impl NotifyingAuditEngine {
    pub fn new(
        inner: std::sync::Arc<dyn crate::audit::AuditEngine>,
        sender: dispatcher::AuditEventSender,
    ) -> Self {
        Self { inner, sender }
    }
}

impl crate::audit::AuditEngine for NotifyingAuditEngine {
    fn recent(
        &self,
        query: &crate::audit::AuditQuery,
    ) -> Result<Vec<crate::audit::AuditEvent>, crate::audit::AuditError> {
        self.inner.recent(query)
    }

    fn read_view(
        &self,
        storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
    ) -> Option<std::sync::Arc<dyn crate::audit::AuditEngine>> {
        self.inner.read_view(storage)
    }

    fn append(
        &self,
        event: &crate::audit::CreateAuditEvent,
    ) -> Result<crate::audit::AuditEvent, crate::audit::AuditError> {
        let result = self.inner.append(event)?;
        if let Err(e) = self.sender.send(result.clone()) {
            tracing::debug!("webhook broadcast send failed (no receivers?): {e}");
        }
        Ok(result)
    }

    fn export_chain_material(
        &self,
        realm_id: &crate::core::RealmId,
    ) -> Result<Option<crate::audit::AuditChainMaterial>, crate::audit::AuditError> {
        self.inner.export_chain_material(realm_id)
    }

    fn on_replicated_row(&self, realm_id: &crate::core::RealmId, key: &[u8]) {
        self.inner.on_replicated_row(realm_id, key);
    }

    fn on_replicated_snapshot(&self) {
        self.inner.on_replicated_snapshot();
    }

    fn forget_realm(&self, realm_id: &RealmId) {
        self.inner.forget_realm(realm_id);
    }

    fn import_event_stream(
        &self,
        realm_id: &crate::core::RealmId,
        plan: &crate::audit::AuditImportPlan,
        events: &mut dyn Iterator<Item = crate::audit::AuditEvent>,
    ) -> Result<crate::audit::AuditImportOutcome, crate::audit::AuditError> {
        self.inner.import_event_stream(realm_id, plan, events)
    }

    fn query(
        &self,
        query: &crate::audit::AuditQuery,
    ) -> Result<Vec<crate::audit::AuditEvent>, crate::audit::AuditError> {
        self.inner.query(query)
    }

    fn verify_integrity(
        &self,
        realm_id: &RealmId,
        start: Option<crate::core::Timestamp>,
        end: Option<crate::core::Timestamp>,
    ) -> Result<bool, crate::audit::AuditError> {
        self.inner.verify_integrity(realm_id, start, end)
    }

    fn get_retention_config(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::audit::AuditRetentionConfig, crate::audit::AuditError> {
        self.inner.get_retention_config(realm_id)
    }

    fn set_retention_config(
        &self,
        realm_id: &RealmId,
        config: &crate::audit::AuditRetentionConfig,
    ) -> Result<(), crate::audit::AuditError> {
        self.inner.set_retention_config(realm_id, config)
    }

    fn prune_before(
        &self,
        realm_id: &RealmId,
        cutoff: crate::core::Timestamp,
    ) -> Result<u64, crate::audit::AuditError> {
        self.inner.prune_before(realm_id, cutoff)
    }

    fn count_events(&self, realm_id: &RealmId) -> Result<u64, crate::audit::AuditError> {
        self.inner.count_events(realm_id)
    }

    fn prune_oldest(&self, realm_id: &RealmId, n: u64) -> Result<u64, crate::audit::AuditError> {
        self.inner.prune_oldest(realm_id, n)
    }

    fn with_pending_append(
        &self,
        request: &crate::audit::CreateAuditEvent,
        enqueue_fn: crate::audit::AuditEnqueueFn<'_>,
    ) -> Result<crate::audit::AuditPendingWrite, crate::audit::AuditError> {
        let mut pending = self.inner.with_pending_append(request, enqueue_fn)?;
        let event_for_broadcast = pending.event.clone();
        let sender = self.sender.clone();
        let inner_on_success = pending.on_success;
        pending.on_success = Box::new(move || {
            inner_on_success();
            if let Err(e) = sender.send(event_for_broadcast) {
                tracing::debug!("webhook broadcast send failed (no receivers?): {e}");
            }
        });
        Ok(pending)
    }
}
