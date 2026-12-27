use super::dispatcher;
use crate::core::RealmId;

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

    fn notify(&self, event: &crate::audit::AuditEvent) {
        if let Err(e) = self.sender.send(event.clone()) {
            tracing::debug!("webhook broadcast send failed (no receivers?): {e}");
        }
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
        self.notify(&result);
        Ok(result)
    }

    fn append_after_change(
        &self,
        event: &crate::audit::CreateAuditEvent,
    ) -> Result<crate::audit::Recorded, crate::audit::AuditError> {
        let recorded = self.inner.append_after_change(event)?;
        if let crate::audit::Recorded::Written(written) = &recorded {
            self.notify(written);
        }
        Ok(recorded)
    }

    fn pay_owed(
        &self,
        stopping: &dyn Fn() -> bool,
        paid: &mut dyn FnMut(&crate::audit::AuditEvent),
    ) -> Result<crate::audit::OwedPayment, crate::audit::AuditError> {
        self.inner.pay_owed(stopping, &mut |event| {
            self.notify(event);
            paid(event);
        })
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
        events: &mut dyn Iterator<Item = crate::audit::AuditEvent>,
    ) -> Result<crate::audit::AuditImportOutcome, crate::audit::AuditError> {
        self.inner.import_event_stream(realm_id, events)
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
        rows: crate::storage::RowWrite<'_>,
    ) -> Result<crate::audit::AuditPendingWrite, crate::audit::AuditError> {
        let mut pending = self.inner.with_pending_append(request, rows)?;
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
