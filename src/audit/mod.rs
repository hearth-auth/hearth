mod acting;
mod chain_breaks;
mod chain_material;
pub mod context;
mod engine;
pub mod error;
mod import;
pub(crate) mod keys;
pub mod off_thread;
mod owed;
mod pending;
mod recent;
pub(crate) mod record;
mod types;

pub use acting::acting_as;
pub use chain_breaks::ChainBreaks;
pub use chain_material::AuditChainMaterial;
pub use context::{Actor, AuditContext, AuditMetadata};
pub use engine::{first_broken_link, ChainVerifier, EmbeddedAuditEngine};
pub use error::AuditError;
pub use import::AuditImportOutcome;
pub use owed::{run_owed_audit_payer, OwedPayment, Recorded};
pub use pending::AuditPendingWrite;
pub use recent::recent;
pub(crate) use types::retention_cutoff;
pub use types::{
    AuditAction, AuditEvent, AuditFailurePolicy, AuditQuery, AuditRetentionConfig, CreateAuditEvent,
};

use crate::core::{RealmId, Timestamp};
use crate::storage::RowWrite;

pub trait AuditEngine: Send + Sync {
    fn read_view(
        &self,
        _storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
    ) -> Option<std::sync::Arc<dyn AuditEngine>> {
        None
    }
    fn append(&self, event: &CreateAuditEvent) -> Result<AuditEvent, AuditError>;

    fn append_after_change(&self, event: &CreateAuditEvent) -> Result<Recorded, AuditError> {
        self.append(event).map(Recorded::Written)
    }

    fn pay_owed(
        &self,
        _stopping: &dyn Fn() -> bool,
        _paid: &mut dyn FnMut(&AuditEvent),
    ) -> Result<OwedPayment, AuditError> {
        Ok(OwedPayment::default())
    }

    fn import_events(
        &self,
        realm_id: &RealmId,
        events: &[AuditEvent],
    ) -> Result<AuditImportOutcome, AuditError> {
        self.import_event_stream(realm_id, &mut events.iter().cloned())
    }

    fn import_event_stream(
        &self,
        realm_id: &RealmId,
        events: &mut dyn Iterator<Item = AuditEvent>,
    ) -> Result<AuditImportOutcome, AuditError>;

    fn export_chain_material(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<AuditChainMaterial>, AuditError>;

    fn query(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>, AuditError>;

    fn export_events(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, AuditEvent>,
    ) -> Result<(), AuditError> {
        for event in self.query(&AuditQuery::for_realm(realm_id.clone()))? {
            if visit(event).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn recent(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>, AuditError>;

    fn verify_integrity(
        &self,
        realm_id: &RealmId,
        start: Option<Timestamp>,
        end: Option<Timestamp>,
    ) -> Result<bool, AuditError>;

    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]);

    fn on_replicated_snapshot(&self);

    fn forget_realm(&self, realm_id: &RealmId);

    fn get_retention_config(&self, realm_id: &RealmId) -> Result<AuditRetentionConfig, AuditError>;

    fn set_retention_config(
        &self,
        realm_id: &RealmId,
        config: &AuditRetentionConfig,
    ) -> Result<(), AuditError>;

    fn prune_before(&self, realm_id: &RealmId, cutoff: Timestamp) -> Result<u64, AuditError>;

    fn count_events(&self, realm_id: &RealmId) -> Result<u64, AuditError>;

    fn prune_oldest(&self, realm_id: &RealmId, n: u64) -> Result<u64, AuditError>;

    fn with_pending_append(
        &self,
        request: &CreateAuditEvent,
        rows: RowWrite<'_>,
    ) -> Result<AuditPendingWrite, AuditError> {
        let _ = (request, rows);
        Err(AuditError::MergedAppendNotSupported)
    }
}
