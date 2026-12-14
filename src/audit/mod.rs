pub mod context;
mod engine;
pub mod error;
pub(crate) mod keys;
pub mod off_thread;
pub(crate) mod record;
mod types;

pub use context::{Actor, AuditContext, AuditMetadata};
pub use engine::{first_broken_link, ChainVerifier, EmbeddedAuditEngine};
pub use error::AuditError;
pub use types::{
    AuditAction, AuditEvent, AuditFailurePolicy, AuditQuery, AuditRetentionConfig, CreateAuditEvent,
};

use crate::core::{RealmId, Timestamp};
use crate::storage::{StorageDurabilityHandle, StorageError};

pub struct AuditPendingWrite {
    pub event: AuditEvent,
    pub handle: StorageDurabilityHandle,
    pub on_failure: Box<dyn FnOnce() + Send>,
    pub on_success: Box<dyn FnOnce() + Send>,
}

pub type AuditEnqueueFn<'a> =
    Box<dyn FnOnce(&[(Vec<u8>, Vec<u8>)]) -> Result<StorageDurabilityHandle, StorageError> + 'a>;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct AuditChainMaterial {
    pub chain_key_b64: String,
    pub anchor: String,
}

impl std::fmt::Debug for AuditChainMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditChainMaterial")
            .field("chain_key_b64", &"[REDACTED]")
            .field("anchor", &self.anchor)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditImportOutcome {
    pub imported: u64,
    pub duplicates: u64,
    pub restamped: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditImportPlan {
    last: Option<Timestamp>,
    newest: Option<Timestamp>,
    descending: bool,
}

impl AuditImportPlan {
    pub fn of(events: &[AuditEvent]) -> Self {
        let mut plan = Self::default();
        for event in events {
            plan.observe(event);
        }
        plan
    }

    pub fn observe(&mut self, event: &AuditEvent) {
        if self.last.is_some_and(|last| event.timestamp < last) {
            self.descending = true;
        }
        self.last = Some(event.timestamp);
        self.newest = self.newest.max(Some(event.timestamp));
    }

    pub fn ascending(&self) -> bool {
        !self.descending
    }

    pub fn newest(&self) -> Option<Timestamp> {
        self.newest
    }
}

pub trait AuditEngine: Send + Sync {
    fn read_view(
        &self,
        _storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
    ) -> Option<std::sync::Arc<dyn AuditEngine>> {
        None
    }
    fn append(&self, event: &CreateAuditEvent) -> Result<AuditEvent, AuditError>;

    fn import_events(
        &self,
        realm_id: &RealmId,
        events: &[AuditEvent],
    ) -> Result<AuditImportOutcome, AuditError> {
        self.import_event_stream(
            realm_id,
            &AuditImportPlan::of(events),
            &mut events.iter().cloned(),
        )
    }

    fn import_event_stream(
        &self,
        realm_id: &RealmId,
        plan: &AuditImportPlan,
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
        enqueue_fn: AuditEnqueueFn<'_>,
    ) -> Result<AuditPendingWrite, AuditError> {
        let _ = (request, enqueue_fn);
        Err(AuditError::MergedAppendNotSupported)
    }
}
