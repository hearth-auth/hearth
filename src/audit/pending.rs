use super::AuditEvent;
use crate::storage::StorageDurabilityHandle;

pub struct AuditPendingWrite {
    pub event: AuditEvent,
    pub handle: StorageDurabilityHandle,
    pub on_failure: Box<dyn FnOnce() + Send>,
    pub on_success: Box<dyn FnOnce() + Send>,
}
