use super::AuditEvent;
use crate::storage::{StorageDurabilityHandle, StorageError};

pub struct AuditPendingWrite {
    pub event: AuditEvent,
    pub handle: StorageDurabilityHandle,
    pub on_failure: Box<dyn FnOnce() + Send>,
    pub on_success: Box<dyn FnOnce() + Send>,
}

pub type AuditEnqueueFn<'a> =
    Box<dyn FnOnce(&[(Vec<u8>, Vec<u8>)]) -> Result<StorageDurabilityHandle, StorageError> + 'a>;
