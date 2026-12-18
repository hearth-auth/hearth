pub struct StorageDurabilityHandle(pub(crate) StorageDurabilityHandleKind);

impl StorageDurabilityHandle {
    pub(crate) fn leads_commit(&self) -> bool {
        matches!(&self.0, StorageDurabilityHandleKind::Pending(pending) if pending.am_leader)
    }
}

pub(crate) enum StorageDurabilityHandleKind {
    Immediate,
    Pending(crate::storage::engine::PendingBatchHandle),
}
