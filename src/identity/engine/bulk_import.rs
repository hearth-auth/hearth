use crate::identity::error::IdentityError;
use crate::identity::types::User;
use crate::storage::write_pipeline::WRITE_PIPELINE_DEPTH;

pub(super) const IMPORT_PIPELINE_DEPTH: usize = 64;

pub(super) const RESTORE_PIPELINE_DEPTH: usize = WRITE_PIPELINE_DEPTH;

pub(super) type ImportRows = Vec<(Vec<u8>, Vec<u8>)>;

pub(super) enum ImportSlot {
    Done(Result<User, IdentityError>),
    Pending(User, crate::audit::AuditPendingWrite),
}

impl ImportSlot {
    pub(super) fn leads_commit(&self) -> bool {
        matches!(self, Self::Pending(_, pending) if pending.handle.leads_commit())
    }
}
