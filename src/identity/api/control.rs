use crate::core::RealmId;
use crate::identity::{IdentityEngine, IdentityError};

pub trait EngineControl: Send + Sync {
    fn sweep_expired(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::identity::cleanup::CleanupStats, IdentityError> {
        self.sweep_expired_kinds(realm_id, &[])
    }

    fn sweep_expired_kinds(
        &self,
        realm_id: &RealmId,
        only: &[&'static str],
    ) -> Result<crate::identity::cleanup::CleanupStats, IdentityError>;

    fn merge_search_index(
        &self,
        realm_id: &RealmId,
        max_entries: usize,
    ) -> Result<usize, IdentityError>;

    fn is_storage_healthy(&self) -> bool;

    fn is_write_fenced(&self) -> bool;

    fn is_disk_full(&self) -> bool;

    fn read_snapshot(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn crate::storage::StorageEngine>>, IdentityError>;

    fn read_view(
        &self,
        storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
        rbac: std::sync::Arc<dyn crate::rbac::RbacEngine>,
        audit: std::sync::Arc<dyn crate::audit::AuditEngine>,
    ) -> Result<Option<std::sync::Arc<dyn IdentityEngine>>, IdentityError>;
}
