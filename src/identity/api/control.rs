use crate::core::RealmId;
use crate::identity::{IdentityEngine, IdentityError};

pub trait EngineControl: Send + Sync {
    fn sweep_expired(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::identity::cleanup::CleanupStats, IdentityError>;

    fn merge_search_index(
        &self,
        realm_id: &RealmId,
        max_entries: usize,
    ) -> Result<usize, IdentityError>;

    fn is_storage_healthy(&self) -> bool {
        true
    }

    fn is_write_fenced(&self) -> bool {
        false
    }

    fn read_snapshot(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn crate::storage::StorageEngine>>, IdentityError> {
        Ok(None)
    }

    fn read_view(
        &self,
        _storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
        _rbac: std::sync::Arc<dyn crate::rbac::RbacEngine>,
        _audit: std::sync::Arc<dyn crate::audit::AuditEngine>,
    ) -> Result<Option<std::sync::Arc<dyn IdentityEngine>>, IdentityError> {
        Ok(None)
    }
}
