use crate::core::RealmId;
use crate::rbac::RbacEngine;

pub trait ReplicationEngine: Send + Sync {
    fn read_view(
        &self,
        _storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
    ) -> Option<std::sync::Arc<dyn RbacEngine>> {
        None
    }

    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]);

    fn on_replicated_snapshot(&self);
}
