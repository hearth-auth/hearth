use std::sync::Arc;

use crate::core::RealmId;
use crate::storage::StorageEngine;

use crate::rbac::prelude::*;

use super::EmbeddedRbacEngine;

impl ReplicationEngine for EmbeddedRbacEngine {
    fn read_view(&self, storage: Arc<dyn StorageEngine>) -> Option<Arc<dyn RbacEngine>> {
        Some(Arc::new(Self::new(storage, Arc::clone(&self.clock))))
    }

    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]) {
        self.store.on_replicated_row(realm_id, key);
    }

    fn on_replicated_snapshot(&self) {
        self.store.on_replicated_snapshot();
    }
}
