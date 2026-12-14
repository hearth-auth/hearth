use std::sync::Arc;

use crate::audit::AuditEngine;
use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::storage::StorageEngine;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn walk_prefix(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        each: &mut crate::storage::EntryVisitor<'_>,
    ) -> Result<(), IdentityError> {
        let end = keys::prefix_end(prefix);
        self.storage
            .visit_entries(realm_id, prefix, &end, each)
            .map_err(Self::storage_err)
    }

    pub fn read_view(
        &self,
        storage: Arc<dyn StorageEngine>,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Self, IdentityError> {
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let signing_key = Arc::new(Self::load_or_persist_global_signing_key(&storage, kek)?);
        let engine = Self::assemble(
            storage,
            Arc::clone(&self.clock),
            self.config.clone(),
            rbac,
            audit,
            self.dummy_hash.clone(),
            signing_key,
        );
        engine.control.reload()?;
        Ok(engine)
    }

    pub(super) fn storage_err(e: crate::storage::StorageError) -> IdentityError {
        IdentityError::Storage(Box::new(e))
    }

    #[inline]
    pub(super) fn require_serving_reads(&self) -> Result<(), IdentityError> {
        self.storage.serves_reads().map_err(Self::storage_err)
    }
}
