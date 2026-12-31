use std::borrow::Cow;
use std::ops::ControlFlow;
use std::sync::Arc;

use crate::core::{ImportOutcome, OrganizationId, RealmId, UserId};
use crate::storage::write_pipeline::WritePipeline;
use crate::storage::{EntryVisitor, Precondition, ScanEntry, StorageEngine, StorageError};

use super::error::RbacError;
use super::keys;
use super::resolution_cache::ShardedResolutionCache;
use super::types::ResolvedPermissions;

pub(super) type Rows = Vec<(Vec<u8>, Vec<u8>)>;

pub(super) type StagedRows = (Rows, ImportOutcome);

fn with_new_rights<'r>(
    puts: &'r [(Vec<u8>, Vec<u8>)],
    conditions: &[Precondition],
) -> Cow<'r, [(Vec<u8>, Vec<u8>)]> {
    if puts.is_empty() || conditions.iter().any(|row| row.key == keys::RIGHTS) {
        return Cow::Borrowed(puts);
    }
    let rights = (keys::RIGHTS.to_vec(), new_mark());
    Cow::Owned([puts, &[rights]].concat())
}

pub(super) fn new_mark() -> Vec<u8> {
    uuid::Uuid::new_v4().as_bytes().to_vec()
}

pub(super) struct RbacStore {
    storage: Arc<dyn StorageEngine>,
    resolutions: ShardedResolutionCache,
}

impl RbacStore {
    pub(super) fn new(storage: Arc<dyn StorageEngine>) -> Self {
        Self {
            storage,
            resolutions: ShardedResolutionCache::new(),
        }
    }

    pub(super) fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.storage.get(realm_id, key)
    }

    pub(super) fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.storage.scan(realm_id, start, end)
    }

    pub(super) fn scan_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        self.storage.scan_keys(realm_id, start, end)
    }

    pub(super) fn visit_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), StorageError> {
        self.storage.visit_keys(realm_id, start, end, visit)
    }

    pub(super) fn visit_entries(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut EntryVisitor<'_>,
    ) -> Result<(), StorageError> {
        self.storage.visit_entries(realm_id, start, end, visit)
    }

    pub(super) fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StorageError> {
        self.put_batch(realm_id, &[(key.to_vec(), value.to_vec())])
    }

    pub(super) fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.write_then_invalidate(realm_id, || {
            let entries = with_new_rights(entries, &[]);
            self.storage.put_batch(realm_id, &entries)
        })
    }

    pub(super) fn create_named(
        &self,
        realm_id: &RealmId,
        (row_key, row): (Vec<u8>, Vec<u8>),
        (name_key, id): (Vec<u8>, Vec<u8>),
    ) -> Result<bool, StorageError> {
        let unused = [Precondition::absent(name_key.clone())];
        let rows = [(row_key, row), (name_key, id)];
        self.write_batch_if(realm_id, &unused, &rows, &[])
    }

    pub(super) fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.write_then_invalidate(realm_id, || {
            let puts = with_new_rights(puts, &[]);
            self.storage.write_batch(realm_id, &puts, deletes)
        })
    }

    pub(super) fn write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<bool, StorageError> {
        self.write_then_invalidate(realm_id, || {
            let puts = with_new_rights(puts, conditions);
            self.storage
                .write_batch_if(realm_id, conditions, &puts, deletes)
        })
    }

    pub(super) fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.write_then_invalidate(realm_id, || self.storage.delete(realm_id, key))
    }

    pub(super) fn import_staged<T>(
        &self,
        realm_id: &RealmId,
        records: &[T],
        stage: impl Fn(&T) -> Result<Option<StagedRows>, RbacError>,
    ) -> Vec<Result<ImportOutcome, RbacError>> {
        let mut pipeline = WritePipeline::new(&*self.storage, realm_id, RbacError::from);
        for record in records {
            match stage(record) {
                Ok(None) => pipeline.push_result(Ok(ImportOutcome::Skipped)),
                Ok(Some((rows, outcome))) => {
                    let rows = with_new_rights(&rows, &[]);
                    self.write_then_invalidate(realm_id, || pipeline.push_rows(&rows, outcome));
                }
                Err(e) => pipeline.push_result(Err(e)),
            }
            if pipeline.is_full() {
                pipeline.settle();
            }
        }
        pipeline.finish()
    }

    fn write_then_invalidate<R>(&self, realm_id: &RealmId, write: impl FnOnce() -> R) -> R {
        let written = write();
        self.resolutions.bump(realm_id);
        written
    }

    pub(super) fn resolve_cached(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
        resolve: impl FnOnce() -> Result<ResolvedPermissions, RbacError>,
    ) -> Result<ResolvedPermissions, RbacError> {
        let key = (realm_id.clone(), user_id.clone(), org_id.cloned());
        if let Some(hit) = self.resolutions.get(&key) {
            return Ok(hit);
        }
        let version_at_read = self.resolutions.generation(realm_id);
        let resolved = resolve()?;
        if self.resolutions.generation(realm_id) == version_at_read {
            self.resolutions.insert(&key, version_at_read, &resolved);
        }
        Ok(resolved)
    }

    pub(super) fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]) {
        if key.starts_with(keys::RBAC_KEY_PREFIX) {
            self.resolutions.bump(realm_id);
        }
    }

    pub(super) fn on_replicated_snapshot(&self) {
        self.resolutions.invalidate_all();
    }
}
