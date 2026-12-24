use std::ops::ControlFlow;

use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::search::{SortDir, UserSortField};
use crate::identity::types::{Realm, RealmStatus};
use crate::identity::{keys, user_index};
use crate::storage::{StorageEngine, StorageError};

pub fn realm_with_unlisted_users(
    store: &dyn StorageEngine,
) -> Result<Option<RealmId>, IdentityError> {
    find(store).map_err(|e| IdentityError::Storage(Box::new(e)))
}

fn find(store: &dyn StorageEngine) -> Result<Option<RealmId>, StorageError> {
    let prefix = keys::realm_id_scan_prefix();
    let end = keys::prefix_end(&prefix);
    let user_records = keys::user_id_scan_prefix();
    let listed = user_index::index_prefix(UserSortField::Created, SortDir::Asc);
    for row in store.scan(&keys::system_realm_id(), &prefix, &end)? {
        let Ok(realm) = serde_json::from_slice::<Realm>(&row.value) else {
            tracing::warn!(
                key = %row.key.escape_ascii(),
                "a realm record cannot be read; the user lists of this realm were not checked"
            );
            continue;
        };
        if realm.status() != RealmStatus::DeletingInProgress
            && count(store, realm.id(), &listed)? < count(store, realm.id(), &user_records)?
        {
            return Ok(Some(realm.id().clone()));
        }
    }
    Ok(None)
}

fn count(store: &dyn StorageEngine, realm: &RealmId, prefix: &[u8]) -> Result<u64, StorageError> {
    let mut rows = 0;
    store.visit_keys(realm, prefix, &keys::prefix_end(prefix), &mut |_| {
        rows += 1;
        ControlFlow::Continue(())
    })?;
    Ok(rows)
}
