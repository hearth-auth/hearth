use crate::core::LockUnpoisoned;
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::core::{PagedResult, RealmId, MAX_PAGE_LIMIT};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::User;
use crate::storage::ScanEntry;

use super::EmbeddedIdentityEngine;

const MEMO_MAX_POSITIONS: usize = 4_096;

pub(super) struct PositionMemo {
    // INVARIANT: guard released before each method returns; no .await in scope.
    last_keys: Mutex<HashMap<(RealmId, u64), Vec<u8>>>,
    forgotten: AtomicU64,
}

impl PositionMemo {
    pub(super) fn new() -> Self {
        Self {
            last_keys: Mutex::new(HashMap::new()),
            forgotten: AtomicU64::new(0),
        }
    }

    pub(super) fn forget_realm(&self, realm_id: &RealmId) {
        let mut last_keys = self.last_keys.lock_unpoisoned();
        self.forgotten.fetch_add(1, Ordering::SeqCst);
        last_keys.retain(|(realm, _), _| realm != realm_id);
    }

    pub(super) fn forget_all(&self) {
        let mut last_keys = self.last_keys.lock_unpoisoned();
        self.forgotten.fetch_add(1, Ordering::SeqCst);
        last_keys.clear();
    }

    fn get(&self, realm_id: &RealmId, position: u64) -> Option<Vec<u8>> {
        self.last_keys
            .lock_unpoisoned()
            .get(&(realm_id.clone(), position))
            .cloned()
    }

    fn remember(&self, realm_id: &RealmId, position: u64, last_key: Vec<u8>, read_at: u64) {
        let mut last_keys = self.last_keys.lock_unpoisoned();
        if self.forgotten.load(Ordering::SeqCst) != read_at {
            return;
        }
        let key = (realm_id.clone(), position);
        if last_keys.len() >= MEMO_MAX_POSITIONS && !last_keys.contains_key(&key) {
            last_keys.clear();
        }
        last_keys.insert(key, last_key);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.last_keys.lock_unpoisoned().len()
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn user_position_page(
        &self,
        realm_id: &RealmId,
        position: u64,
        limit: u32,
    ) -> Result<PagedResult<User>, IdentityError> {
        let read_at = self.scim_page_memo.forgotten.load(Ordering::SeqCst);
        let prefix = keys::user_id_scan_prefix();
        let total = self
            .storage
            .count_prefix(realm_id, &prefix, 0)
            .map_err(Self::storage_err)?;
        let limit = limit.min(MAX_PAGE_LIMIT);
        if limit == 0 {
            return Ok(PagedResult::new(Vec::new(), total, position, 0));
        }

        let entries = if let Some(last_key) = self.scim_page_memo.get(realm_id, position) {
            self.user_entries_after(realm_id, &prefix, &last_key, limit)?
        } else {
            let walk_cap = position.saturating_add(u64::from(limit));
            self.storage
                .scan_prefix_paged(realm_id, &prefix, position, limit, walk_cap)
                .map_err(Self::storage_err)?
                .0
        };
        if let Some(last) = entries.last() {
            let end = position.saturating_add(entries.len() as u64);
            self.scim_page_memo
                .remember(realm_id, end, last.key.clone(), read_at);
        }

        let items = entries
            .iter()
            .map(|entry| Self::deserialize_user(&entry.value))
            .collect::<Result<Vec<User>, IdentityError>>()?;
        Ok(PagedResult::new(items, total, position, limit))
    }

    fn user_entries_after(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        after: &[u8],
        limit: u32,
    ) -> Result<Vec<ScanEntry>, IdentityError> {
        let end = keys::prefix_end(prefix);
        let mut start = after.to_vec();
        start.push(0);

        let mut first: Option<Vec<u8>> = None;
        let mut window_end: Option<Vec<u8>> = None;
        let mut seen: u32 = 0;
        self.storage
            .visit_keys(realm_id, &start, &end, &mut |key| {
                if seen == limit {
                    window_end = Some(key.to_vec());
                    return ControlFlow::Break(());
                }
                if seen == 0 {
                    first = Some(key.to_vec());
                }
                seen += 1;
                ControlFlow::Continue(())
            })
            .map_err(Self::storage_err)?;

        let Some(first) = first else {
            return Ok(Vec::new());
        };
        let window_end = window_end.unwrap_or(end);
        let mut window = self
            .storage
            .scan(realm_id, &first, &window_end)
            .map_err(Self::storage_err)?;
        window.truncate(limit as usize);
        Ok(window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_memo_is_emptied_before_a_new_position() {
        let memo = PositionMemo::new();
        let realm = RealmId::new(uuid::Uuid::new_v4());
        for position in 0..MEMO_MAX_POSITIONS as u64 {
            memo.remember(&realm, position, vec![1], 0);
        }
        assert_eq!(memo.len(), MEMO_MAX_POSITIONS);

        memo.remember(&realm, 0, vec![2], 0);
        assert_eq!(memo.len(), MEMO_MAX_POSITIONS, "an update keeps the memo");
        assert_eq!(memo.get(&realm, 0), Some(vec![2]));

        memo.remember(&realm, MEMO_MAX_POSITIONS as u64, vec![3], 0);
        assert_eq!(memo.len(), 1, "a new position in a full memo empties it");
        assert_eq!(memo.get(&realm, MEMO_MAX_POSITIONS as u64), Some(vec![3]));
        assert_eq!(memo.get(&realm, 0), None);
    }

    #[test]
    fn the_memo_keeps_realms_apart() {
        let memo = PositionMemo::new();
        let a = RealmId::new(uuid::Uuid::new_v4());
        let b = RealmId::new(uuid::Uuid::new_v4());
        memo.remember(&a, 5, vec![1], 0);
        assert_eq!(memo.get(&a, 5), Some(vec![1]));
        assert_eq!(memo.get(&b, 5), None);
    }

    #[test]
    fn a_page_read_before_a_new_user_arrived_is_not_remembered() {
        let memo = PositionMemo::new();
        let (a, b) = (RealmId::generate(), RealmId::generate());
        memo.remember(&a, 5, vec![1], 0);
        memo.remember(&b, 5, vec![2], 0);
        memo.forget_realm(&a);
        assert_eq!(memo.get(&a, 5), None);
        assert_eq!(memo.get(&b, 5), Some(vec![2]));
        memo.remember(&a, 5, vec![1], 0);
        assert_eq!(memo.get(&a, 5), None);
        memo.remember(&a, 5, vec![3], 1);
        assert_eq!(memo.get(&a, 5), Some(vec![3]));
    }
}
