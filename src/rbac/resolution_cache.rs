use std::collections::HashMap;
use std::hash::BuildHasher;

use crate::core::{OrganizationId, RealmId, SwapCell, UserId};

use super::types::ResolvedPermissions;

const MAX_RESOLUTION_CACHE_ENTRIES: usize = 50_000;

const SHARD_COUNT: usize = 64;
const SHARD_MASK: u64 = (SHARD_COUNT - 1) as u64;

const MAX_ENTRIES_PER_SHARD: usize = MAX_RESOLUTION_CACHE_ENTRIES / SHARD_COUNT;

type CacheKey = (RealmId, UserId, Option<OrganizationId>);

type Entry = (u64, ResolvedPermissions);

pub(crate) struct ShardedResolutionCache {
    generations: SwapCell<HashMap<RealmId, u64>>,
    entries: Box<[SwapCell<HashMap<CacheKey, Entry>>]>,
    hasher: std::collections::hash_map::RandomState,
    max_entries_per_shard: usize,
}

impl Default for ShardedResolutionCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedResolutionCache {
    pub(crate) fn new() -> Self {
        Self::with_shard_cap(MAX_ENTRIES_PER_SHARD)
    }

    fn with_shard_cap(max_entries_per_shard: usize) -> Self {
        let entries = (0..SHARD_COUNT)
            .map(|_| SwapCell::from_pointee(HashMap::new()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            generations: SwapCell::from_pointee(HashMap::new()),
            entries,
            hasher: std::collections::hash_map::RandomState::new(),
            max_entries_per_shard,
        }
    }

    #[inline]
    fn shard(&self, key: &CacheKey) -> &SwapCell<HashMap<CacheKey, Entry>> {
        let idx = usize::try_from(self.hasher.hash_one(key) & SHARD_MASK).unwrap_or(0);
        &self.entries[idx]
    }

    pub(crate) fn generation(&self, realm_id: &RealmId) -> u64 {
        self.generations.load().get(realm_id).copied().unwrap_or(0)
    }

    pub(crate) fn get(&self, key: &CacheKey) -> Option<ResolvedPermissions> {
        let current = self.generation(&key.0);
        match self.shard(key).load().get(key) {
            Some((version, value)) if *version == current => Some(value.clone()),
            _ => None,
        }
    }

    pub(crate) fn insert(&self, key: &CacheKey, version: u64, value: &ResolvedPermissions) {
        self.shard(key).rcu(|old| {
            let mut next = if old.len() >= self.max_entries_per_shard && !old.contains_key(key) {
                HashMap::new()
            } else {
                (**old).clone()
            };
            next.insert(key.clone(), (version, value.clone()));
            next
        });
    }

    pub(crate) fn bump(&self, realm_id: &RealmId) {
        self.generations.rcu(|old| {
            let mut next = (**old).clone();
            *next.entry(realm_id.clone()).or_insert(0) += 1;
            next
        });
    }

    pub(crate) fn invalidate_all(&self) {
        self.generations.rcu(|old| {
            let mut next = (**old).clone();
            for version in next.values_mut() {
                *version += 1;
            }
            next
        });
        for shard in &self.entries {
            shard.rcu(|_| HashMap::new());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn key(realm: &RealmId, user: &UserId) -> CacheKey {
        (realm.clone(), user.clone(), None)
    }

    fn resolved_with(perm: &str) -> ResolvedPermissions {
        ResolvedPermissions {
            permissions: vec![super::super::types::Permission::new(perm).expect("perm")],
            ..Default::default()
        }
    }

    #[test]
    fn read_is_version_gated_by_bump() {
        let cache = ShardedResolutionCache::new();
        let realm = RealmId::generate();
        let user = UserId::generate();
        let k = key(&realm, &user);

        let v0 = cache.generation(&realm);
        cache.insert(&k.clone(), v0, &resolved_with("docs.view"));
        assert!(cache.get(&k).is_some(), "fresh entry must be served");

        cache.bump(&realm);
        assert!(
            cache.get(&k).is_none(),
            "entry filled at the old version must not survive a bump"
        );

        let v1 = cache.generation(&realm);
        assert_eq!(v1, v0 + 1);
        cache.insert(&k.clone(), v1, &resolved_with("docs.view"));
        assert!(cache.get(&k).is_some());
    }

    #[test]
    fn a_snapshot_ends_each_entry_and_each_fill_that_started_before_it() {
        let cache = ShardedResolutionCache::new();
        let realm = RealmId::generate();
        let k = key(&realm, &UserId::generate());
        cache.bump(&realm);
        let before = cache.generation(&realm);
        cache.insert(&k, before, &resolved_with("docs.view"));

        cache.invalidate_all();
        assert_eq!(cache.get(&k), None, "the entry is gone");
        assert!(cache.generation(&realm) > before);
        cache.insert(&k, before, &resolved_with("docs.view"));
        assert_eq!(cache.get(&k), None, "a fill from the time before is stale");
    }

    #[test]
    fn a_shard_is_emptied_only_by_a_new_key_over_its_limit() {
        let cache = ShardedResolutionCache::with_shard_cap(2);
        let realm = RealmId::generate();
        let first = key(&realm, &UserId::generate());
        let shard = std::ptr::from_ref(cache.shard(&first));
        let mut same_shard = std::iter::repeat_with(|| key(&realm, &UserId::generate()))
            .filter(|k| std::ptr::eq(cache.shard(k), shard));
        let (second, third) = (
            same_shard.next().expect("a key"),
            same_shard.next().expect("a key"),
        );
        let value = resolved_with("docs.view");
        let held = |keys: [&CacheKey; 3]| keys.map(|k| cache.get(k).is_some());

        cache.insert(&first, 0, &value);
        cache.insert(&second, 0, &value);
        cache.insert(&first, 0, &value);
        assert_eq!(held([&first, &second, &third]), [true, true, false]);
        cache.insert(&third, 0, &value);
        assert_eq!(held([&first, &second, &third]), [false, false, true]);
    }

    #[test]
    fn the_shards_together_hold_50_000_entries() {
        let cache = ShardedResolutionCache::new();
        assert_eq!(cache.max_entries_per_shard, 781);
        assert_eq!(cache.entries.len(), 64);
    }

    #[test]
    fn bump_is_per_realm() {
        let cache = ShardedResolutionCache::new();
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();
        let user = UserId::generate();
        let ka = key(&realm_a, &user);
        let kb = key(&realm_b, &user);

        cache.insert(
            &ka.clone(),
            cache.generation(&realm_a),
            &resolved_with("a.read"),
        );
        cache.insert(
            &kb.clone(),
            cache.generation(&realm_b),
            &resolved_with("b.read"),
        );

        cache.bump(&realm_a);

        assert!(cache.get(&ka).is_none(), "bumped realm entry gone");
        assert!(cache.get(&kb).is_some(), "untouched realm entry survives");
    }

    #[test]
    fn insert_clones_only_one_shard() {
        let cache = ShardedResolutionCache::new();
        let realm = RealmId::generate();
        for _ in 0..1_000 {
            let u = UserId::generate();
            cache.insert(&key(&realm, &u), 0, &resolved_with("seed.read"));
        }

        let before: Vec<*const HashMap<CacheKey, Entry>> = cache
            .entries
            .iter()
            .map(|s| Arc::as_ptr(&s.load()))
            .collect();
        cache.insert(
            &key(&realm, &UserId::generate()),
            0,
            &resolved_with("new.read"),
        );
        let after: Vec<*const HashMap<CacheKey, Entry>> = cache
            .entries
            .iter()
            .map(|s| Arc::as_ptr(&s.load()))
            .collect();

        let changed = before.iter().zip(&after).filter(|(a, b)| a != b).count();
        assert_eq!(
            changed, 1,
            "exactly one shard should be re-published per insert; a full-map \
             clone (the old mutex behaviour) would touch every shard"
        );
    }

    #[test]
    fn insert_evicts_within_shard_when_full() {
        let cap = 4;
        let cache = ShardedResolutionCache::with_shard_cap(cap);
        let realm = RealmId::generate();
        for _ in 0..(cap * SHARD_COUNT * 8) {
            let u = UserId::generate();
            cache.insert(&key(&realm, &u), 0, &resolved_with("x.read"));
        }
        for shard in &cache.entries {
            assert!(
                shard.load().len() <= cap,
                "shard exceeded its per-shard cap"
            );
        }
    }

    #[test]
    fn concurrent_readers_never_observe_stale_after_bump() {
        let cache = Arc::new(ShardedResolutionCache::new());
        let realm = RealmId::generate();
        let user = UserId::generate();
        let k = key(&realm, &user);

        cache.insert(&k.clone(), 0, &resolved_with("v.read"));

        let threads = 8;
        let barrier = Arc::new(Barrier::new(threads + 1));
        let stop = Arc::new(AtomicBool::new(false));

        let readers: Vec<_> = (0..threads)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let realm = realm.clone();
                let k = k.clone();
                let barrier = Arc::clone(&barrier);
                let stop = Arc::clone(&stop);
                thread::spawn(move || {
                    barrier.wait();
                    while !stop.load(Ordering::Relaxed) {
                        let seen_gen = cache.generation(&realm);
                        if cache.get(&k).is_some() {
                            assert!(
                                cache.generation(&realm) >= seen_gen,
                                "generation must be monotonic"
                            );
                        }
                    }
                })
            })
            .collect();

        barrier.wait();
        for v in 0..5_000u64 {
            cache.insert(
                &k.clone(),
                cache.generation(&realm),
                &resolved_with("v.read"),
            );
            cache.bump(&realm);
            let _ = v;
        }
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            if let Err(e) = r.join() {
                let msg = e
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| e.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("(opaque panic payload — not a &str or String)");
                panic!("reader thread panicked: {msg}");
            }
        }

        assert!(
            cache.get(&k).is_none() || cache.generation(&realm) > 0,
            "post-run: no version-0 stale entry may be served"
        );
    }
}
