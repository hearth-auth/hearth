use crate::core::LockUnpoisoned;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use hashbrown::{DefaultHashBuilder, HashMap};

use crate::core::{EpochCell, RealmId};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct HotKey {
    realm_id: RealmId,
    key: Arc<[u8]>,
}

impl HotKey {
    fn new(realm_id: RealmId, key: &[u8]) -> Self {
        Self {
            realm_id,
            key: Arc::from(key),
        }
    }

    pub(crate) fn realm_id(&self) -> &RealmId {
        &self.realm_id
    }

    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }
}

pub(crate) struct HotEntry {
    value: Arc<[u8]>,
    reference_bit: AtomicBool,
}

impl HotEntry {
    fn new(value: Arc<[u8]>) -> Self {
        Self {
            value,
            reference_bit: AtomicBool::new(true),
        }
    }
}

impl Clone for HotEntry {
    fn clone(&self) -> Self {
        Self {
            value: Arc::clone(&self.value),
            reference_bit: AtomicBool::new(self.reference_bit.load(Ordering::Relaxed)),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FillGuard {
    shard: usize,
    epoch: u64,
}

pub(crate) const PRODUCTION_PROMOTE_SAMPLE_RATE: u32 = 4;

#[derive(Debug, Clone)]
pub(crate) struct TieredConfig {
    pub hot_tier_capacity: usize,
    #[cfg(test)]
    pub eviction_batch_size: usize,
    pub promote_sample_rate: u32,
    pub per_realm_metrics: bool,
}

impl Default for TieredConfig {
    fn default() -> Self {
        Self {
            hot_tier_capacity: 100_000,
            #[cfg(test)]
            eviction_batch_size: 64,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        }
    }
}

const MAX_SHARDS: usize = 4096;

const MIN_SHARD_CAPACITY: usize = 1024;

fn shard_count_for(capacity: usize) -> usize {
    let n = (capacity / MIN_SHARD_CAPACITY).clamp(1, MAX_SHARDS);
    1 << (usize::BITS - 1 - n.leading_zeros())
}

struct Shard {
    data: EpochCell<HashMap<HotKey, HotEntry>>,
    write_lock: Mutex<ShardGauges>,
    clock_hand: AtomicUsize,
    invalidation_epoch: AtomicU64,
}

#[derive(Default)]
struct ShardGauges {
    entries: usize,
    bytes: usize,
    content_bytes: usize,
}

pub(crate) struct HotTier {
    shards: Box<[Shard]>,
    hash_builder: DefaultHashBuilder,
    capacity: usize,
    shard_capacity: usize,
    #[cfg(test)]
    sweep_cursor: AtomicUsize,
    promote_counter: AtomicU64,
    admitted_promotions: AtomicU64,
    config: TieredConfig,
}

impl HotTier {
    pub(crate) fn new(config: TieredConfig) -> Self {
        let capacity = config.hot_tier_capacity;
        let shard_count = shard_count_for(capacity);
        let hash_builder = DefaultHashBuilder::default();
        let shards = (0..shard_count)
            .map(|_| Shard {
                data: EpochCell::from_pointee(HashMap::with_hasher(hash_builder.clone())),
                write_lock: Mutex::new(ShardGauges::default()),
                clock_hand: AtomicUsize::new(0),
                invalidation_epoch: AtomicU64::new(0),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            hash_builder,
            capacity,
            shard_capacity: capacity.div_ceil(shard_count),
            #[cfg(test)]
            sweep_cursor: AtomicUsize::new(0),
            promote_counter: AtomicU64::new(0),
            admitted_promotions: AtomicU64::new(0),
            config,
        }
    }

    fn hash_key(&self, realm_id: &RealmId, key: &[u8]) -> u64 {
        let mut hasher = self.hash_builder.build_hasher();
        realm_id.hash(&mut hasher);
        key.hash(&mut hasher);
        hasher.finish()
    }

    fn shard_index(&self, hash: u64) -> usize {
        ((hash >> 32) as usize) & (self.shards.len() - 1)
    }

    pub(crate) fn begin_fill(&self, realm_id: &RealmId, key: &[u8]) -> FillGuard {
        let shard = self.shard_index(self.hash_key(realm_id, key));
        FillGuard {
            shard,
            epoch: self.shards[shard].invalidation_epoch.load(Ordering::SeqCst),
        }
    }

    pub(crate) fn get(&self, realm_id: &RealmId, key: &[u8]) -> Option<Arc<[u8]>> {
        let hash = self.hash_key(realm_id, key);
        let snapshot = self.shards[self.shard_index(hash)].data.load();

        snapshot
            .raw_entry()
            .from_hash(hash, |k| k.realm_id() == realm_id && k.key() == key)
            .map(|(_, entry)| {
                entry.reference_bit.store(true, Ordering::Relaxed);
                Arc::clone(&entry.value)
            })
    }

    pub(crate) fn promote(&self, guard: FillGuard, realm_id: &RealmId, key: &[u8], value: &[u8]) {
        let sample_rate = self.config.promote_sample_rate;
        if sample_rate > 1 {
            let n = self.promote_counter.fetch_add(1, Ordering::Relaxed);
            if !n.is_multiple_of(u64::from(sample_rate)) {
                return;
            }
        }

        let shard_idx = self.shard_index(self.hash_key(realm_id, key));
        debug_assert_eq!(
            guard.shard, shard_idx,
            "FillGuard was opened for a different key's shard"
        );
        let shard = &self.shards[shard_idx];
        let composite = HotKey::new(realm_id.clone(), key);

        let mut gauges = shard.write_lock.lock_unpoisoned();

        if shard.invalidation_epoch.load(Ordering::SeqCst) != guard.epoch {
            crate::metrics::metrics()
                .storage_hot_tier_stale_fills_discarded_total
                .inc();
            return;
        }

        self.admitted_promotions.fetch_add(1, Ordering::Relaxed);
        crate::metrics::metrics()
            .storage_hot_tier_promotions_total
            .inc();
        if self.config.per_realm_metrics {
            count_by_realm(
                &crate::metrics::metrics().storage_hot_tier_promotions_by_realm_total,
                realm_id,
            );
        }

        let current = shard.data.load_full();

        if current.contains_key(&composite) {
            let mut new_map = (*current).clone();
            if let Some(old) = new_map.insert(composite, HotEntry::new(Arc::from(value))) {
                gauges.content_bytes = gauges
                    .content_bytes
                    .saturating_sub(arc_bytes(old.value.len()))
                    + arc_bytes(value.len());
            }
            publish(&mut gauges, &new_map);
            shard.data.store(Arc::new(new_map));
            return;
        }

        let mut new_map = (*current).clone();
        if new_map.len() >= self.shard_capacity {
            let freed = evict_locked(shard, &mut new_map, self.config.per_realm_metrics);
            gauges.content_bytes = gauges.content_bytes.saturating_sub(freed);
        }

        gauges.content_bytes += arc_bytes(key.len()) + arc_bytes(value.len());
        new_map.insert(composite, HotEntry::new(Arc::from(value)));
        publish(&mut gauges, &new_map);
        shard.data.store(Arc::new(new_map));
    }

    #[cfg(test)]
    pub(crate) fn panic_under_every_lock(&self) {
        for shard in &self.shards {
            crate::core::panic_under(&shard.write_lock);
        }
    }

    pub(crate) fn invalidate(&self, realm_id: &RealmId, key: &[u8]) {
        let shard = &self.shards[self.shard_index(self.hash_key(realm_id, key))];

        shard.invalidation_epoch.fetch_add(1, Ordering::SeqCst);

        let composite = HotKey::new(realm_id.clone(), key);

        let mut gauges = shard.write_lock.lock_unpoisoned();

        let current = shard.data.load_full();
        if !current.contains_key(&composite) {
            return;
        }

        let mut new_map = (*current).clone();
        if let Some(entry) = new_map.remove(&composite) {
            gauges.content_bytes = gauges
                .content_bytes
                .saturating_sub(entry_bytes(&composite, &entry));
        }
        publish(&mut gauges, &new_map);
        shard.data.store(Arc::new(new_map));
    }

    #[cfg(test)]
    pub(crate) fn clock_sweep_step(&self) -> Option<HotKey> {
        let shard =
            &self.shards[self.sweep_cursor.fetch_add(1, Ordering::Relaxed) % self.shards.len()];

        let mut gauges = shard.write_lock.lock_unpoisoned();

        let current = shard.data.load_full();
        let len = current.len();
        if len == 0 {
            return None;
        }

        let scan_count = self.config.eviction_batch_size.min(len);
        let start = shard.clock_hand.load(Ordering::Relaxed) % len;
        let mut scanned = 0;
        let mut victim = None;
        for (key, entry) in current.iter().cycle().skip(start).take(scan_count) {
            scanned += 1;
            if !entry.reference_bit.load(Ordering::Relaxed) {
                victim = Some(key.clone());
                break;
            }
            entry.reference_bit.store(false, Ordering::Relaxed);
        }
        shard
            .clock_hand
            .store((start + scanned) % len, Ordering::Relaxed);

        let evicted_key = victim?;
        let mut new_map = (*current).clone();
        if let Some(entry) = new_map.remove(&evicted_key) {
            gauges.content_bytes = gauges
                .content_bytes
                .saturating_sub(entry_bytes(&evicted_key, &entry));
        }
        publish(&mut gauges, &new_map);
        shard.data.store(Arc::new(new_map));
        crate::metrics::metrics()
            .storage_hot_tier_evictions_total
            .inc();
        if self.config.per_realm_metrics {
            count_by_realm(
                &crate::metrics::metrics().storage_hot_tier_evictions_by_realm_total,
                evicted_key.realm_id(),
            );
        }
        Some(evicted_key)
    }

    pub(crate) fn len(&self) -> usize {
        self.shards.iter().map(|s| s.data.load().len()).sum()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, realm_id: &RealmId, key: &[u8]) -> bool {
        let hash = self.hash_key(realm_id, key);
        self.shards[self.shard_index(hash)]
            .data
            .load()
            .raw_entry()
            .from_hash(hash, |k| k.realm_id() == realm_id && k.key() == key)
            .is_some()
    }

    #[cfg(test)]
    pub(crate) fn admitted_promotions(&self) -> u64 {
        self.admitted_promotions.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn promote_now(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) {
        self.promote(self.begin_fill(realm_id, key), realm_id, key, value);
    }

    #[cfg(test)]
    pub(crate) fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[cfg(test)]
    pub(crate) fn shard_index_of(&self, realm_id: &RealmId, key: &[u8]) -> usize {
        self.shard_index(self.hash_key(realm_id, key))
    }

    #[cfg(test)]
    pub(crate) fn shard_map_ptr(&self, idx: usize) -> *const () {
        Arc::as_ptr(&self.shards[idx].data.load_full()).cast()
    }

    #[cfg(test)]
    pub(crate) fn key_bytes_ptr(&self, realm_id: &RealmId, key: &[u8]) -> Option<*const u8> {
        let hash = self.hash_key(realm_id, key);
        self.shards[self.shard_index(hash)]
            .data
            .load()
            .raw_entry()
            .from_hash(hash, |k| k.realm_id() == realm_id && k.key() == key)
            .map(|(k, _)| k.key().as_ptr())
    }
}

fn evict_locked(
    shard: &Shard,
    map: &mut HashMap<HotKey, HotEntry>,
    per_realm_metrics: bool,
) -> usize {
    let len = map.len();
    if len == 0 {
        return 0;
    }

    let start = shard.clock_hand.load(Ordering::Relaxed) % len;
    let mut scanned = 0;
    let mut victim = None;
    for (key, entry) in map.iter().cycle().skip(start).take(len * 2) {
        scanned += 1;
        if !entry.reference_bit.load(Ordering::Relaxed) {
            victim = Some(key.clone());
            break;
        }
        entry.reference_bit.store(false, Ordering::Relaxed);
    }
    shard
        .clock_hand
        .store((start + scanned) % len, Ordering::Relaxed);

    let Some(evicted) = victim.or_else(|| map.keys().nth(start).cloned()) else {
        return 0;
    };
    let freed = map
        .remove(&evicted)
        .map_or(0, |entry| entry_bytes(&evicted, &entry));
    crate::metrics::metrics()
        .storage_hot_tier_evictions_total
        .inc();
    if per_realm_metrics {
        count_by_realm(
            &crate::metrics::metrics().storage_hot_tier_evictions_by_realm_total,
            evicted.realm_id(),
        );
    }
    freed
}

fn arc_bytes(len: usize) -> usize {
    (2 * std::mem::size_of::<AtomicUsize>() + len)
        .next_multiple_of(std::mem::align_of::<AtomicUsize>())
}

fn entry_bytes(key: &HotKey, entry: &HotEntry) -> usize {
    arc_bytes(key.key().len()) + arc_bytes(entry.value.len())
}

fn publish(gauges: &mut ShardGauges, map: &HashMap<HotKey, HotEntry>) {
    let metrics = crate::metrics::metrics();
    add_change(
        &metrics.storage_hot_tier_entries,
        &mut gauges.entries,
        map.len(),
    );
    add_change(
        &metrics.storage_hot_tier_bytes,
        &mut gauges.bytes,
        map.allocation_size() + gauges.content_bytes,
    );
}

fn add_change(gauge: &prometheus::IntGauge, published: &mut usize, now: usize) {
    let delta = crate::metrics::gauge_value(now) - crate::metrics::gauge_value(*published);
    if delta != 0 {
        gauge.add(delta);
    }
    *published = now;
}

impl Drop for HotTier {
    fn drop(&mut self) {
        let metrics = crate::metrics::metrics();
        for shard in &mut self.shards {
            let gauges = shard
                .write_lock
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner);
            add_change(&metrics.storage_hot_tier_entries, &mut gauges.entries, 0);
            add_change(&metrics.storage_hot_tier_bytes, &mut gauges.bytes, 0);
        }
    }
}

fn count_by_realm(vec: &prometheus::CounterVec, realm_id: &RealmId) {
    vec.with_label_values(&[realm_id.as_uuid().to_string().as_str()])
        .inc();
}

impl std::fmt::Debug for HotTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotTier")
            .field("len", &self.len())
            .field("capacity", &self.capacity)
            .field("shards", &self.shards.len())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::RealmId;

    #[test]
    fn hot_tier_recently_accessed_remains_hot() {
        let config = TieredConfig {
            hot_tier_capacity: 10,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        };
        let tier = HotTier::new(config);
        let realm = RealmId::generate();

        tier.promote_now(&realm, b"key1", b"value1");
        assert!(tier.contains(&realm, b"key1"));

        let val = tier.get(&realm, b"key1");
        assert_eq!(val.as_deref(), Some(b"value1" as &[u8]));

        let evicted = tier.clock_sweep_step();
        let val = tier.get(&realm, b"key1");
        assert_eq!(
            val.as_deref(),
            Some(b"value1" as &[u8]),
            "entry should survive sweep after read"
        );

        if let Some(ref key) = evicted {
            assert_ne!(
                key.key(),
                b"key1",
                "recently accessed key should not be evicted"
            );
        }
    }

    #[test]
    fn hot_tier_unaccessed_evicted() {
        let config = TieredConfig {
            hot_tier_capacity: 10,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        };
        let tier = HotTier::new(config);
        let realm = RealmId::generate();

        tier.promote_now(&realm, b"lonely", b"value");
        assert!(tier.contains(&realm, b"lonely"));

        let _ = tier.clock_sweep_step();

        let evicted = tier.clock_sweep_step();
        assert!(evicted.is_some(), "unaccessed entry should be evicted");
        assert!(
            !tier.contains(&realm, b"lonely"),
            "evicted entry should not be in tier"
        );
        assert_eq!(tier.get(&realm, b"lonely"), None);
    }

    #[test]
    fn clock_lru_evicts_least_recently_used() {
        let config = TieredConfig {
            hot_tier_capacity: 3,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        };
        let tier = HotTier::new(config);
        let realm = RealmId::generate();

        tier.promote_now(&realm, b"key1", b"v1");
        tier.promote_now(&realm, b"key2", b"v2");
        tier.promote_now(&realm, b"key3", b"v3");
        assert_eq!(tier.len(), 3);

        let evicted = tier.clock_sweep_step();
        assert!(
            evicted.is_none(),
            "first sweep should only clear bits, not evict"
        );

        assert!(tier.get(&realm, b"key1").is_some());
        assert!(tier.get(&realm, b"key3").is_some());

        tier.promote_now(&realm, b"key4", b"v4");

        assert!(
            tier.contains(&realm, b"key1"),
            "accessed key1 should survive"
        );
        assert!(
            !tier.contains(&realm, b"key2"),
            "unaccessed key2 should be evicted"
        );
        assert!(
            tier.contains(&realm, b"key3"),
            "accessed key3 should survive"
        );
        assert!(
            tier.contains(&realm, b"key4"),
            "newly promoted key4 should exist"
        );
    }

    #[test]
    fn hot_tier_config_accepts_custom_capacity() {
        let config = TieredConfig {
            hot_tier_capacity: 500_000,
            eviction_batch_size: 128,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        };
        let tier = HotTier::new(config);
        assert_eq!(tier.capacity, 500_000);
    }

    #[test]
    fn promote_updates_existing_entry() {
        let config = TieredConfig {
            hot_tier_capacity: 10,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        };
        let tier = HotTier::new(config);
        let realm = RealmId::generate();

        tier.promote_now(&realm, b"key1", b"old");
        assert_eq!(tier.get(&realm, b"key1").as_deref(), Some(b"old" as &[u8]));

        tier.promote_now(&realm, b"key1", b"new");
        assert_eq!(tier.get(&realm, b"key1").as_deref(), Some(b"new" as &[u8]));
        assert_eq!(tier.len(), 1, "update should not add a second entry");
    }

    #[test]
    fn invalidate_removes_entry() {
        let config = TieredConfig {
            hot_tier_capacity: 10,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        };
        let tier = HotTier::new(config);
        let realm = RealmId::generate();

        tier.promote_now(&realm, b"key1", b"value1");
        assert!(tier.contains(&realm, b"key1"));

        tier.invalidate(&realm, b"key1");
        assert!(!tier.contains(&realm, b"key1"));
        assert_eq!(tier.get(&realm, b"key1"), None);
    }

    #[test]
    fn invalidate_nonexistent_is_noop() {
        let config = TieredConfig::default();
        let tier = HotTier::new(config);
        let realm = RealmId::generate();

        tier.invalidate(&realm, b"missing");
        assert_eq!(tier.len(), 0);
    }

    #[test]
    fn stale_fill_after_invalidate_is_discarded() {
        let tier = HotTier::new(TieredConfig::default());
        let realm = RealmId::generate();

        let fill = tier.begin_fill(&realm, b"cred");
        tier.invalidate(&realm, b"cred");
        tier.promote(fill, &realm, b"cred", b"stale");

        assert_eq!(
            tier.get(&realm, b"cred"),
            None,
            "a fill whose window saw an invalidation must be discarded"
        );
    }

    #[test]
    fn invalidate_of_uncached_key_still_blocks_stale_fill() {
        let tier = HotTier::new(TieredConfig::default());
        let realm = RealmId::generate();
        assert!(!tier.contains(&realm, b"cred"), "key must start uncached");

        let fill = tier.begin_fill(&realm, b"cred");
        tier.invalidate(&realm, b"cred");
        tier.promote(fill, &realm, b"cred", b"stale");

        assert_eq!(tier.get(&realm, b"cred"), None);
    }

    fn key_in_other_shard(tier: &HotTier, realm: &RealmId, other: &[u8]) -> Vec<u8> {
        let other_shard = tier.shard_index_of(realm, other);
        for i in 0u32..10_000 {
            let candidate = format!("candidate-{i}").into_bytes();
            if tier.shard_index_of(realm, &candidate) != other_shard {
                return candidate;
            }
        }
        panic!("no key found outside shard {other_shard} — sharding is broken");
    }

    #[test]
    fn large_tier_is_sharded_small_tier_is_not() {
        let large = HotTier::new(TieredConfig::default());
        assert_eq!(
            large.shard_count(),
            64,
            "the default 100k-capacity tier must split into 64 shards"
        );

        for small_capacity in [3, 20, 100, 2047] {
            let small = HotTier::new(TieredConfig {
                hot_tier_capacity: small_capacity,
                eviction_batch_size: 10,
                promote_sample_rate: 1,
                per_realm_metrics: true,
            });
            assert_eq!(
                small.shard_count(),
                1,
                "capacity {small_capacity} must stay single-shard"
            );
        }
    }

    #[test]
    fn shards_stay_small_at_any_capacity() {
        for capacity in [100_000_usize, 1_474_140, 4_000_000] {
            let per_shard = capacity.div_ceil(shard_count_for(capacity));
            assert!(
                per_shard <= 2 * MIN_SHARD_CAPACITY,
                "capacity {capacity}: {per_shard} entries per shard"
            );
        }
    }

    #[test]
    fn promote_shares_cached_keys_instead_of_copying_them() {
        let tier = HotTier::new(TieredConfig {
            hot_tier_capacity: 10,
            ..TieredConfig::default()
        });
        assert_eq!(tier.shard_count(), 1);
        let realm = RealmId::generate();
        tier.promote_now(&realm, b"first", b"v1");
        let before = tier.key_bytes_ptr(&realm, b"first");
        assert!(before.is_some());

        tier.promote_now(&realm, b"second", b"v2");
        tier.invalidate(&realm, b"second");

        assert_eq!(
            tier.key_bytes_ptr(&realm, b"first"),
            before,
            "a promote or invalidate must not reallocate the keys it carries over"
        );
    }

    #[test]
    fn promote_clones_only_the_target_shard() {
        let tier = HotTier::new(TieredConfig::default());
        let realm = RealmId::generate();

        tier.promote_now(&realm, b"resident", b"v");
        let before: Vec<*const ()> = (0..tier.shard_count())
            .map(|i| tier.shard_map_ptr(i))
            .collect();

        let other = key_in_other_shard(&tier, &realm, b"resident");
        tier.promote_now(&realm, &other, b"v");
        let target = tier.shard_index_of(&realm, &other);

        for (i, ptr_before) in before.iter().enumerate() {
            let ptr_after = tier.shard_map_ptr(i);
            if i == target {
                assert_ne!(*ptr_before, ptr_after, "target shard {i} must be swapped");
            } else {
                assert_eq!(
                    *ptr_before, ptr_after,
                    "shard {i} was cloned by a promote into shard {target}"
                );
            }
        }
    }

    #[test]
    fn invalidate_in_one_shard_does_not_discard_fill_in_another() {
        let tier = HotTier::new(TieredConfig::default());
        let realm = RealmId::generate();
        let unrelated = key_in_other_shard(&tier, &realm, b"filling");

        let fill = tier.begin_fill(&realm, b"filling");
        tier.invalidate(&realm, &unrelated);
        tier.promote(fill, &realm, b"filling", b"v");

        assert_eq!(
            tier.get(&realm, b"filling").as_deref(),
            Some(b"v" as &[u8]),
            "an invalidation in another shard must not discard this fill"
        );
    }

    #[test]
    fn sharded_tier_respects_total_capacity() {
        let capacity = 4096;
        let tier = HotTier::new(TieredConfig {
            hot_tier_capacity: capacity,
            eviction_batch_size: 64,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        });
        assert_eq!(tier.shard_count(), 4, "4096/1024 must give 4 shards");
        let realm = RealmId::generate();

        for i in 0u32..6_000 {
            tier.promote_now(&realm, &i.to_be_bytes(), b"v");
        }
        assert!(
            tier.len() <= capacity,
            "sharded tier exceeded its total capacity: {} > {capacity}",
            tier.len()
        );
    }

    #[test]
    fn fresh_fill_after_invalidate_is_admitted() {
        let tier = HotTier::new(TieredConfig::default());
        let realm = RealmId::generate();

        tier.invalidate(&realm, b"cred");
        let fill = tier.begin_fill(&realm, b"cred");
        tier.promote(fill, &realm, b"cred", b"current");

        assert_eq!(
            tier.get(&realm, b"cred").as_deref(),
            Some(b"current" as &[u8]),
            "a fill that began after the invalidation is not stale"
        );
    }

    #[test]
    fn realm_isolation() {
        let config = TieredConfig::default();
        let tier = HotTier::new(config);
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();

        tier.promote_now(&realm_a, b"shared_key", b"value-a");
        tier.promote_now(&realm_b, b"shared_key", b"value-b");

        assert_eq!(
            tier.get(&realm_a, b"shared_key").as_deref(),
            Some(b"value-a" as &[u8])
        );
        assert_eq!(
            tier.get(&realm_b, b"shared_key").as_deref(),
            Some(b"value-b" as &[u8])
        );
        assert_eq!(tier.len(), 2);
    }

    #[test]
    fn sweep_on_empty_tier_returns_none() {
        let config = TieredConfig::default();
        let tier = HotTier::new(config);
        assert_eq!(tier.clock_sweep_step(), None);
    }

    #[test]
    fn hot_tier_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<HotTier>();
    }

    #[test]
    fn concurrent_reads_see_only_values_written_for_their_key() {
        const KEYS: usize = 32;
        const ROUNDS: u32 = 200;

        let tier = Arc::new(HotTier::new(TieredConfig {
            hot_tier_capacity: KEYS / 2,
            eviction_batch_size: 4,
            promote_sample_rate: 1,
            per_realm_metrics: false,
        }));
        assert_eq!(tier.shard_count(), 1, "the test needs one contended shard");
        let realm = RealmId::generate();
        let keys: Arc<Vec<Vec<u8>>> =
            Arc::new((0..KEYS).map(|i| format!("key-{i}").into_bytes()).collect());
        let stop = Arc::new(AtomicBool::new(false));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let (tier, realm, keys, stop) = (
                    Arc::clone(&tier),
                    realm.clone(),
                    Arc::clone(&keys),
                    Arc::clone(&stop),
                );
                std::thread::spawn(move || {
                    let mut hits = 0_u64;
                    while !stop.load(Ordering::Relaxed) {
                        for key in keys.iter() {
                            let Some(value) = tier.get(&realm, key) else {
                                continue;
                            };
                            hits += 1;
                            let (owner, round) =
                                value.split_at(value.iter().rposition(|b| *b == b'@').unwrap_or(0));
                            assert_eq!(owner, key.as_slice(), "read another key's value");
                            let round: u32 = std::str::from_utf8(&round[1..])
                                .expect("utf-8 round")
                                .parse()
                                .expect("numeric round");
                            assert!(round < ROUNDS, "read a round never written: {round}");
                        }
                    }
                    hits
                })
            })
            .collect();

        let writers: Vec<_> = (0..2)
            .map(|w| {
                let (tier, realm, keys) = (Arc::clone(&tier), realm.clone(), Arc::clone(&keys));
                std::thread::spawn(move || {
                    for round in 0..ROUNDS {
                        for key in keys.iter().skip(w).step_by(2) {
                            let mut value = key.clone();
                            value.extend_from_slice(format!("@{round}").as_bytes());
                            tier.promote_now(&realm, key, &value);
                            if round % 3 == 0 {
                                tier.invalidate(&realm, key);
                            }
                        }
                    }
                })
            })
            .collect();

        let sweeper = {
            let (tier, stop) = (Arc::clone(&tier), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    tier.clock_sweep_step();
                }
            })
        };

        for w in writers {
            w.join().expect("writer thread");
        }
        stop.store(true, Ordering::Relaxed);
        sweeper.join().expect("sweeper thread");
        let hits: u64 = readers
            .into_iter()
            .map(|r| r.join().expect("reader thread"))
            .sum();
        assert!(
            hits > 0,
            "the readers never read a cached value: nothing was checked"
        );

        for key in keys.iter() {
            tier.promote_now(&realm, key, b"settled");
            assert_eq!(
                tier.get(&realm, key).as_deref(),
                Some(b"settled" as &[u8]),
                "a promote after the storm did not publish"
            );
        }
    }

    fn sampling_config(promote_sample_rate: u32) -> TieredConfig {
        TieredConfig {
            hot_tier_capacity: 100_000,
            eviction_batch_size: 64,
            promote_sample_rate,
            per_realm_metrics: true,
        }
    }

    #[test]
    fn promote_sampling_cuts_lock_and_clone_rate() {
        let realm = RealmId::generate();
        let n = 800u32;

        let always = HotTier::new(sampling_config(1));
        let sampled = HotTier::new(sampling_config(8));

        for i in 0..n {
            let key = i.to_be_bytes();
            always.promote_now(&realm, &key, b"v");
            sampled.promote_now(&realm, &key, b"v");
        }

        assert_eq!(
            always.admitted_promotions(),
            u64::from(n),
            "rate=1 must clone on every promote"
        );

        assert_eq!(
            sampled.admitted_promotions(),
            u64::from(n) / 8,
            "rate=8 must admit ~1/8 of promotions"
        );

        assert!(
            sampled.admitted_promotions() * 4 < always.admitted_promotions(),
            "sampler should sharply reduce admitted promotions: {} vs {}",
            sampled.admitted_promotions(),
            always.admitted_promotions()
        );
    }

    #[test]
    fn promote_sampling_admits_first_and_repeated_keys() {
        let realm = RealmId::generate();
        let tier = HotTier::new(sampling_config(4));

        tier.promote_now(&realm, b"first", b"v");
        assert!(
            tier.contains(&realm, b"first"),
            "first promotion must be admitted deterministically"
        );

        for _ in 0..4 {
            tier.promote_now(&realm, b"hot", b"v");
        }
        assert!(
            tier.contains(&realm, b"hot"),
            "a repeatedly promoted hot key must be admitted under sampling"
        );
    }

    const _: () = assert!(PRODUCTION_PROMOTE_SAMPLE_RATE > 1);

    #[test]
    fn default_config_admits_every_promotion() {
        assert_eq!(TieredConfig::default().promote_sample_rate, 1);

        let tier = HotTier::new(TieredConfig::default());
        let realm = RealmId::generate();
        tier.promote_now(&realm, b"once", b"v");
        assert!(
            tier.contains(&realm, b"once"),
            "default (sample_rate=1) config must admit every single promotion"
        );
    }

    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum TierOp {
        Promote(Vec<u8>, Vec<u8>),
        Get(Vec<u8>),
        Invalidate(Vec<u8>),
        Sweep,
    }

    fn arb_tier_op() -> impl Strategy<Value = TierOp> {
        prop_oneof![
            (
                prop::collection::vec(any::<u8>(), 1..16),
                prop::collection::vec(any::<u8>(), 1..32),
            )
                .prop_map(|(k, v)| TierOp::Promote(k, v)),
            prop::collection::vec(any::<u8>(), 1..16).prop_map(TierOp::Get),
            prop::collection::vec(any::<u8>(), 1..16).prop_map(TierOp::Invalidate),
            Just(TierOp::Sweep),
        ]
    }

    proptest! {
        #[test]
        fn proptest_random_access_correct_eviction(
            ops in prop::collection::vec(arb_tier_op(), 1..200)
        ) {
            let config = TieredConfig {
                hot_tier_capacity: 20,
                eviction_batch_size: 5,
                promote_sample_rate: 1,
                per_realm_metrics: true,
            };
            let tier = HotTier::new(config);
            let realm = RealmId::generate();
            let mut oracle: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();

            for op in &ops {
                match op {
                    TierOp::Promote(k, v) => {
                        tier.promote_now(&realm, k, v);
                        oracle.insert(k.clone(), v.clone());
                    }
                    TierOp::Get(k) => {
                        let tier_val = tier.get(&realm, k);
                        if let Some(val) = &tier_val {
                            if let Some(oracle_val) = oracle.get(k) {
                                prop_assert_eq!(val.as_ref(), oracle_val.as_slice(),
                                    "hot tier returned wrong value for key {:?}", k);
                            }
                        }
                    }
                    TierOp::Invalidate(k) => {
                        tier.invalidate(&realm, k);
                        oracle.remove(k);
                    }
                    TierOp::Sweep => {
                        if let Some(evicted) = tier.clock_sweep_step() {
                            oracle.remove(evicted.key());
                        }
                    }
                }
            }

            prop_assert!(tier.len() <= 20, "hot tier exceeded capacity: {}", tier.len());

            for (k, expected) in &oracle {
                if let Some(got) = tier.get(&realm, k) {
                    prop_assert_eq!(
                        got.as_ref(),
                        expected.as_slice(),
                        "surviving key {:?} must read its latest promoted value", k
                    );
                }
            }
        }
    }

    proptest! {
        #[test]
        fn proptest_power_law_converges(seed in any::<u64>()) {
            const CAPACITY: usize = 10;
            let config = TieredConfig {
                hot_tier_capacity: CAPACITY,
                eviction_batch_size: 5,
                promote_sample_rate: 1,
                per_realm_metrics: true,
            };
            let tier = HotTier::new(config);
            let realm = RealmId::generate();

            let hot_keys: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i]).collect();
            let cold_keys: Vec<Vec<u8>> = (5..50u8).map(|i| vec![i]).collect();

            let mut rng_state = seed;
            let next_u64 = |state: &mut u64| -> u64 {
                *state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                *state
            };

            for _ in 0..500 {
                let r = next_u64(&mut rng_state);
                let pick = |keys: &[Vec<u8>]| {
                    let len = u64::try_from(keys.len()).expect("key count fits u64");
                    usize::try_from(r / 10 % len).expect("index fits usize")
                };
                let key = if r % 10 < 8 {
                    &hot_keys[pick(&hot_keys)]
                } else {
                    &cold_keys[pick(&cold_keys)]
                };

                if tier.get(&realm, key).is_none() {
                    tier.promote_now(&realm, key, &[42u8; 8]);
                }

                if r % 5 == 0 {
                    let _ = tier.clock_sweep_step();
                }
            }

            const ROUNDS: usize = 40;
            let mut resident_total = 0u32;
            for i in 0..ROUNDS {
                for key in &hot_keys {
                    if tier.get(&realm, key).is_none() {
                        tier.promote_now(&realm, key, &[42u8; 8]);
                    }
                }
                tier.promote_now(&realm, &[200u8, u8::try_from(i).expect("i < ROUNDS")], &[7u8; 8]);
                resident_total += u32::try_from(
                    hot_keys.iter().filter(|k| tier.contains(&realm, k)).count(),
                )
                .expect("the working set fits u32");
            }
            let lookups = u32::try_from(ROUNDS * hot_keys.len()).expect("lookups fit u32");
            let residency = f64::from(resident_total) / f64::from(lookups);
            prop_assert!(
                residency >= 0.90,
                "actively-used working set residency {:.3} < 0.90 over {} rounds of \
                 cold-stream pressure at capacity {}",
                residency, ROUNDS, CAPACITY,
            );
        }
    }

    fn entries_gauge_since(base: i64) -> i64 {
        crate::metrics::metrics().storage_hot_tier_entries.get() - base
    }

    fn as_gauge(n: usize) -> i64 {
        crate::metrics::gauge_value(n)
    }

    #[test]
    fn entries_gauge_follows_promotes_invalidations_and_evictions() {
        let base = crate::metrics::metrics().storage_hot_tier_entries.get();
        let tier = HotTier::new(TieredConfig {
            hot_tier_capacity: 2,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: false,
        });
        let realm = RealmId::generate();

        tier.promote_now(&realm, b"k1", b"v1");
        tier.promote_now(&realm, b"k2", b"v2");
        assert_eq!(entries_gauge_since(base), as_gauge(2));
        assert_eq!(tier.len(), 2);

        tier.promote_now(&realm, b"k1", b"updated");
        assert_eq!(
            entries_gauge_since(base),
            as_gauge(2),
            "an update adds no entry"
        );

        tier.promote_now(&realm, b"k3", b"v3");
        assert_eq!(tier.len(), 2, "capacity eviction made room for k3");
        assert_eq!(entries_gauge_since(base), as_gauge(2));

        tier.invalidate(&realm, b"k3");
        assert_eq!(entries_gauge_since(base), as_gauge(1));
        tier.invalidate(&realm, b"never-cached");
        assert_eq!(entries_gauge_since(base), as_gauge(1));

        for _ in 0..4 {
            let _ = tier.clock_sweep_step();
            assert_eq!(entries_gauge_since(base), as_gauge(tier.len()));
        }
        assert_eq!(tier.len(), 0, "two sweeps clear the bit, then evict");

        tier.promote_now(&realm, b"k4", b"v4");
        assert_eq!(entries_gauge_since(base), as_gauge(1));
        drop(tier);
        assert_eq!(entries_gauge_since(base), 0);
    }

    #[test]
    fn entries_gauge_sums_every_shard() {
        let base = crate::metrics::metrics().storage_hot_tier_entries.get();
        let tier = HotTier::new(TieredConfig {
            hot_tier_capacity: 4 * MIN_SHARD_CAPACITY,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: false,
        });
        assert!(tier.shard_count() > 1);
        let realm = RealmId::generate();

        for i in 0u32..200 {
            tier.promote_now(&realm, &i.to_be_bytes(), b"v");
        }
        assert_eq!(tier.len(), 200);
        assert_eq!(entries_gauge_since(base), as_gauge(200));

        for i in 0u32..50 {
            tier.invalidate(&realm, &i.to_be_bytes());
        }
        assert_eq!(entries_gauge_since(base), as_gauge(150));
        drop(tier);
        assert_eq!(entries_gauge_since(base), 0);
    }

    fn bytes_gauge_since(base: i64) -> i64 {
        crate::metrics::metrics().storage_hot_tier_bytes.get() - base
    }

    fn heap_of(tier: &HotTier) -> i64 {
        let arc = |len: usize| {
            std::alloc::Layout::new::<[AtomicUsize; 2]>()
                .extend(std::alloc::Layout::array::<u8>(len).expect("layout"))
                .expect("layout")
                .0
                .pad_to_align()
                .size()
        };
        as_gauge(
            tier.shards
                .iter()
                .map(|shard| {
                    let map = shard.data.load();
                    map.allocation_size()
                        + map
                            .iter()
                            .map(|(k, e)| arc(k.key().len()) + arc(e.value.len()))
                            .sum::<usize>()
                })
                .sum(),
        )
    }

    #[test]
    fn bytes_gauge_follows_promotes_invalidations_and_evictions() {
        let base = crate::metrics::metrics().storage_hot_tier_bytes.get();
        let tier = HotTier::new(TieredConfig {
            hot_tier_capacity: 2,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: false,
        });
        let realm = RealmId::generate();

        tier.promote_now(&realm, b"k1", b"v1");
        tier.promote_now(&realm, b"key-2", &[7; 300]);
        let two = bytes_gauge_since(base);
        assert_eq!(two, heap_of(&tier));
        assert!(two > 300, "the 300-byte value is counted: {two}");

        tier.promote_now(&realm, b"k1", &[1; 1000]);
        assert_eq!(bytes_gauge_since(base), heap_of(&tier), "a longer value");
        assert!(bytes_gauge_since(base) > two + 900);

        tier.promote_now(&realm, b"k3", b"v3");
        assert_eq!(tier.len(), 2, "capacity eviction made room for k3");
        assert_eq!(bytes_gauge_since(base), heap_of(&tier));

        tier.invalidate(&realm, b"k3");
        assert_eq!(bytes_gauge_since(base), heap_of(&tier));
        tier.invalidate(&realm, b"never-cached");
        assert_eq!(bytes_gauge_since(base), heap_of(&tier));

        for _ in 0..4 {
            let _ = tier.clock_sweep_step();
            assert_eq!(bytes_gauge_since(base), heap_of(&tier));
        }
        assert_eq!(tier.len(), 0, "two sweeps clear the bit, then evict");

        tier.promote_now(&realm, b"k4", b"v4");
        assert_eq!(bytes_gauge_since(base), heap_of(&tier));
        drop(tier);
        assert_eq!(bytes_gauge_since(base), 0);
    }

    #[test]
    fn bytes_gauge_sums_every_shard_and_counts_table_growth() {
        let base = crate::metrics::metrics().storage_hot_tier_bytes.get();
        let tier = HotTier::new(TieredConfig {
            hot_tier_capacity: 4 * MIN_SHARD_CAPACITY,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: false,
        });
        assert!(tier.shard_count() > 1);
        let realm = RealmId::generate();

        let mut table_steps = 0;
        for i in 0u32..2000 {
            let before = bytes_gauge_since(base);
            let value = vec![0; (i % 64) as usize];
            tier.promote_now(&realm, &i.to_be_bytes(), &value);
            let after = bytes_gauge_since(base);
            assert_eq!(after, heap_of(&tier), "after promote {i}");
            if after - before > 1024 {
                table_steps += 1;
            }
        }
        assert!(
            table_steps >= tier.shard_count(),
            "each shard's table grew at least once: {table_steps} steps"
        );

        for i in 0u32..500 {
            tier.invalidate(&realm, &i.to_be_bytes());
        }
        assert_eq!(bytes_gauge_since(base), heap_of(&tier));
        drop(tier);
        assert_eq!(bytes_gauge_since(base), 0);
    }
}
