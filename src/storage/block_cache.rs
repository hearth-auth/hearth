use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::core::EpochCell;
use crate::storage::sst::Block;

const MIN_SHARDS: usize = 16;

const MAX_SHARDS: usize = 256;

const SHARD_TARGET_BYTES: usize = 1 << 20;

const METADATA_CHANCES: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct BlockId {
    pub reader_id: u64,
    pub block_index: u32,
}

pub(crate) struct CachedBlock {
    pub block: Block,
    pub weight: usize,
    max_chances: u8,
    chances: AtomicU8,
}

const ENTRY_OVERHEAD: usize = 2 * std::mem::size_of::<usize>()
    + std::mem::size_of::<CachedBlock>()
    + std::mem::size_of::<(BlockId, Arc<CachedBlock>)>()
    + std::mem::size_of::<BlockId>();

impl CachedBlock {
    pub(crate) fn new(block: Block) -> Self {
        let weight = block.heap_bytes() + ENTRY_OVERHEAD;
        Self::with_weight(block, weight)
    }

    fn with_weight(block: Block, weight: usize) -> Self {
        let max_chances = if block.is_metadata() {
            METADATA_CHANCES
        } else {
            1
        };
        Self {
            block,
            weight,
            max_chances,
            chances: AtomicU8::new(max_chances),
        }
    }

    fn mark_referenced(&self) {
        self.chances.store(self.max_chances, Ordering::Relaxed);
    }
}

struct Shard {
    map: EpochCell<HashMap<BlockId, Arc<CachedBlock>>>,
    inner: Mutex<ShardInner>,
}

struct ShardInner {
    clock: VecDeque<BlockId>,
    bytes: usize,
}

pub(crate) struct BlockCache {
    shards: Vec<Shard>,
    shard_cap_bytes: usize,
}

impl BlockCache {
    pub(crate) fn new(total_budget_bytes: usize) -> Self {
        let wanted = (total_budget_bytes / SHARD_TARGET_BYTES).clamp(MIN_SHARDS, MAX_SHARDS);
        let shard_count = 1usize << wanted.ilog2();
        let shard_cap_bytes = (total_budget_bytes / shard_count).max(1);
        let shards = (0..shard_count)
            .map(|_| Shard {
                map: EpochCell::from_pointee(HashMap::new()),
                inner: Mutex::new(ShardInner {
                    clock: VecDeque::new(),
                    bytes: 0,
                }),
            })
            .collect();
        Self {
            shards,
            shard_cap_bytes,
        }
    }

    fn shard_idx(&self, id: BlockId) -> usize {
        let h = id
            .reader_id
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(u64::from(id.block_index).wrapping_mul(0x0000_0100_0000_01b3));
        let mask = (self.shards.len() - 1) as u64;
        usize::try_from(h & mask).unwrap_or(0)
    }

    pub(crate) fn get(&self, id: BlockId) -> Option<Arc<CachedBlock>> {
        let shard = &self.shards[self.shard_idx(id)];
        let map = shard.map.load();
        map.get(&id).map(|block| {
            block.mark_referenced();
            Arc::clone(block)
        })
    }

    pub(crate) fn insert(&self, id: BlockId, block: &Arc<CachedBlock>) {
        let shard = &self.shards[self.shard_idx(id)];
        let Ok(mut inner) = shard.inner.lock() else {
            return;
        };

        let current = shard.map.load_full();
        if current.contains_key(&id) {
            return;
        }
        let mut new_map = HashMap::clone(&current);
        let bytes_before = inner.bytes;

        let mut scans = 0usize;
        let scan_limit = inner
            .clock
            .len()
            .saturating_mul(usize::from(METADATA_CHANCES) + 1)
            .saturating_add(1);
        while inner.bytes + block.weight > self.shard_cap_bytes
            && !inner.clock.is_empty()
            && scans < scan_limit
        {
            scans += 1;
            let Some(victim) = inner.clock.pop_front() else {
                break;
            };
            let Some(victim_block) = new_map.get(&victim) else {
                continue;
            };
            let chances = victim_block.chances.load(Ordering::Relaxed);
            if chances > 0 {
                victim_block.chances.store(chances - 1, Ordering::Relaxed);
                inner.clock.push_back(victim);
                continue;
            }
            let freed = victim_block.weight;
            new_map.remove(&victim);
            inner.bytes = inner.bytes.saturating_sub(freed);
        }

        new_map.insert(id, Arc::clone(block));
        inner.bytes += block.weight;
        inner.clock.push_back(id);
        publish_bytes(bytes_before, inner.bytes);
        shard.map.store(Arc::new(new_map));
    }

    #[cfg(test)]
    pub(crate) fn resident_bytes(&self) -> usize {
        self.shards
            .iter()
            .filter_map(|s| s.inner.lock().ok().map(|i| i.bytes))
            .sum()
    }
}

impl Drop for BlockCache {
    fn drop(&mut self) {
        for shard in &mut self.shards {
            let inner = shard
                .inner
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner);
            publish_bytes(inner.bytes, 0);
        }
    }
}

fn publish_bytes(before: usize, after: usize) {
    let delta = crate::metrics::gauge_value(after) - crate::metrics::gauge_value(before);
    if delta != 0 {
        crate::metrics::metrics()
            .storage_block_cache_bytes
            .add(delta);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::RealmId;

    use crate::storage::memtable::{CompositeKey, MemtableValue};
    use crate::storage::sst::DataBlock;
    use std::sync::atomic::AtomicBool;

    fn data_block(realm: &RealmId, key: &[u8]) -> Block {
        let entries = vec![(
            CompositeKey::new(realm.clone(), key.to_vec()),
            MemtableValue::Data(vec![0u8; 8]),
        )];
        Block::Data(DataBlock::from_entries(&entries))
    }

    fn block(realm: &RealmId, key: &[u8], weight: usize) -> Arc<CachedBlock> {
        Arc::new(CachedBlock::with_weight(data_block(realm, key), weight))
    }

    fn ids_in_one_shard(cache: &BlockCache, reader_id: u64, count: usize) -> Vec<BlockId> {
        let target = cache.shard_idx(BlockId {
            reader_id,
            block_index: 0,
        });
        (0_u32..)
            .map(|block_index| BlockId {
                reader_id,
                block_index,
            })
            .filter(|id| cache.shard_idx(*id) == target)
            .take(count)
            .collect()
    }

    #[test]
    fn a_metadata_block_outlives_data_blocks_inserted_after_it() {
        const WEIGHT: usize = 64;
        let cache = BlockCache::new(MIN_SHARDS * WEIGHT * 4);
        let realm = RealmId::generate();
        let ids = ids_in_one_shard(&cache, 3, 7);
        let filter = Block::Filter(crate::storage::sst::BloomFilter::for_test());
        cache.insert(ids[0], &Arc::new(CachedBlock::with_weight(filter, WEIGHT)));
        cache.insert(ids[1], &block(&realm, b"first data", WEIGHT));
        for id in &ids[2..] {
            cache.insert(*id, &block(&realm, b"later data", WEIGHT));
        }
        assert!(
            cache.get(ids[0]).is_some(),
            "five data blocks pushed out the filter block"
        );
        assert!(
            cache.get(ids[1]).is_none(),
            "the data block inserted after the filter block was not pushed out"
        );
    }

    #[test]
    fn the_shard_count_grows_with_the_budget() {
        assert_eq!(BlockCache::new(0).shards.len(), MIN_SHARDS);
        assert_eq!(BlockCache::new(32 << 20).shards.len(), 32);
        assert_eq!(BlockCache::new(48 << 20).shards.len(), 32, "a power of two");
        assert_eq!(BlockCache::new(256 << 20).shards.len(), 256);
        assert_eq!(BlockCache::new(1 << 40).shards.len(), MAX_SHARDS);
    }

    #[test]
    fn a_block_is_charged_at_least_the_heap_of_its_buffers() {
        let realm = RealmId::generate();
        let entries: Vec<_> = (0..30)
            .map(|i| {
                (
                    CompositeKey::new(realm.clone(), format!("key-{i:04}").into_bytes()),
                    MemtableValue::Data(vec![b'v'; 64]),
                )
            })
            .collect();
        let block = Block::Data(DataBlock::from_entries(&entries));
        let heap = block.heap_bytes();
        assert!(
            heap >= 30 * (25 + 8 + 64),
            "the plaintext alone is that long"
        );
        assert!(CachedBlock::new(block).weight > heap);
    }

    #[test]
    fn insert_then_get_returns_block() {
        let cache = BlockCache::new(1 << 20);
        let realm = RealmId::generate();
        let id = BlockId {
            reader_id: 1,
            block_index: 0,
        };
        cache.insert(id, &block(&realm, b"k", 64));
        assert!(cache.get(id).is_some());
        assert!(cache
            .get(BlockId {
                reader_id: 1,
                block_index: 99
            })
            .is_none());
    }

    #[test]
    fn eviction_keeps_resident_bytes_bounded() {
        let budget = MIN_SHARDS * 4096;
        let cache = BlockCache::new(budget);
        let realm = RealmId::generate();
        for i in 0..10_000u32 {
            let id = BlockId {
                reader_id: 7,
                block_index: i,
            };
            cache.insert(id, &block(&realm, format!("k{i}").as_bytes(), 512));
        }
        let slack = MIN_SHARDS * 512;
        assert!(
            cache.resident_bytes() <= budget + slack,
            "resident {} exceeds budget {} + slack {}",
            cache.resident_bytes(),
            budget,
            slack
        );
    }

    #[test]
    fn concurrent_hits_only_return_the_block_cached_under_their_id() {
        const IDS: usize = 24;
        const ROUNDS: usize = 150;
        const WEIGHT: usize = 64;

        let cache = Arc::new(BlockCache::new(MIN_SHARDS * WEIGHT * 4));
        let target = cache.shard_idx(BlockId {
            reader_id: 9,
            block_index: 0,
        });
        let ids: Arc<Vec<BlockId>> = Arc::new(
            (0_u32..)
                .map(|block_index| BlockId {
                    reader_id: 9,
                    block_index,
                })
                .filter(|id| cache.shard_idx(*id) == target)
                .take(IDS)
                .collect(),
        );
        let key_of = |id: BlockId| format!("{}:{}", id.reader_id, id.block_index).into_bytes();
        let realm = RealmId::generate();
        let stop = Arc::new(AtomicBool::new(false));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let (cache, ids, stop) = (Arc::clone(&cache), Arc::clone(&ids), Arc::clone(&stop));
                std::thread::spawn(move || {
                    let mut hits = 0_u64;
                    while !stop.load(Ordering::Relaxed) {
                        for id in ids.iter() {
                            if let Some(block) = cache.get(*id) {
                                hits += 1;
                                assert_eq!(
                                    block
                                        .block
                                        .data()
                                        .ok()
                                        .and_then(|b| b.entry(0))
                                        .map(|e| e.key().to_vec()),
                                    Some(key_of(*id)),
                                    "a hit returned another id's block"
                                );
                            }
                        }
                    }
                    hits
                })
            })
            .collect();

        let writers: Vec<_> = (0..2)
            .map(|w| {
                let (cache, ids, realm) = (Arc::clone(&cache), Arc::clone(&ids), realm.clone());
                std::thread::spawn(move || {
                    for _ in 0..ROUNDS {
                        for id in ids.iter().skip(w).step_by(2) {
                            cache.insert(*id, &block(&realm, &key_of(*id), WEIGHT));
                        }
                    }
                })
            })
            .collect();

        for w in writers {
            w.join().expect("writer thread");
        }
        stop.store(true, Ordering::Relaxed);
        let hits: u64 = readers
            .into_iter()
            .map(|r| r.join().expect("reader thread"))
            .sum();
        assert!(hits > 0, "the readers never hit: nothing was checked");

        let last = ids[IDS - 1];
        cache.insert(last, &block(&realm, &key_of(last), WEIGHT));
        assert_eq!(
            cache.get(last).and_then(|b| {
                b.block
                    .data()
                    .ok()
                    .and_then(|d| d.entry(0))
                    .map(|e| e.key().to_vec())
            }),
            Some(key_of(last)),
            "an insert after the storm did not publish"
        );
    }

    #[test]
    fn zero_budget_still_admits_and_stays_tiny() {
        let cache = BlockCache::new(0);
        let realm = RealmId::generate();
        for i in 0..100u32 {
            cache.insert(
                BlockId {
                    reader_id: 1,
                    block_index: i,
                },
                &block(&realm, b"k", 128),
            );
        }
        assert!(cache.resident_bytes() <= MIN_SHARDS * 128);
    }

    #[test]
    fn the_bytes_gauge_follows_inserts_and_evictions() {
        const WEIGHT: usize = 100;
        let gauge = || crate::metrics::metrics().storage_block_cache_bytes.get();
        let base = gauge();
        let cache = BlockCache::new(MIN_SHARDS * WEIGHT * 4);
        let realm = RealmId::generate();
        let ids = ids_in_one_shard(&cache, 5, 10);

        for (n, id) in ids.iter().enumerate() {
            cache.insert(*id, &block(&realm, b"k", WEIGHT));
            assert_eq!(
                gauge() - base,
                crate::metrics::gauge_value(cache.resident_bytes()),
                "after insert {n}"
            );
        }
        assert_eq!(
            cache.resident_bytes(),
            4 * WEIGHT,
            "evictions kept the shard at its budget"
        );

        cache.insert(ids[9], &block(&realm, b"k", WEIGHT));
        assert_eq!(
            gauge() - base,
            crate::metrics::gauge_value(4 * WEIGHT),
            "a repeat insert"
        );

        let other_shard = (0_u32..1024)
            .map(|block_index| BlockId {
                reader_id: 6,
                block_index,
            })
            .find(|id| cache.shard_idx(*id) != cache.shard_idx(ids[0]))
            .expect("the cache has more than one shard");
        cache.insert(other_shard, &block(&realm, b"k", 3 * WEIGHT));
        assert_eq!(
            gauge() - base,
            crate::metrics::gauge_value(cache.resident_bytes())
        );
        assert_eq!(cache.resident_bytes(), 7 * WEIGHT, "a second shard");

        drop(cache);
        assert_eq!(gauge() - base, 0);
    }
}
