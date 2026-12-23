use std::sync::{Mutex, MutexGuard, OnceLock};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use password_hash::{Decimal, Ident, Output, ParamsString, PasswordHash, PasswordHasher, Salt};
use zeroize::Zeroize;

use crate::core::LockUnpoisoned;
use crate::identity::credentials::CredentialConfig;
use crate::identity::error::IdentityError;
use crate::identity::kdf_gate::{KdfGateConfig, DEFAULT_ADMIN_MAX_IN_FLIGHT};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Argon2PoolStats {
    pub(crate) block_count: usize,
    pub(crate) capacity: usize,
    pub(crate) pooled: usize,
    pub(crate) peak_pooled: usize,
    pub(crate) reused: u64,
    pub(crate) allocated: u64,
    pub(crate) returned: u64,
    pub(crate) discarded: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2PoolSize {
    pub buffers: usize,
    pub buffer_bytes: usize,
}

struct PoolState {
    block_count: usize,
    capacity: usize,
    free: Vec<Box<[Block]>>,
    stats: Argon2PoolStats,
}

pub(crate) struct Argon2MemoryPool {
    state: Mutex<PoolState>,
}

impl std::fmt::Debug for Argon2MemoryPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stats = self.stats();
        f.debug_struct("Argon2MemoryPool")
            .field("block_count", &stats.block_count)
            .field("capacity", &stats.capacity)
            .field("pooled", &stats.pooled)
            .finish_non_exhaustive()
    }
}

impl Argon2MemoryPool {
    pub(crate) fn new(block_count: usize, capacity: usize) -> Self {
        Self {
            state: Mutex::new(PoolState {
                block_count,
                capacity,
                free: Vec::new(),
                stats: Argon2PoolStats {
                    block_count,
                    capacity,
                    ..Argon2PoolStats::default()
                },
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock_unpoisoned()
    }

    pub(crate) fn configure(&self, block_count: usize, capacity: usize) {
        let dropped = {
            let mut state = self.state();
            let keep = if state.block_count == block_count {
                state.free.len().min(capacity)
            } else {
                0
            };
            state.block_count = block_count;
            state.capacity = capacity;
            state.free.split_off(keep)
        };
        drop(dropped);
    }

    pub(crate) fn stats(&self) -> Argon2PoolStats {
        let state = self.state();
        Argon2PoolStats {
            block_count: state.block_count,
            capacity: state.capacity,
            pooled: state.free.len(),
            ..state.stats
        }
    }

    pub(crate) fn checkout(&self, block_count: usize) -> Argon2Memory<'_> {
        let pooled = {
            let mut state = self.state();
            let pooled = if block_count == state.block_count {
                state.free.pop()
            } else {
                None
            };
            if pooled.is_some() {
                state.stats.reused += 1;
            } else {
                state.stats.allocated += 1;
            }
            pooled
        };
        let blocks =
            pooled.unwrap_or_else(|| vec![Block::default(); block_count].into_boxed_slice());
        Argon2Memory { blocks, pool: self }
    }

    fn give_back(&self, blocks: Box<[Block]>) {
        let rejected = {
            let mut state = self.state();
            if blocks.len() == state.block_count && state.free.len() < state.capacity {
                state.free.push(blocks);
                state.stats.returned += 1;
                state.stats.peak_pooled = state.stats.peak_pooled.max(state.free.len());
                None
            } else {
                state.stats.discarded += 1;
                Some(blocks)
            }
        };
        drop(rejected);
    }

    #[cfg(test)]
    fn pooled_buffers_are_zeroed(&self) -> bool {
        self.state()
            .free
            .iter()
            .all(|blocks| blocks.iter().all(|b| b.as_ref().iter().all(|&w| w == 0)))
    }
}

pub(crate) struct Argon2Memory<'p> {
    blocks: Box<[Block]>,
    pool: &'p Argon2MemoryPool,
}

impl Argon2Memory<'_> {
    pub(crate) fn blocks_mut(&mut self) -> &mut [Block] {
        &mut self.blocks
    }
}

impl Drop for Argon2Memory<'_> {
    fn drop(&mut self) {
        let mut blocks = std::mem::take(&mut self.blocks);
        for block in &mut *blocks {
            block.as_mut().zeroize();
        }
        self.pool.give_back(blocks);
    }
}

static POOL: OnceLock<Argon2MemoryPool> = OnceLock::new();

pub(crate) fn global() -> &'static Argon2MemoryPool {
    POOL.get_or_init(|| {
        let block_count = block_count_for(&CredentialConfig::default())
            .unwrap_or_else(|_| Params::DEFAULT.block_count());
        let capacity = KdfGateConfig::default().max_in_flight.max(1) + DEFAULT_ADMIN_MAX_IN_FLIGHT;
        Argon2MemoryPool::new(block_count, capacity)
    })
}

fn block_count_for(credential: &CredentialConfig) -> Result<usize, IdentityError> {
    Params::new(
        credential.memory_cost_kib,
        credential.time_cost,
        credential.parallelism,
        None,
    )
    .map(|params| params.block_count())
    .map_err(|e| IdentityError::InvalidInput {
        reason: format!("invalid Argon2id parameters: {e}"),
    })
}

pub fn configure_argon2_memory_pool(
    credential: &CredentialConfig,
    capacity: usize,
) -> Result<Argon2PoolSize, IdentityError> {
    let block_count = block_count_for(credential)?;
    global().configure(block_count, capacity);
    Ok(Argon2PoolSize {
        buffers: capacity,
        buffer_bytes: block_count * Block::SIZE,
    })
}

pub(crate) struct PooledArgon2<'p> {
    algorithm: Algorithm,
    version: Version,
    params: Params,
    pool: &'p Argon2MemoryPool,
}

impl<'p> PooledArgon2<'p> {
    pub(crate) fn new(
        pool: &'p Argon2MemoryPool,
        algorithm: Algorithm,
        version: Version,
        params: Params,
    ) -> Self {
        Self {
            algorithm,
            version,
            params,
            pool,
        }
    }

    pub(crate) fn verifier(pool: &'p Argon2MemoryPool) -> Self {
        Self::new(
            pool,
            Algorithm::default(),
            Version::default(),
            Params::default(),
        )
    }
}

impl PasswordHasher for PooledArgon2<'_> {
    type Params = Params;

    fn hash_password<'a>(
        &self,
        password: &[u8],
        salt: impl Into<Salt<'a>>,
    ) -> password_hash::Result<PasswordHash<'a>> {
        let salt = salt.into();
        let mut salt_arr = [0u8; 64];
        let salt_bytes = salt.decode_b64(&mut salt_arr)?;

        let output_len = self
            .params
            .output_len()
            .unwrap_or(Params::DEFAULT_OUTPUT_LEN);

        let argon2 = Argon2::new(self.algorithm, self.version, self.params.clone());
        let output = Output::init_with(output_len, |out| {
            let mut memory = self.pool.checkout(self.params.block_count());
            Ok(argon2.hash_password_into_with_memory(
                password,
                salt_bytes,
                out,
                memory.blocks_mut(),
            )?)
        })?;

        Ok(PasswordHash {
            algorithm: self.algorithm.ident(),
            version: Some(self.version.into()),
            params: ParamsString::try_from(&self.params)?,
            salt: Some(salt),
            hash: Some(output),
        })
    }

    fn hash_password_customized<'a>(
        &self,
        password: &[u8],
        alg_id: Option<Ident<'a>>,
        version: Option<Decimal>,
        params: Params,
        salt: impl Into<Salt<'a>>,
    ) -> password_hash::Result<PasswordHash<'a>> {
        let algorithm = alg_id
            .map(Algorithm::try_from)
            .transpose()?
            .unwrap_or_default();

        let version = version
            .map(Version::try_from)
            .transpose()?
            .unwrap_or_default();

        Self::new(self.pool, algorithm, version, params).hash_password(password, salt)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use argon2::{AssociatedData, KeyId, ParamsBuilder};
    use password_hash::{PasswordVerifier, SaltString};

    use super::*;

    fn params(m: u32, t: u32, p: u32, output_len: Option<usize>) -> Params {
        Params::new(m, t, p, output_len).expect("valid Argon2 parameters")
    }

    fn salt(bytes: &[u8]) -> SaltString {
        SaltString::encode_b64(bytes).expect("valid salt")
    }

    fn reference_hash(
        version: Version,
        params: &Params,
        password: &[u8],
        salt: &SaltString,
    ) -> String {
        Argon2::new(Algorithm::Argon2id, version, params.clone())
            .hash_password(password, salt)
            .expect("reference hash")
            .to_string()
    }

    fn pooled_hash(
        pool: &Argon2MemoryPool,
        version: Version,
        params: &Params,
        password: &[u8],
        salt: &SaltString,
    ) -> String {
        PooledArgon2::new(pool, Algorithm::Argon2id, version, params.clone())
            .hash_password(password, salt)
            .expect("pooled hash")
            .to_string()
    }

    fn reference_check(password: &[u8], phc: &str) -> bool {
        let parsed = PasswordHash::new(phc).expect("PHC string");
        Argon2::default().verify_password(password, &parsed).is_ok()
    }

    fn pooled_check(pool: &Argon2MemoryPool, password: &[u8], phc: &str) -> bool {
        let parsed = PasswordHash::new(phc).expect("PHC string");
        PooledArgon2::verifier(pool)
            .verify_password(password, &parsed)
            .is_ok()
    }

    #[test]
    fn pooled_hash_is_byte_identical_to_the_argon2_crate() {
        let cases = [
            (Version::V0x13, params(19_456, 2, 1, None)),
            (Version::V0x13, params(256, 1, 1, None)),
            (Version::V0x13, params(512, 3, 2, Some(64))),
            (Version::V0x13, params(64, 1, 4, Some(10))),
            (Version::V0x10, params(128, 2, 1, Some(16))),
        ];
        for (version, params) in cases {
            let pool = Argon2MemoryPool::new(params.block_count(), 1);
            let salt = salt(b"0123456789abcdef");
            for password in [&b"correct horse"[..], b"", b"\x00\xff battery staple"] {
                let reference = reference_hash(version, &params, password, &salt);
                assert_eq!(
                    pooled_hash(&pool, version, &params, password, &salt),
                    reference,
                    "first hash, {version:?} {params:?}"
                );
                assert_eq!(
                    pooled_hash(&pool, version, &params, password, &salt),
                    reference,
                    "hash on a reused buffer, {version:?} {params:?}"
                );
            }
        }
    }

    #[test]
    fn pooled_check_agrees_with_the_argon2_crate_on_stored_hashes() {
        let with_extras = ParamsBuilder::new()
            .m_cost(96)
            .t_cost(2)
            .p_cost(2)
            .keyid(KeyId::new(b"k1").expect("key id"))
            .data(AssociatedData::new(b"realm").expect("data"))
            .build()
            .expect("params");
        let stored = [
            reference_hash(
                Version::V0x13,
                &params(19_456, 2, 1, None),
                b"pw",
                &salt(b"saltsaltsalt"),
            ),
            reference_hash(
                Version::V0x13,
                &params(65_536, 3, 4, None),
                b"pw",
                &salt(b"legacy-m-t-p"),
            ),
            reference_hash(
                Version::V0x13,
                &params(4_096, 1, 1, Some(64)),
                b"pw",
                &salt(b"long-output!"),
            ),
            reference_hash(
                Version::V0x13,
                &params(256, 4, 1, Some(10)),
                b"pw",
                &salt(b"short-output"),
            ),
            reference_hash(
                Version::V0x10,
                &params(1_024, 2, 1, None),
                b"pw",
                &salt(b"version-0x10"),
            ),
            reference_hash(Version::V0x13, &with_extras, b"pw", &salt(b"keyid-and-ad")),
        ];
        for pool in [
            Argon2MemoryPool::new(8, 1),
            Argon2MemoryPool::new(params(19_456, 2, 1, None).block_count(), 1),
        ] {
            for phc in &stored {
                assert!(reference_check(b"pw", phc), "reference accepts {phc}");
                assert!(pooled_check(&pool, b"pw", phc), "pooled accepts {phc}");
                assert!(!reference_check(b"pW", phc), "reference refuses {phc}");
                assert!(!pooled_check(&pool, b"pW", phc), "pooled refuses {phc}");
            }
        }
        let good = &stored[1];
        let (head, digest) = good.rsplit_once('$').expect("digest");
        let flipped = if digest.starts_with('A') { "B" } else { "A" };
        let tampered = format!("{head}${flipped}{}", &digest[1..]);
        let pool = Argon2MemoryPool::new(8, 1);
        assert!(!reference_check(b"pw", &tampered));
        assert!(!pooled_check(&pool, b"pw", &tampered));
    }

    #[test]
    fn a_second_hash_reuses_the_pooled_buffer() {
        let params = params(256, 1, 1, None);
        let pool = Argon2MemoryPool::new(params.block_count(), 2);
        let salt = salt(b"0123456789abcdef");

        let first = pooled_hash(&pool, Version::V0x13, &params, b"pw", &salt);
        let after_first = pool.stats();
        assert_eq!((after_first.allocated, after_first.reused), (1, 0));
        assert_eq!(after_first.pooled, 1, "the buffer went back to the pool");

        let _ = pooled_hash(&pool, Version::V0x13, &params, b"pw", &salt);
        assert!(pooled_check(&pool, b"pw", &first));
        let after = pool.stats();
        assert_eq!(after.allocated, 1, "no second allocation: {after:?}");
        assert_eq!(
            after.reused, 2,
            "the hash and the check reused it: {after:?}"
        );
        assert_eq!(after.pooled, 1);
    }

    #[test]
    fn the_buffer_is_cleared_before_it_returns_to_the_pool() {
        let params = params(256, 1, 1, None);
        let pool = Argon2MemoryPool::new(params.block_count(), 1);
        let _ = pooled_hash(
            &pool,
            Version::V0x13,
            &params,
            b"pw",
            &salt(b"0123456789abcdef"),
        );
        assert_eq!(pool.stats().pooled, 1, "the hash's buffer is in the pool");
        assert!(
            pool.pooled_buffers_are_zeroed(),
            "the hash's buffer was cleared"
        );

        {
            let mut memory = pool.checkout(params.block_count());
            for block in memory.blocks_mut() {
                block.as_mut().fill(u64::MAX);
            }
        }
        assert_eq!(pool.stats().pooled, 1);
        assert!(
            pool.pooled_buffers_are_zeroed(),
            "a dirty buffer was cleared"
        );
    }

    #[test]
    fn a_failed_or_interrupted_run_gives_its_buffer_back_cleared() {
        let params = params(256, 1, 1, None);
        let pool = Argon2MemoryPool::new(params.block_count(), 1);

        let refused = PooledArgon2::new(&pool, Algorithm::Argon2id, Version::V0x13, params.clone())
            .hash_password(
                b"pw",
                Salt::from_b64("c2FsdA").expect("a salt that is too short"),
            );
        assert!(
            matches!(refused, Err(password_hash::Error::SaltInvalid(_))),
            "{refused:?}"
        );
        assert_eq!(
            pool.stats().pooled,
            1,
            "the failed run gave its buffer back"
        );

        let interrupted = std::panic::catch_unwind(|| {
            let mut memory = pool.checkout(params.block_count());
            for block in memory.blocks_mut() {
                block.as_mut().fill(u64::MAX);
            }
            panic!("interrupted");
        });
        assert!(interrupted.is_err(), "the run was interrupted");
        assert_eq!(pool.stats().pooled, 1);
        assert_eq!(pool.stats().reused, 1);
        assert!(pool.pooled_buffers_are_zeroed());
    }

    #[test]
    fn a_buffer_of_another_size_is_not_pooled() {
        let pooled_size = params(256, 1, 1, None);
        let other = params(512, 1, 1, None);
        let pool = Argon2MemoryPool::new(pooled_size.block_count(), 2);

        let _ = pooled_hash(
            &pool,
            Version::V0x13,
            &other,
            b"pw",
            &salt(b"0123456789abcdef"),
        );
        let stats = pool.stats();
        assert_eq!(
            stats.pooled, 0,
            "a 512-block buffer is not pooled: {stats:?}"
        );
        assert_eq!((stats.allocated, stats.discarded), (1, 1));

        let _ = pooled_hash(
            &pool,
            Version::V0x13,
            &pooled_size,
            b"pw",
            &salt(b"0123456789abcdef"),
        );
        assert_eq!(pool.stats().pooled, 1);
        let memory = pool.checkout(other.block_count());
        let stats = pool.stats();
        assert_eq!(stats.pooled, 1, "the pooled buffer stayed: {stats:?}");
        assert_eq!(stats.reused, 0);
        drop(memory);
    }

    #[test]
    fn an_empty_pool_allocates_instead_of_waiting() {
        let pool = Argon2MemoryPool::new(16, 1);
        let first = pool.checkout(16);
        let second = pool.checkout(16);
        let stats = pool.stats();
        assert_eq!((stats.allocated, stats.reused), (2, 0));
        drop(first);
        drop(second);
        let stats = pool.stats();
        assert_eq!(stats.pooled, 1, "capacity 1 keeps one: {stats:?}");
        assert_eq!((stats.returned, stats.discarded), (1, 1));
    }

    #[test]
    fn the_pool_never_holds_more_than_its_capacity_under_concurrency() {
        const THREADS: usize = 12;
        const CAPACITY: usize = 3;
        let params = params(64, 1, 1, None);
        let pool = Arc::new(Argon2MemoryPool::new(params.block_count(), CAPACITY));
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|i| {
                let (pool, barrier, params) = (pool.clone(), barrier.clone(), params.clone());
                std::thread::spawn(move || {
                    for round in 0..5_u8 {
                        let memory = pool.checkout(params.block_count());
                        barrier.wait();
                        drop(memory);
                        barrier.wait();
                        let password = [u8::try_from(i).expect("small"), round];
                        let phc = pooled_hash(
                            &pool,
                            Version::V0x13,
                            &params,
                            &password,
                            &salt(b"0123456789abcdef"),
                        );
                        assert!(pooled_check(&pool, &password, &phc));
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("thread");
        }
        let stats = pool.stats();
        assert!(
            stats.peak_pooled <= CAPACITY,
            "peak above capacity: {stats:?}"
        );
        assert_eq!(
            stats.pooled, CAPACITY,
            "the pool filled to its capacity: {stats:?}"
        );
        let checkouts = stats.allocated + stats.reused;
        assert_eq!(checkouts, (THREADS * 5 * 3) as u64, "{stats:?}");
        assert_eq!(stats.returned + stats.discarded, checkouts, "{stats:?}");
        assert!(stats.reused > 0, "{stats:?}");
        assert!(pool.pooled_buffers_are_zeroed());
    }

    #[test]
    fn configure_drops_the_buffers_that_no_longer_fit() {
        let pool = Argon2MemoryPool::new(16, 4);
        let held: Vec<_> = (0..4).map(|_| pool.checkout(16)).collect();
        drop(held);
        assert_eq!(pool.stats().pooled, 4);

        pool.configure(16, 2);
        assert_eq!(pool.stats().pooled, 2, "trimmed to the new capacity");

        pool.configure(32, 2);
        let stats = pool.stats();
        assert_eq!((stats.pooled, stats.block_count), (0, 32), "{stats:?}");
        let _ = pool.checkout(32);
        assert_eq!(pool.stats().pooled, 1);
    }

    #[test]
    fn debug_shows_no_buffer_contents() {
        let pool = Argon2MemoryPool::new(8, 1);
        {
            let mut memory = pool.checkout(8);
            memory.blocks_mut()[0].as_mut()[0] = 0x5eed_5eed_5eed_5eed;
        }
        let debug = format!("{pool:?}");
        assert!(!debug.contains("Block"), "{debug}");
        assert!(!debug.to_lowercase().contains("5eed"), "{debug}");
        assert!(
            !debug.contains(&0x5eed_5eed_5eed_5eed_u64.to_string()),
            "{debug}"
        );
    }

    mod proptests {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #[test]
            fn pooled_argon2_matches_the_crate(
                m in 8_u32..=192,
                t in 1_u32..=3,
                p in 1_u32..=4,
                output_len in 10_usize..=64,
                old_version in any::<bool>(),
                password in proptest::collection::vec(any::<u8>(), 0..48),
                wrong in proptest::collection::vec(any::<u8>(), 0..48),
                salt_bytes in proptest::collection::vec(any::<u8>(), 8..=32),
            ) {
                let params = params(m.max(8 * p), t, p, Some(output_len));
                let version = if old_version { Version::V0x10 } else { Version::V0x13 };
                let salt = salt(&salt_bytes);
                let pool = Argon2MemoryPool::new(params.block_count(), 1);

                let reference = reference_hash(version, &params, &password, &salt);
                prop_assert_eq!(&pooled_hash(&pool, version, &params, &password, &salt), &reference);
                prop_assert_eq!(&pooled_hash(&pool, version, &params, &password, &salt), &reference);

                prop_assert!(pooled_check(&pool, &password, &reference));
                prop_assert_eq!(
                    pooled_check(&pool, &wrong, &reference),
                    reference_check(&wrong, &reference)
                );
            }
        }
    }
}
