use std::collections::BTreeMap;

use super::*;

fn rng(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn key(i: u64) -> Vec<u8> {
    format!("k{i:05}").into_bytes()
}

#[test]
fn random_walks_agree_with_a_model() {
    const KEYS: u64 = 6_000;
    let mut skipped_files = 0u64;
    for seed in 1..=40u64 {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        let mut model: BTreeMap<Vec<u8>, ()> = BTreeMap::new();
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let ranges: Vec<(u64, u64)> = vec![
            (0, KEYS),
            (0, 3_000),
            (3_000, KEYS),
            (2_000, 5_000),
            (1_500, 4_500),
        ];
        for step in 0..60 {
            match rng(&mut s) % 10 {
                0 | 1 => {
                    let from = rng(&mut s) % KEYS;
                    let to = (from + rng(&mut s) % 3_000).min(KEYS);
                    let puts: Vec<_> = (from..to).map(|i| (key(i), b"v".to_vec())).collect();
                    engine.put_batch(&realm, &puts).expect("puts");
                    model.extend(puts.into_iter().map(|(k, _)| (k, ())));
                }
                2..=4 => {
                    let from = rng(&mut s) % KEYS;
                    let to = (from + 1_000 + rng(&mut s) % 5_000).min(KEYS);
                    let deletes: Vec<_> = (from..to).map(key).collect();
                    engine.write_batch(&realm, &[], &deletes).expect("deletes");
                    for k in &deletes {
                        model.remove(k);
                    }
                }
                5 => {
                    let k = key(rng(&mut s) % KEYS);
                    engine.put(&realm, &k, b"v").expect("put");
                    model.insert(k, ());
                }
                6 | 7 => engine.flush_memtable().expect("flush"),
                8 => {
                    engine.compact_partial().expect("partial");
                }
                _ => {
                    engine.compact_ssts(2).expect("full");
                }
            }
            for (from, to) in &ranges {
                let (from, to) = (key(*from), key(*to));
                let range = (realm.clone(), from.clone(), to.clone());
                let files = engine.sst_readers.load_full();
                let noted = engine.dead_ranges.noted(&range);
                skipped_files += (files.len() - files_to_read(noted.as_ref(), &files)) as u64;
                let want: Vec<_> = model
                    .range(from.clone()..to.clone())
                    .map(|(k, ())| k.clone())
                    .collect();
                let got = visited_keys(&engine, &realm, &from, &to);
                assert!(got == want, "seed {seed} step {step}: {from:?}..{to:?}");
            }
        }
    }
    assert!(
        skipped_files > 1_000,
        "the notes were used: {skipped_files}"
    );
}

#[test]
fn walks_during_writes_flushes_and_merges_miss_no_live_row() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let (_dir, engine) = setup_engine();
    let engine = Arc::new(engine);
    let realm = RealmId::generate();
    let (stop, walks) = (AtomicBool::new(false), AtomicU64::new(0));
    let (from, to) = (b"k".to_vec(), b"l".to_vec());
    let live_from = AtomicU64::new(0);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for round in 0..150u64 {
                let base = round * 1_500;
                let puts: Vec<_> = (base..base + 1_500)
                    .map(|i| (format!("k{i:08}").into_bytes(), b"v".to_vec()))
                    .collect();
                engine.put_batch(&realm, &puts).expect("puts");
                let keep = format!("k{:08}", base + 1_499).into_bytes();
                let deletes: Vec<_> = puts
                    .into_iter()
                    .map(|(k, _)| k)
                    .filter(|k| *k != keep)
                    .collect();
                engine.write_batch(&realm, &[], &deletes).expect("deletes");
                live_from.store(round + 1, Ordering::SeqCst);
            }
            stop.store(true, Ordering::SeqCst);
        });
        scope.spawn(|| {
            let mut n = 0u32;
            while !stop.load(Ordering::SeqCst) {
                engine.flush_memtable().expect("flush");
                n += 1;
                if n % 3 == 0 {
                    engine.compact_partial().expect("partial");
                }
                if n % 20 == 0 {
                    engine.compact_ssts(2).expect("full");
                }
            }
        });
        for _ in 0..2 {
            scope.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    let rounds = live_from.load(Ordering::SeqCst);
                    let got: std::collections::BTreeSet<_> =
                        visited_keys(&engine, &realm, &from, &to)
                            .into_iter()
                            .collect();
                    for round in 0..rounds {
                        let k = format!("k{:08}", round * 1_500 + 1_499).into_bytes();
                        assert!(got.contains(&k), "round {round} of {rounds} is hidden");
                    }
                    walks.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert!(walks.load(Ordering::SeqCst) > 20);
}
