use std::ops::ControlFlow;
use std::time::Instant;

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const PREFIX: &[u8] = b"usr:srch:ob:";
const END: &[u8] = b"usr:srch:ob;";
const BATCH: u64 = 1_024;

fn key(i: u64) -> Vec<u8> {
    let mut key = PREFIX.to_vec();
    key.extend_from_slice(&i.to_be_bytes());
    key.extend_from_slice(&[0x5A; 16]);
    key
}

fn walk_ms(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Result<f64, String> {
    let started = Instant::now();
    let mut live = 0u64;
    engine
        .visit_keys(realm, PREFIX, END, &mut |_| {
            live += 1;
            ControlFlow::Continue(())
        })
        .map_err(|e| e.to_string())?;
    let ms = started.elapsed().as_secs_f64() * 1e3;
    if live == 0 {
        Ok(ms)
    } else {
        Err(format!("{live} deleted rows are back"))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let given: Vec<u64> = std::env::args()
        .skip(1)
        .map(|a| a.parse())
        .collect::<Result<_, _>>()?;
    let sizes = if given.is_empty() {
        vec![10_000, 100_000, 1_000_000]
    } else {
        given
    };
    println!("  deleted rows   walk 1 ms   walk 2 ms   walk 3 ms");
    for rows in sizes {
        let dir = tempfile::tempdir()?;
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config)?;
        let realm = RealmId::generate();
        for start in (0..rows).step_by(usize::try_from(BATCH)?) {
            let puts: Vec<_> = (start..rows.min(start + BATCH))
                .map(|i| (key(i), Vec::new()))
                .collect();
            engine.put_batch(&realm, &puts)?;
        }
        engine.flush_memtable()?;
        for start in (0..rows).step_by(usize::try_from(BATCH)?) {
            let deletes: Vec<_> = (start..rows.min(start + BATCH)).map(key).collect();
            engine.write_batch(&realm, &[], &deletes)?;
        }
        engine.flush_memtable()?;
        let walks = [
            walk_ms(&engine, &realm)?,
            walk_ms(&engine, &realm)?,
            walk_ms(&engine, &realm)?,
        ];
        println!(
            "{rows:>14} {:>11.1} {:>11.1} {:>11.1}",
            walks[0], walks[1], walks[2]
        );
    }
    Ok(())
}
