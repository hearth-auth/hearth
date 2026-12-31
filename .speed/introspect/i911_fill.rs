use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let engine = EmbeddedStorageEngine::open(StorageConfig::dev(a[1].clone().into())).expect("open");
    let users = |realm: &RealmId| {
        let mut n = 0u64;
        engine.visit_keys(realm, b"usr:", b"usr;", &mut |_| { n += 1; std::ops::ControlFlow::Continue(()) }).expect("count");
        n
    };
    let realm = if a[2] == "largest" {
        engine.list_realms().expect("realms").into_iter().max_by_key(users).expect("a realm")
    } else {
        a[2].parse().expect("realm")
    };
    let rows: u64 = a[3].parse().expect("rows");
    let key = |i: u64| {
        let mut k = b"usr:srch:ob:".to_vec();
        k.extend_from_slice(&i.to_be_bytes());
        k.extend_from_slice(&[0x5A; 16]);
        k
    };
    for s in (0..rows).step_by(2048) {
        let puts: Vec<_> = (s..rows.min(s + 2048)).map(|i| (key(i), Vec::new())).collect();
        engine.put_batch(&realm, &puts).expect("put");
    }
    engine.flush_memtable().expect("flush");
    for s in (0..rows).step_by(2048) {
        let d: Vec<_> = (s..rows.min(s + 2048)).map(key).collect();
        engine.write_batch(&realm, &[], &d).expect("delete");
    }
    engine.flush_memtable().expect("flush");
    while engine.compact_partial().expect("compact") > 0 {}
    let t = std::time::Instant::now();
    engine.visit_keys(&realm, b"usr:srch:ob:", b"usr:srch:ob;", &mut |_| std::ops::ControlFlow::Continue(())).expect("walk");
    println!("walk of the filled store {:?}", t.elapsed());
}
