use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

#[test]
fn simulation_delete_racing_hot_tier_fill_stays_deleted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let config = StorageConfig::dev(dir.path().to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));

    engine.put(&realm, b"cred:token", b"live").expect("put");

    let (parked_tx, parked_rx) = mpsc::channel::<()>();
    let (resume_tx, resume_rx) = mpsc::channel::<()>();
    let resume_rx = Mutex::new(resume_rx);
    let fired = AtomicBool::new(false);
    engine.set_pre_promote_hook(Arc::new(move || {
        if fired.swap(true, Ordering::SeqCst) {
            return;
        }
        parked_tx.send(()).expect("signal parked");
        let _ = resume_rx.lock().expect("resume rx lock").recv();
    }));

    let reader = {
        let engine = Arc::clone(&engine);
        let realm = realm.clone();
        std::thread::spawn(move || engine.get(&realm, b"cred:token").expect("get"))
    };

    parked_rx.recv().expect("reader reaches the fill point");

    engine.delete(&realm, b"cred:token").expect("delete");

    resume_tx.send(()).expect("resume reader");
    let read_before_delete = reader.join().expect("reader thread");

    assert_eq!(read_before_delete.as_deref(), Some(b"live" as &[u8]));

    for attempt in 0..3 {
        assert_eq!(
            engine.get(&realm, b"cred:token").expect("get"),
            None,
            "deleted key served from a stale hot-tier fill on read {attempt} (audit §4.21#3)"
        );
    }
}

#[test]
fn simulation_update_racing_hot_tier_fill_serves_new_value() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let config = StorageConfig::dev(dir.path().to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));

    engine.put(&realm, b"cred:token", b"v1").expect("put");

    let (parked_tx, parked_rx) = mpsc::channel::<()>();
    let (resume_tx, resume_rx) = mpsc::channel::<()>();
    let resume_rx = Mutex::new(resume_rx);
    let fired = AtomicBool::new(false);
    engine.set_pre_promote_hook(Arc::new(move || {
        if fired.swap(true, Ordering::SeqCst) {
            return;
        }
        parked_tx.send(()).expect("signal parked");
        let _ = resume_rx.lock().expect("resume rx lock").recv();
    }));

    let reader = {
        let engine = Arc::clone(&engine);
        let realm = realm.clone();
        std::thread::spawn(move || engine.get(&realm, b"cred:token").expect("get"))
    };

    parked_rx.recv().expect("reader reaches the fill point");

    engine.put(&realm, b"cred:token", b"v2").expect("put v2");

    resume_tx.send(()).expect("resume reader");
    let read_before_update = reader.join().expect("reader thread");
    assert_eq!(read_before_update.as_deref(), Some(b"v1" as &[u8]));

    for attempt in 0..3 {
        assert_eq!(
            engine.get(&realm, b"cred:token").expect("get").as_deref(),
            Some(b"v2" as &[u8]),
            "updated key served a stale hot-tier fill on read {attempt} (audit §4.21#3)"
        );
    }
}
