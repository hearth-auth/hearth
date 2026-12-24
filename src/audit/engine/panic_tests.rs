use super::*;
use crate::storage::{EmbeddedStorageEngine, StorageConfig};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Default)]
struct ClockThatPanics(AtomicBool);

impl Clock for ClockThatPanics {
    fn now(&self) -> Timestamp {
        assert!(!self.0.load(Ordering::SeqCst), "the write panics");
        Timestamp::from_micros(1_000_000)
    }
}

#[test]
fn an_append_that_panics_does_not_stop_the_audit_log_of_the_realm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    );
    let clock = Arc::new(ClockThatPanics::default());
    let audit = EmbeddedAuditEngine::new(storage, Arc::clone(&clock) as Arc<dyn Clock>);
    let realm = RealmId::generate();
    let request = CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "user_123".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "user_456".to_string(),
        metadata: None,
    };
    audit.append(&request).expect("append");

    clock.0.store(true, Ordering::SeqCst);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        audit.append(&request).map(|_| ())
    }));
    clock.0.store(false, Ordering::SeqCst);
    assert!(audit.realm_chain_lock(&realm).is_poisoned());
    let reason = panicked.expect_err("the write panics");
    assert_eq!(reason.downcast_ref(), Some(&"the write panics"));

    audit.append(&request).expect("append after the panic");
    assert_eq!(audit.count_events(&realm).expect("count"), 2);
    assert!(
        audit.verify_integrity(&realm, None, None).expect("verify"),
        "the chain must go on from the last stored event"
    );
}
