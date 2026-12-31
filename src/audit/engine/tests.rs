use super::*;
use crate::core::{FakeClock, RealmId, Timestamp};
use crate::storage::{EmbeddedStorageEngine, StorageConfig};
use std::sync::Arc;

mod break_place;
mod import;

fn fixture_event(realm_id: RealmId) -> AuditEvent {
    AuditEvent {
        id: AuditEventId::generate(),
        realm_id,
        actor: "user_123".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "user_456".to_string(),
        timestamp: Timestamp::from_micros(1_700_000_000_000_000),
        metadata: None,
        integrity_hash: String::new(),
    }
}

#[test]
fn integrity_tag_match_is_accepted() {
    let tag =
        EmbeddedAuditEngine::compute_hmac_hash(b"k", "anchor", &fixture_event(RealmId::generate()));
    let stored = tag.clone();
    assert!(integrity_tag_matches(&stored, &tag));
}

#[test]
fn integrity_tag_same_length_mismatch_is_rejected() {
    let tag = "a".repeat(64);
    let forged = format!("{}b", "a".repeat(63));
    assert!(!integrity_tag_matches(&forged, &tag));
}

#[test]
fn integrity_tag_different_length_is_rejected() {
    let tag = "a".repeat(64);
    assert!(!integrity_tag_matches(&"a".repeat(63), &tag));
    assert!(!integrity_tag_matches(&"a".repeat(65), &tag));
    assert!(!integrity_tag_matches("", &tag));
}

#[test]
fn first_broken_link_flags_a_substituted_tag_of_any_length() {
    let key = b"chain-key";
    let realm = RealmId::generate();
    let mut events = Vec::new();
    let mut prev = "anchor".to_string();
    for _ in 0..3 {
        let mut e = fixture_event(realm.clone());
        e.integrity_hash = EmbeddedAuditEngine::compute_hmac_hash(key, &prev, &e);
        prev.clone_from(&e.integrity_hash);
        events.push(e);
    }
    assert_eq!(first_broken_link(&events, key, "anchor"), None);

    let real = events[1].integrity_hash.clone();
    let flipped_last = if real.ends_with('0') { '1' } else { '0' };
    let same_len = format!("{}{flipped_last}", &real[..real.len() - 1]);
    for forged in [
        same_len,
        real[..real.len() - 1].to_string(),
        format!("{real}0"),
    ] {
        let mut tampered = events.clone();
        tampered[1].integrity_hash = forged;
        assert_eq!(first_broken_link(&tampered, key, "anchor"), Some(1));
    }
}

fn setup() -> (EmbeddedAuditEngine, RealmId) {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let engine =
        EmbeddedAuditEngine::new(storage as Arc<dyn StorageEngine>, clock as Arc<dyn Clock>);
    let realm_id = RealmId::generate();
    (engine, realm_id)
}

fn known_realms_engine() -> (
    tempfile::TempDir,
    EmbeddedAuditEngine,
    Arc<EmbeddedStorageEngine>,
) {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        clock as Arc<dyn Clock>,
    )
    .with_known_realms_only();
    (temp_dir, engine, storage)
}

fn event_for(realm_id: &RealmId) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: "anonymous".to_string(),
        action: AuditAction::AbuseDetected,
        resource_type: "credential".to_string(),
        resource_id: "unknown".to_string(),
        metadata: None,
    }
}

#[test]
fn known_realms_only_refuses_an_event_for_an_unknown_realm() {
    let (_dir, engine, storage) = known_realms_engine();
    let unknown = RealmId::generate();

    let err = engine
        .append(&event_for(&unknown))
        .expect_err("an event for an unknown realm must be refused");

    assert!(matches!(err, AuditError::UnknownRealm), "got {err}");
    assert!(
        engine
            .chain_locks
            .lock()
            .expect("chain_locks poisoned")
            .is_empty(),
        "no chain lock may be created for an unknown realm"
    );
    assert!(
        engine
            .hmac_key_cache
            .lock()
            .expect("hmac_key_cache poisoned")
            .is_empty(),
        "no HMAC key may be cached for an unknown realm"
    );
    assert!(
        storage
            .get(&unknown, &keys::audit_hmac_key())
            .expect("storage get")
            .is_none(),
        "no HMAC key may be stored for an unknown realm"
    );
}

#[test]
fn a_realm_that_a_snapshot_deleted_takes_no_more_events() {
    let (_dir, engine, storage) = known_realms_engine();
    let realm = RealmId::generate();
    let (system, row) = (RealmId::system(), crate::core::encode_realm_id(&realm));
    storage.put(&system, &row, b"{}").expect("a realm");
    engine.append(&event_for(&realm)).expect("a known realm");
    storage.delete(&system, &row).expect("the realm goes");

    engine.on_replicated_snapshot();

    let refused = engine.append(&event_for(&realm));
    assert!(matches!(refused, Err(AuditError::UnknownRealm)));
}

#[test]
fn known_realms_only_appends_for_a_stored_realm_and_the_system_realm() {
    let (_dir, engine, storage) = known_realms_engine();
    let system = RealmId::system();
    let realm = RealmId::generate();
    storage
        .put(
            &system,
            &crate::core::encode_realm_id(&realm),
            b"realm record",
        )
        .expect("store realm record");

    engine
        .append(&event_for(&realm))
        .expect("an event for a stored realm is appended");
    engine
        .append(&event_for(&system))
        .expect("an event for the system realm is appended");
    assert_eq!(
        engine
            .query(&AuditQuery::for_realm(realm.clone()))
            .expect("query")
            .len(),
        1,
        "the stored realm's event must be readable"
    );
}

fn setup_with_clock() -> (EmbeddedAuditEngine, RealmId, Arc<FakeClock>) {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let engine = EmbeddedAuditEngine::new(
        storage as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let realm_id = RealmId::generate();
    (engine, realm_id, clock)
}

fn two_engines_over_one_store() -> (
    EmbeddedAuditEngine,
    EmbeddedAuditEngine,
    RealmId,
    tempfile::TempDir,
) {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let a = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let b = EmbeddedAuditEngine::new(storage as Arc<dyn StorageEngine>, clock as Arc<dyn Clock>);
    (a, b, RealmId::generate(), temp_dir)
}

fn append_n(engine: &EmbeddedAuditEngine, realm_id: &RealmId, n: usize) {
    for _ in 0..n {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "system".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: uuid::Uuid::new_v4().to_string(),
                metadata: None,
            })
            .expect("append");
    }
}

#[test]
fn a_replicated_chain_head_invalidates_this_node_s_cached_head() {
    let (a, b, realm_id, _dir) = two_engines_over_one_store();

    append_n(&a, &realm_id, 2);
    append_n(&b, &realm_id, 5);

    a.on_replicated_row(&realm_id, &keys::chain_head_key());

    append_n(&a, &realm_id, 1);

    assert!(
        a.verify_integrity(&realm_id, None, None)
            .expect("verify_integrity"),
        "the chain does not verify: the event A appended after regaining leadership \
             chained off a ChainHead five events stale, forking the HMAC chain and \
             re-using sequence numbers that were already taken (task 26.47)"
    );
    assert_eq!(
        a.count_events(&realm_id).expect("count_events"),
        8,
        "every appended event must survive exactly once"
    );
}

#[test]
fn a_snapshot_install_drops_every_cached_chain_head() {
    let (a, b, realm_id, _dir) = two_engines_over_one_store();

    append_n(&a, &realm_id, 2);
    append_n(&b, &realm_id, 5);

    a.on_replicated_snapshot();
    append_n(&a, &realm_id, 1);

    assert!(
        a.verify_integrity(&realm_id, None, None)
            .expect("verify_integrity"),
        "a cached ChainHead survived a snapshot install (task 26.47)"
    );
}

#[test]
fn append_event_returns_correct_fields() {
    let (engine, realm_id) = setup();

    let request = CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: "user_abc".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "user_xyz".to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({"ip": "10.0.0.1"}),
        )),
    };

    let event = engine.append(&request).expect("append");

    assert_eq!(event.realm_id, realm_id);
    assert_eq!(event.actor, "user_abc");
    assert_eq!(event.action, AuditAction::UserCreated);
    assert_eq!(event.resource_type, "user");
    assert_eq!(event.resource_id, "user_xyz");
    assert_eq!(event.timestamp, Timestamp::from_micros(1_000_000));
    assert!(event.metadata.is_some(), "metadata should be preserved");
    assert!(
        !event.integrity_hash.is_empty(),
        "integrity hash must be set"
    );
    assert_ne!(*event.id.as_uuid(), uuid::Uuid::nil());
}

#[test]
fn append_multiple_events_returns_ordered_by_time() {
    let (engine, realm_id, clock) = setup_with_clock();

    let r1 = CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: "user_a".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "u1".to_string(),
        metadata: None,
    };
    let e1 = engine.append(&r1).expect("append 1");

    clock.advance(1_000_000);

    let r2 = CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: "user_b".to_string(),
        action: AuditAction::SessionCreated,
        resource_type: "session".to_string(),
        resource_id: "s1".to_string(),
        metadata: None,
    };
    let e2 = engine.append(&r2).expect("append 2");

    assert!(e2.timestamp > e1.timestamp, "second event should be later");
}

#[test]
fn events_are_persistent_and_immutable() {
    let (engine, realm_id) = setup();

    let request = CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: "admin".to_string(),
        action: AuditAction::RealmCreated,
        resource_type: "realm".to_string(),
        resource_id: "t1".to_string(),
        metadata: None,
    };
    let event = engine.append(&request).expect("append");

    let query = AuditQuery {
        realm_id: realm_id.clone(),
        ..AuditQuery::for_realm(realm_id.clone())
    };
    let events = engine.query(&query).expect("query");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, event.id);
}

#[test]
fn query_by_time_range() {
    let (engine, realm_id, clock) = setup_with_clock();

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "a".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            metadata: None,
        })
        .expect("append");

    clock.advance(2_000_000);

    let e2 = engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "b".to_string(),
            action: AuditAction::SessionCreated,
            resource_type: "session".to_string(),
            resource_id: "s1".to_string(),
            metadata: None,
        })
        .expect("append");

    clock.advance(2_000_000);

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "c".to_string(),
            action: AuditAction::TokenIssued,
            resource_type: "token".to_string(),
            resource_id: "t1".to_string(),
            metadata: None,
        })
        .expect("append");

    let query = AuditQuery {
        realm_id: realm_id.clone(),
        start_time: Some(Timestamp::from_micros(2_000_000)),
        end_time: Some(Timestamp::from_micros(4_000_000)),
        ..AuditQuery::for_realm(realm_id.clone())
    };
    let results = engine.query(&query).expect("query");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].id, e2.id);
}

#[test]
fn query_by_actor() {
    let (engine, realm_id, clock) = setup_with_clock();

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "alice".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            metadata: None,
        })
        .expect("append");

    clock.advance(1_000_000);

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "bob".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u2".to_string(),
            metadata: None,
        })
        .expect("append");

    clock.advance(1_000_000);

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "alice".to_string(),
            action: AuditAction::SessionCreated,
            resource_type: "session".to_string(),
            resource_id: "s1".to_string(),
            metadata: None,
        })
        .expect("append");

    let query = AuditQuery {
        realm_id: realm_id.clone(),
        actor: Some("alice".to_string()),
        ..AuditQuery::for_realm(realm_id.clone())
    };
    let results = engine.query(&query).expect("query");
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|e| e.actor == "alice"));
}

#[test]
fn query_by_action_type() {
    let (engine, realm_id, clock) = setup_with_clock();

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "a".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            metadata: None,
        })
        .expect("append");

    clock.advance(1_000_000);

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "b".to_string(),
            action: AuditAction::SessionCreated,
            resource_type: "session".to_string(),
            resource_id: "s1".to_string(),
            metadata: None,
        })
        .expect("append");

    clock.advance(1_000_000);

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "c".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u2".to_string(),
            metadata: None,
        })
        .expect("append");

    let query = AuditQuery {
        realm_id: realm_id.clone(),
        action: Some(AuditAction::UserCreated),
        ..AuditQuery::for_realm(realm_id.clone())
    };
    let results = engine.query(&query).expect("query");
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|e| e.action == AuditAction::UserCreated));
}

#[test]
fn query_with_limit() {
    let (engine, realm_id, clock) = setup_with_clock();

    for i in 0..5 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "a".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
        clock.advance(1_000_000);
    }

    let query = AuditQuery {
        realm_id: realm_id.clone(),
        limit: Some(3),
        ..AuditQuery::for_realm(realm_id.clone())
    };
    let results = engine.query(&query).expect("query");
    assert_eq!(results.len(), 3);
}

#[test]
fn events_scoped_to_realm() {
    let (engine, realm_a) = setup();
    let realm_b = RealmId::generate();

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_a.clone(),
            actor: "a".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            metadata: None,
        })
        .expect("append to A");

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_b.clone(),
            actor: "b".to_string(),
            action: AuditAction::SessionCreated,
            resource_type: "session".to_string(),
            resource_id: "s1".to_string(),
            metadata: None,
        })
        .expect("append to B");

    let results_a = engine
        .query(&AuditQuery::for_realm(realm_a.clone()))
        .expect("query A");
    assert_eq!(results_a.len(), 1);
    assert_eq!(results_a[0].realm_id, realm_a);
    assert_eq!(results_a[0].actor, "a");

    let results_b = engine
        .query(&AuditQuery::for_realm(realm_b.clone()))
        .expect("query B");
    assert_eq!(results_b.len(), 1);
    assert_eq!(results_b[0].realm_id, realm_b);
    assert_eq!(results_b[0].actor, "b");
}

#[test]
fn integrity_hash_chain_is_valid() {
    let (engine, realm_id, clock) = setup_with_clock();

    for i in 0..5 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
        clock.advance(1_000_000);
    }

    let valid = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(valid, "hash chain should be valid");
}

#[test]
fn different_events_produce_different_hashes() {
    let (engine, realm_id, clock) = setup_with_clock();

    let e1 = engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "alice".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            metadata: None,
        })
        .expect("append 1");

    clock.advance(1_000_000);

    let e2 = engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "bob".to_string(),
            action: AuditAction::SessionCreated,
            resource_type: "session".to_string(),
            resource_id: "s1".to_string(),
            metadata: None,
        })
        .expect("append 2");

    assert_ne!(
        e1.integrity_hash, e2.integrity_hash,
        "different events should have different hashes"
    );
}

#[test]
fn hash_chain_survives_restart() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let realm_id = RealmId::generate();

    {
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );

        for i in 0..3_u32 {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append before restart");
            clock.advance(1_000_000);
        }
    }

    let config2 = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage2 = Arc::new(EmbeddedStorageEngine::open(config2).expect("storage2"));
    let engine2 = EmbeddedAuditEngine::new(
        Arc::clone(&storage2) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );

    for i in 3..6_u32 {
        engine2
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append after restart");
        clock.advance(1_000_000);
    }

    let valid = engine2
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(valid, "hash chain must survive a server restart");
}

#[test]
fn same_microsecond_burst_verifies_clean() {
    let (engine, realm_id) = setup();

    for i in 0..40_u32 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
    }

    let valid = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(
        valid,
        "same-microsecond burst must verify cleanly (deterministic order)"
    );

    let q1 = engine
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("query 1");
    assert_eq!(q1.len(), 40);
}

#[test]
fn chain_verifies_after_retention_prune() {
    let (engine, realm_id, clock) = setup_with_clock();

    let mut timestamps = Vec::new();
    for i in 0..6_u32 {
        let e = engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
        timestamps.push(e.timestamp);
        clock.advance(1_000_000);
    }

    let cutoff = Timestamp::from_micros(timestamps[3].as_micros());
    let pruned = engine.prune_before(&realm_id, cutoff).expect("prune");
    assert_eq!(pruned, 3, "three oldest events should be pruned");

    let valid = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(valid, "chain must re-anchor and verify after a prune");

    let remaining = engine
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("query");
    assert_eq!(remaining.len(), 3);

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "post_prune".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u_new".to_string(),
            metadata: None,
        })
        .expect("append after prune");
    let valid_after = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(valid_after, "chain must stay valid appending after a prune");
}

#[test]
fn tail_truncation_detected_against_persisted_head() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let realm_id = RealmId::generate();

    for i in 0..5_u32 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
        clock.advance(1_000_000);
    }

    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));

    let prefix = keys::event_scan_prefix();
    let end = keys::prefix_end(&prefix);
    let entries = storage.scan(&realm_id, &prefix, &end).expect("scan");
    let newest_key = entries.last().expect("at least one event").key.clone();
    storage
        .delete(&realm_id, &newest_key)
        .expect("delete newest event");

    let valid = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(!valid, "tail truncation must be detected against the head");
}

#[test]
fn deleting_the_chain_head_with_the_events_is_detected() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let realm_id = RealmId::generate();

    for i in 0..5_u32 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
        clock.advance(1_000_000);
    }
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));

    let prefix = b"audit:".to_vec();
    let end = keys::prefix_end(&prefix);
    for entry in storage.scan(&realm_id, &prefix, &end).expect("scan") {
        storage.delete(&realm_id, &entry.key).expect("delete");
    }

    let valid = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(!valid, "a fully erased audit log must not verify clean");
}

#[test]
fn deleting_only_the_chain_head_is_detected() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let realm_id = RealmId::generate();

    for i in 0..3_u32 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
        clock.advance(1_000_000);
    }

    storage
        .delete(&realm_id, &keys::chain_head_key())
        .expect("delete head");

    let valid = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(!valid, "a missing chain head must not verify clean");
}

#[test]
fn a_realm_with_no_audit_events_verifies_clean() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );

    let valid = engine
        .verify_integrity(&RealmId::generate(), None, None)
        .expect("verify");
    assert!(
        valid,
        "a realm with no audit chain has nothing to contradict"
    );

    append_n(&engine, &RealmId::generate(), 1);
    let beside_a_chain = engine.verify_integrity(&RealmId::generate(), None, None);
    assert!(
        beside_a_chain.expect("verify"),
        "the chain of another realm"
    );
}

#[test]
fn forged_chain_head_is_rejected() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let realm_id = RealmId::generate();

    for i in 0..3_u32 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
        clock.advance(1_000_000);
    }

    let forged = serde_json::json!({
        "anchor": GENESIS_HASH,
        "last_hash": "deadbeef",
        "seq": 99_u64,
        "count": 99_u64,
        "mac": "00",
    });
    let forged_bytes = serde_json::to_vec(&forged).expect("serialize forged head");
    storage
        .put(&realm_id, &keys::chain_head_key(), &forged_bytes)
        .expect("overwrite head");

    let valid = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(!valid, "a head with an invalid MAC must be rejected");
}

#[test]
fn tampered_event_value_detected_by_hash_chain() {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let realm_id = RealmId::generate();

    for i in 0..3_u32 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
        clock.advance(1_000_000);
    }

    assert!(
        engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"),
        "baseline chain must be valid"
    );

    let prefix = keys::event_scan_prefix();
    let end = keys::prefix_end(&prefix);
    let entries = storage.scan(&realm_id, &prefix, &end).expect("scan");
    let first_key = entries.first().expect("at least one event").key.clone();

    let original_bytes = storage
        .get(&realm_id, &first_key)
        .expect("get")
        .expect("event exists");

    let mut event: AuditEvent = decode_event(&original_bytes).expect("deserialize event");
    event.actor = "attacker".to_string();
    let tampered_bytes = encode_event(&event).expect("serialize tampered event");

    storage
        .put(&realm_id, &first_key, &tampered_bytes)
        .expect("overwrite event");

    let valid = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(
        !valid,
        "tampered event value must be detected by the hash chain"
    );
}

#[test]
fn genesis_hash_for_empty_realm() {
    let (engine, realm_id) = setup();

    let event = engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "a".to_string(),
            action: AuditAction::RealmCreated,
            resource_type: "realm".to_string(),
            resource_id: "t1".to_string(),
            metadata: None,
        })
        .expect("append");

    assert_ne!(event.integrity_hash, "");
    let valid = engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(valid);
}

const ENGINE_KEK: [u8; 32] = [0x11; 32];
const OTHER_KEK: [u8; 32] = [0x22; 32];

fn kek_engine(storage: &Arc<EmbeddedStorageEngine>) -> EmbeddedAuditEngine {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    EmbeddedAuditEngine::new(
        Arc::clone(storage) as Arc<dyn StorageEngine>,
        clock as Arc<dyn Clock>,
    )
    .with_kek(Some(ENGINE_KEK))
}

fn kek_storage() -> (tempfile::TempDir, Arc<EmbeddedStorageEngine>, RealmId) {
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    (temp_dir, storage, RealmId::generate())
}

fn plant_chain_key(storage: &Arc<EmbeddedStorageEngine>, realm_id: &RealmId, bytes: &[u8]) {
    storage
        .put(realm_id, &keys::audit_hmac_key(), bytes)
        .expect("plant chain key");
}

#[test]
fn append_path_refuses_an_unenveloped_chain_key() {
    let (_dir, storage, realm_id) = kek_storage();
    plant_chain_key(&storage, &realm_id, &[0xAB; 32]);

    let err = kek_engine(&storage)
        .get_realm_hmac_key(&realm_id)
        .expect_err("an unenveloped chain key must be refused under a configured KEK");
    assert!(
        matches!(err, AuditError::Serialization { .. }),
        "unexpected error: {err:?}"
    );
}

#[test]
fn verify_path_refuses_an_unenveloped_chain_key() {
    let (_dir, storage, realm_id) = kek_storage();
    plant_chain_key(&storage, &realm_id, &[0xAB; 32]);

    let err = kek_engine(&storage)
        .peek_realm_hmac_key(&realm_id)
        .expect_err("an unenveloped chain key must be refused under a configured KEK");
    assert!(
        matches!(err, AuditError::Serialization { .. }),
        "unexpected error: {err:?}"
    );
}

#[test]
fn both_paths_refuse_a_chain_key_wrapped_under_another_kek() {
    let (_dir, storage, realm_id) = kek_storage();
    let foreign = crate::storage::kek::wrap_key(&[0xCD; 32], Some(&OTHER_KEK))
        .expect("wrap under the other KEK");
    plant_chain_key(&storage, &realm_id, &foreign);

    let engine = kek_engine(&storage);
    engine
        .get_realm_hmac_key(&realm_id)
        .expect_err("append path must refuse a foreign-KEK chain key");
    engine
        .peek_realm_hmac_key(&realm_id)
        .expect_err("verify path must refuse a foreign-KEK chain key");
}

#[test]
fn public_audit_surface_refuses_a_substituted_chain_key() {
    let (_dir, storage, realm_id) = kek_storage();
    plant_chain_key(&storage, &realm_id, &[0xAB; 32]);
    let engine = kek_engine(&storage);

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "a".to_string(),
            action: AuditAction::RealmCreated,
            resource_type: "realm".to_string(),
            resource_id: "t1".to_string(),
            metadata: None,
        })
        .expect_err("append must refuse a substituted chain key");
    engine
        .verify_integrity(&realm_id, None, None)
        .expect_err("verify_integrity must refuse a substituted chain key");
}

#[test]
fn a_properly_enveloped_chain_key_still_loads() {
    let (_dir, storage, realm_id) = kek_storage();
    let engine = kek_engine(&storage);

    let minted = engine.get_realm_hmac_key(&realm_id).expect("mint");
    let stored = storage
        .get(&realm_id, &keys::audit_hmac_key())
        .expect("get")
        .expect("chain key persisted");
    assert!(
        crate::storage::kek::is_enveloped(&stored),
        "a KEK-configured engine must persist the chain key enveloped"
    );

    let fresh = kek_engine(&storage);
    assert_eq!(fresh.get_realm_hmac_key(&realm_id).expect("reload"), minted);
    assert_eq!(
        kek_engine(&storage)
            .peek_realm_hmac_key(&realm_id)
            .expect("peek")
            .expect("chain key present"),
        minted
    );

    let (_dir2, storage2, realm2) = kek_storage();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let plain = EmbeddedAuditEngine::new(
        Arc::clone(&storage2) as Arc<dyn StorageEngine>,
        clock as Arc<dyn Clock>,
    );
    plant_chain_key(&storage2, &realm2, &[0xAB; 32]);
    assert_eq!(
        plain.get_realm_hmac_key(&realm2).expect("no-KEK load"),
        [0xAB; 32]
    );
}

#[test]
fn a_replicated_event_is_seen_after_a_panic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    );
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let here = EmbeddedAuditEngine::new(Arc::clone(&storage), clock.clone());
    let other_node = EmbeddedAuditEngine::new(storage, clock.clone());
    let realm = RealmId::generate();
    let request = CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "user_123".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "user_456".to_string(),
        metadata: None,
    };
    here.append(&request).expect("append");
    crate::core::panic_under(&here.chain_locks);

    clock.advance(1_000_000);
    other_node.append(&request).expect("append on another node");
    here.on_replicated_row(&realm, &keys::chain_head_key());
    clock.advance(1_000_000);
    here.append(&request).expect("append");

    assert_eq!(here.count_events(&realm).expect("count"), 3);
    assert!(
        here.verify_integrity(&realm, None, None).expect("verify"),
        "the chain must not fork"
    );
}

#[test]
fn a_time_before_1970_sorts_before_every_event() {
    let (engine, realm_id, clock) = setup_with_clock();
    clock.advance(-6_000_000);
    for _ in 0..3 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "actor".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u".to_string(),
                metadata: None,
            })
            .expect("append");
        clock.advance(10_000_000);
    }

    let long_ago = Timestamp::from_micros(-1);
    let since = AuditQuery {
        start_time: Some(long_ago),
        ..AuditQuery::for_realm(realm_id.clone())
    };
    assert_eq!(engine.query(&since).expect("query").len(), 3);
    let until = AuditQuery {
        end_time: Some(long_ago),
        ..AuditQuery::for_realm(realm_id.clone())
    };
    assert_eq!(engine.query(&until).expect("query").len(), 0);
    clock.advance(-20_000_000);
    assert_eq!(engine.prune_before(&realm_id, long_ago).expect("prune"), 0);
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));
}

#[test]
fn a_stored_retention_above_todays_limit_deletes_nothing() {
    let (engine, realm_id, clock) = setup_with_clock();
    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "actor".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u".to_string(),
            metadata: None,
        })
        .expect("append");
    let cutoff = crate::audit::retention_cutoff(u32::MAX, clock.now());
    assert_eq!(engine.prune_before(&realm_id, cutoff).expect("prune"), 0);
}

#[test]
fn the_configured_retention_of_the_system_realm_applies_only_there() {
    let (_dir, storage, _) = kek_storage();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(0)));
    let days = |configured: Option<u32>| {
        let engine = EmbeddedAuditEngine::new(Arc::clone(&storage) as _, Arc::clone(&clock) as _)
            .with_system_retention_days(configured);
        [RealmId::system(), RealmId::generate()].map(|realm| {
            let config = engine.get_retention_config(&realm).expect("retention");
            config.retention_days
        })
    };
    assert_eq!(days(None), [90, 90]);
    assert_eq!(days(Some(365)), [365, 90]);
    assert_eq!(days(Some(0)), [0, 90]);
}

#[test]
fn a_chain_head_that_was_moved_back_with_its_events_is_rejected() {
    let (_dir, storage, realm_id) = kek_storage();
    let engine = kek_engine(&storage);
    append_n(&engine, &realm_id, 3);
    let query = AuditQuery::for_realm(realm_id.clone());
    let kept = engine.query(&query).expect("query").remove(1);
    let events = keys::event_scan_prefix();
    let last = storage
        .scan(&realm_id, &events, &keys::prefix_end(&events))
        .expect("scan")
        .pop()
        .expect("last event");
    storage.delete(&realm_id, &last.key).expect("delete event");
    let head_key = keys::chain_head_key();
    let head = storage.get(&realm_id, &head_key).expect("get");
    let mut head: ChainHead = serde_json::from_slice(&head.expect("head")).expect("decode");
    head.seq -= 1;
    head.count -= 1;
    head.last_hash = kept.integrity_hash;
    let moved = serde_json::to_vec(&head).expect("encode");
    storage
        .put(&realm_id, &head_key, &moved)
        .expect("write head");

    let intact = kek_engine(&storage).verify_integrity(&realm_id, None, None);
    assert!(!intact.expect("verify"));
}

#[test]
fn events_without_any_other_row_of_their_chain_do_not_verify() {
    let (_dir, storage, realm_id) = kek_storage();
    append_n(&kek_engine(&storage), &realm_id, 2);
    let events = keys::event_scan_prefix();
    for row in storage.scan(&realm_id, &[], &[0xff; 8]).expect("scan") {
        if !row.key.starts_with(&events) {
            storage.delete(&realm_id, &row.key).expect("delete");
        }
    }
    let marker = keys::chain_anchor_key(&realm_id);
    let system = RealmId::system();
    assert!(storage.get(&system, &marker).expect("get").is_some());
    storage.delete(&system, &marker).expect("delete the marker");

    let engine = kek_engine(&storage);
    assert_eq!(engine.count_events(&realm_id).expect("count"), 2);
    let intact = engine.verify_integrity(&realm_id, None, None);
    assert!(!intact.expect("verify"));
}

#[test]
fn a_view_of_a_store_opens_the_chain_key_of_its_engine() {
    let (_dir, storage, realm_id) = kek_storage();
    let engine = kek_engine(&storage);
    append_n(&engine, &realm_id, 2);

    let view = engine.read_view(Arc::clone(&storage) as _).expect("view");

    let intact = view.verify_integrity(&realm_id, None, None);
    assert!(intact.expect("verify"));
    let key_of = |engine: &dyn AuditEngine| {
        let material = engine.export_chain_material(&realm_id).expect("material");
        material.expect("a chain").chain_key_b64
    };
    assert_eq!(key_of(&*view), key_of(&engine));
}

#[test]
fn a_realm_that_comes_back_after_it_was_forgotten_starts_a_new_chain() {
    let (_dir, storage, realm_id) = kek_storage();
    let engine = kek_engine(&storage);
    append_n(&engine, &realm_id, 2);
    for row in storage.scan(&realm_id, &[], &[0xff; 8]).expect("scan") {
        storage.delete(&realm_id, &row.key).expect("delete");
    }
    engine.forget_realm(&realm_id);

    append_n(&engine, &realm_id, 1);

    let after_restart = kek_engine(&storage);
    assert_eq!(after_restart.count_events(&realm_id).expect("count"), 1);
    let intact = after_restart.verify_integrity(&realm_id, None, None);
    assert!(intact.expect("verify"));
}

#[test]
fn every_filter_finds_each_matching_event_in_both_directions() {
    const DAY: i64 = 86_400_000_000;
    let (engine, realm_id, clock) = setup_with_clock();
    let began = clock.now();
    for n in 0..200_i64 {
        let event = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: format!("actor-{}", n % 2),
            action: [AuditAction::UserCreated, AuditAction::UserDeleted][usize::from(n % 3 == 0)]
                .clone(),
            resource_type: "user".to_string(),
            resource_id: n.to_string(),
            metadata: (n % 5 != 0).then(|| {
                crate::audit::AuditMetadata::of(&serde_json::json!({
                    "agent_id": format!("agent-{}", n % 4),
                    "tool": format!("tool-{}", n % 7),
                }))
            }),
        };
        engine.append(&event).expect("append");
        clock.advance(3 * DAY);
    }
    let all = AuditQuery::for_realm(realm_id);
    let stored = engine.query(&all).expect("query");
    assert_eq!(stored.len(), 200);
    let text = |event: &AuditEvent, key: &str| {
        let metadata = event.metadata.as_ref()?;
        metadata.get(key)?.as_str().map(str::to_string)
    };

    let day = |n: i64| Some(began.add_micros(n * DAY));
    let times = [
        (None, None),
        (day(300), None),
        (None, day(300)),
        (day(290), day(310)),
        (day(300), day(300)),
    ];
    for (start_time, end_time) in times {
        for filters in 0..16_u8 {
            let on = |bit: u8, value: &str| (filters & bit != 0).then(|| value.to_string());
            let query = AuditQuery {
                start_time,
                end_time,
                actor: on(1, "actor-1"),
                action: (filters & 2 != 0).then_some(AuditAction::UserCreated),
                agent_id: on(4, "agent-1"),
                tool: on(8, "tool-3"),
                ..all.clone()
            };
            let mut expected = stored.clone();
            expected.retain(|event| {
                start_time.is_none_or(|start| event.timestamp >= start)
                    && end_time.is_none_or(|end| event.timestamp < end)
                    && query.actor.as_ref().is_none_or(|a| *a == event.actor)
                    && query.action.as_ref().is_none_or(|a| *a == event.action)
                    && (query.agent_id.is_none() || query.agent_id == text(event, "agent_id"))
                    && (query.tool.is_none() || query.tool == text(event, "tool"))
            });
            let ids = |events: &[AuditEvent]| -> Vec<_> {
                events.iter().map(|event| event.id.clone()).collect()
            };
            let mut expected = ids(&expected);
            assert_eq!(ids(&engine.query(&query).expect("query")), expected);
            expected.reverse();
            assert_eq!(ids(&engine.recent(&query).expect("recent")), expected);
            let query = AuditQuery {
                limit: Some(3),
                ..query
            };
            expected.truncate(3);
            assert_eq!(ids(&engine.recent(&query).expect("newest 3")), expected);
        }
    }
}
