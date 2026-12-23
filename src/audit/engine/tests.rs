use super::*;
use crate::core::{FakeClock, RealmId, Timestamp};
use crate::storage::{EmbeddedStorageEngine, StorageConfig};
use std::sync::Arc;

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

fn archived_events(realm_id: &RealmId, from: i64, n: i64) -> Vec<AuditEvent> {
    (0..n)
        .map(|i| AuditEvent {
            id: AuditEventId::generate(),
            realm_id: realm_id.clone(),
            actor: "archived".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: format!("u{i}"),
            timestamp: Timestamp::from_micros(from + i),
            metadata: Some(serde_json::json!({ "n": i })),
            integrity_hash: "source-chain-hash".to_string(),
        })
        .collect()
}

fn all_events(engine: &EmbeddedAuditEngine, realm_id: &RealmId) -> Vec<AuditEvent> {
    engine
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("query")
}

#[test]
fn importing_older_events_into_a_live_chain_keeps_it_verifiable() {
    let (engine, realm_id, clock) = setup_with_clock();
    clock.set(Timestamp::from_micros(5_000_000));
    append_n(&engine, &realm_id, 3);
    clock.set(Timestamp::from_micros(6_000_000));

    let archived = archived_events(&realm_id, 1_000, 4);
    let outcome = engine.import_events(&realm_id, &archived).expect("import");
    assert_eq!(outcome.imported, 4);
    assert!(outcome.restamped, "a live chain gets re-stamped events");
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));

    let events = all_events(&engine, &realm_id);
    assert_eq!(events.len(), 7);
    let imported: Vec<&AuditEvent> = events.iter().filter(|e| e.actor == "archived").collect();
    assert_eq!(imported.len(), 4);
    for (i, event) in imported.iter().enumerate() {
        let meta = event.metadata.as_ref().expect("metadata");
        assert_eq!(meta["n"], serde_json::json!(i), "original metadata kept");
        assert_eq!(
            meta[RESTORE_MARKER]["original_timestamp"],
            serde_json::json!(archived[i].timestamp),
            "the marker records the original time"
        );
        assert_eq!(event.timestamp, Timestamp::from_micros(6_000_000));
        assert_eq!(event.id, archived[i].id, "the event id is kept");
    }

    append_n(&engine, &realm_id, 1);
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));
}

#[test]
fn importing_into_an_empty_chain_keeps_original_timestamps() {
    let (engine, realm_id, clock) = setup_with_clock();
    clock.set(Timestamp::from_micros(9_000_000));
    let archived = archived_events(&realm_id, 1_000, 3);
    let outcome = engine.import_events(&realm_id, &archived).expect("import");
    assert!(!outcome.restamped);
    let events = all_events(&engine, &realm_id);
    let times: Vec<Timestamp> = events.iter().map(|e| e.timestamp).collect();
    let want: Vec<Timestamp> = archived.iter().map(|e| e.timestamp).collect();
    assert_eq!(times, want);
    append_n(&engine, &realm_id, 2);
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));
}

#[test]
fn a_streamed_import_takes_the_events_one_chunk_at_a_time() {
    let (engine, realm_id, clock) = setup_with_clock();
    clock.set(Timestamp::from_micros(9_000_000));
    let n = i64::try_from(2 * IMPORT_CHUNK + 7).expect("small");
    let archived = archived_events(&realm_id, 1_000, n);
    let mut taken = 0usize;
    let mut stream = archived.iter().cloned().inspect(|_| taken += 1);
    let outcome = engine
        .import_event_stream(&realm_id, &mut stream)
        .expect("import");
    assert_eq!(
        taken,
        archived.len(),
        "every event is taken from the stream"
    );
    assert_eq!(outcome.imported, archived.len() as u64);
    assert!(!outcome.restamped);
    let times: Vec<Timestamp> = all_events(&engine, &realm_id)
        .iter()
        .map(|e| e.timestamp)
        .collect();
    let want: Vec<Timestamp> = archived.iter().map(|e| e.timestamp).collect();
    assert_eq!(times, want);
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));
}

#[test]
fn an_import_keeps_times_that_are_out_of_order() {
    let (engine, realm_id, clock) = setup_with_clock();
    clock.set(Timestamp::from_micros(9_000_000));
    let n = i64::try_from(IMPORT_CHUNK + 3).expect("small");
    let mut archived = archived_events(&realm_id, 1_000, n);
    archived.swap(IMPORT_CHUNK, IMPORT_CHUNK + 1);
    let outcome = engine
        .import_event_stream(&realm_id, &mut archived.iter().cloned())
        .expect("import");
    assert_eq!(outcome.imported, archived.len() as u64);
    assert!(!outcome.restamped);
    let mut exported = Vec::new();
    engine
        .export_events(&realm_id, &mut |event| {
            exported.push((event.id, event.timestamp));
            std::ops::ControlFlow::Continue(())
        })
        .expect("export");
    let want: Vec<_> = archived
        .iter()
        .map(|e| (e.id.clone(), e.timestamp))
        .collect();
    assert_eq!(exported, want, "order and times are those of the stream");
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));
}

#[test]
fn the_chain_verifier_stops_at_the_first_broken_link() {
    let (engine, realm_id, _clock) = setup_with_clock();
    append_n(&engine, &realm_id, 4);
    let events = all_events(&engine, &realm_id);
    let material = engine
        .export_chain_material(&realm_id)
        .expect("material")
        .expect("a chain");
    use base64::Engine as _;
    let key = base64::engine::general_purpose::STANDARD
        .decode(&material.chain_key_b64)
        .expect("key");
    let mut verifier = ChainVerifier::new(&key, &material.anchor);
    assert!(events.iter().all(|e| verifier.check(e)), "an intact chain");

    let mut tampered = events.clone();
    tampered[2].actor = "forged".to_string();
    let mut verifier = ChainVerifier::new(&key, &material.anchor);
    let first_bad = tampered.iter().position(|e| !verifier.check(e));
    assert_eq!(first_bad, Some(2));
    assert_eq!(
        first_broken_link(&tampered, &key, &material.anchor),
        Some(2)
    );
}

#[test]
fn re_importing_the_same_events_adds_no_duplicate() {
    let (engine, realm_id, clock) = setup_with_clock();
    clock.set(Timestamp::from_micros(5_000_000));
    append_n(&engine, &realm_id, 2);
    let archived = archived_events(&realm_id, 1_000, 3);
    engine
        .import_events(&realm_id, &archived)
        .expect("first import");
    let again = engine
        .import_events(&realm_id, &archived)
        .expect("second import");
    assert_eq!(again.imported, 0);
    assert_eq!(again.duplicates, 3);
    assert_eq!(all_events(&engine, &realm_id).len(), 5);
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));
}

#[test]
fn finished_imports_do_not_keep_one_import_lock_per_realm() {
    let (engine, _, clock) = setup_with_clock();
    clock.set(Timestamp::from_micros(5_000_000));
    for _ in 0..3 {
        let realm_id = RealmId::generate();
        engine
            .import_events(&realm_id, &archived_events(&realm_id, 1_000, 1))
            .expect("import");
    }

    let locks = engine
        .import_locks
        .lock()
        .expect("import_locks mutex poisoned")
        .len();
    assert!(
        locks <= 1,
        "three finished imports left {locks} import locks; at most the last may stay"
    );
}

#[test]
fn a_tampered_imported_event_is_detected() {
    let (engine, _, realm_id, _dir) = two_engines_over_one_store();
    append_n(&engine, &realm_id, 2);
    engine
        .import_events(&realm_id, &archived_events(&realm_id, 1_000, 3))
        .expect("import");
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));

    let prefix = keys::event_scan_prefix();
    let entries = engine
        .storage
        .scan(&realm_id, &prefix, &keys::prefix_end(&prefix))
        .expect("scan");
    let (key, mut event) = entries
        .iter()
        .map(|e| (e.key.clone(), decode_event(&e.value).expect("decode")))
        .find(|(_, e)| e.actor == "archived")
        .expect("an imported event");
    event.actor = "forged".to_string();
    engine
        .storage
        .put(&realm_id, &key, &encode_event(&event).expect("encode"))
        .expect("tamper");
    assert!(
        !engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"),
        "an edited imported event must fail verification"
    );
}

#[test]
fn an_append_that_panics_does_not_stop_the_audit_log_of_the_realm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    );
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let audit = EmbeddedAuditEngine::new(storage, clock);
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

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        audit
            .with_pending_append(&request, Box::new(|_| panic!("the write panics")))
            .map(|_| ())
    }));
    let reason = panicked.expect_err("the write panics");
    assert_eq!(reason.downcast_ref(), Some(&"the write panics"));

    audit.append(&request).expect("append after the panic");
    assert_eq!(audit.count_events(&realm).expect("count"), 2);
    assert!(
        audit.verify_integrity(&realm, None, None).expect("verify"),
        "the chain must go on from the last stored event"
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
