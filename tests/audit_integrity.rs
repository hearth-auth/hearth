use base64::Engine as _;
use hearth::audit::{AuditAction, AuditEngine, AuditQuery, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use std::sync::Arc;

fn make_engine(
    clock: Arc<dyn Clock>,
) -> (
    Arc<EmbeddedAuditEngine>,
    Arc<dyn StorageEngine>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(cfg).expect("open")) as Arc<dyn StorageEngine>;
    let engine = Arc::new(EmbeddedAuditEngine::new(Arc::clone(&storage), clock));
    (engine, storage, dir)
}

fn append(
    engine: &dyn AuditEngine,
    realm: &RealmId,
    actor: &str,
    action: AuditAction,
    rid: &str,
) -> hearth::audit::AuditEvent {
    engine
        .append(&CreateAuditEvent {
            realm_id: realm.clone(),
            actor: actor.to_string(),
            action,
            resource_type: "test".to_string(),
            resource_id: rid.to_string(),
            metadata: None,
        })
        .expect("append")
}

#[test]
fn audit_log_pruned_event_survives_prune() {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (engine, _storage, _dir) = make_engine(Arc::clone(&clock) as Arc<dyn Clock>);
    let realm = RealmId::generate();

    for i in 0..3u32 {
        append(
            &*engine,
            &realm,
            "admin",
            AuditAction::UserCreated,
            &format!("u{i}"),
        );
        clock.advance(1_000_000);
    }
    let cutoff = clock.now();

    let sentinel = engine
        .append(&CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "admin-user-id".to_string(),
            action: AuditAction::AuditLogPruned,
            resource_type: "audit_log".to_string(),
            resource_id: realm.as_uuid().to_string(),
            metadata: Some(hearth::audit::AuditMetadata::of(&serde_json::json!({
                "cutoff_micros": cutoff.as_micros(),
                "retention_days": 30_u32,
            }))),
        })
        .expect("append prune sentinel");

    let deleted = engine.prune_before(&realm, cutoff).expect("prune");
    assert_eq!(deleted, 3, "three UserCreated events should be pruned");

    let remaining = engine
        .query(&AuditQuery {
            realm_id: realm.clone(),
            action: Some(AuditAction::AuditLogPruned),
            ..AuditQuery::for_realm(realm.clone())
        })
        .expect("query by action");
    assert_eq!(
        remaining.len(),
        1,
        "AuditLogPruned must survive the prune window"
    );
    assert_eq!(remaining[0].id, sentinel.id);

    let meta = remaining[0].metadata.as_ref().expect("metadata");
    assert!(meta.get("cutoff_micros").is_some(), "must carry cutoff");
    assert!(
        meta.get("retention_days").is_some(),
        "must carry retention_days"
    );
}

#[test]
fn prune_leaves_no_orphaned_index_entries() {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (engine, _storage, _dir) = make_engine(Arc::clone(&clock) as Arc<dyn Clock>);
    let realm = RealmId::generate();

    for i in 0..5u32 {
        engine
            .append(&CreateAuditEvent {
                realm_id: realm.clone(),
                actor: format!("actor_{i}"),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                metadata: None,
            })
            .expect("append");
        clock.advance(1_000_000);
    }

    let cutoff = Timestamp::from_micros(10_000_000);
    let deleted = engine.prune_before(&realm, cutoff).expect("prune");
    assert_eq!(deleted, 5, "all 5 events should be pruned");

    let remaining = engine
        .query(&AuditQuery::for_realm(realm.clone()))
        .expect("query all");
    assert!(
        remaining.is_empty(),
        "primary index must be empty after full prune"
    );

    for i in 0..5u32 {
        let by_actor = engine
            .query(&AuditQuery {
                realm_id: realm.clone(),
                actor: Some(format!("actor_{i}")),
                ..AuditQuery::for_realm(realm.clone())
            })
            .expect("query by actor");
        assert!(
            by_actor.is_empty(),
            "actor_{i}: actor index must not have orphaned entries after prune"
        );
    }

    let by_action = engine
        .query(&AuditQuery {
            realm_id: realm.clone(),
            action: Some(AuditAction::UserCreated),
            ..AuditQuery::for_realm(realm.clone())
        })
        .expect("query by action");
    assert!(
        by_action.is_empty(),
        "action index must not have orphaned entries after prune"
    );
}

#[test]
fn verify_integrity_rejects_sha256_forgery() {
    use aws_lc_rs::digest;

    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (engine, storage, _dir) = make_engine(Arc::clone(&clock) as Arc<dyn Clock>);
    let realm = RealmId::generate();

    let e1 = append(&*engine, &realm, "alice", AuditAction::UserCreated, "u1");
    clock.advance(1_000_000);
    let e2 = append(&*engine, &realm, "alice", AuditAction::SessionCreated, "s1");
    clock.advance(1_000_000);
    let _e3 = append(&*engine, &realm, "alice", AuditAction::TokenIssued, "t1");

    assert!(
        engine
            .verify_integrity(&realm, None, None)
            .expect("baseline verify"),
        "chain should be valid before tampering"
    );

    let stored = storage
        .scan(&realm, b"audit:evt:", b"audit:evt;")
        .expect("scan audit event keys");
    assert_eq!(stored.len(), 3, "three events are stored");
    let e2_key: Vec<u8> = stored
        .iter()
        .find(|entry| {
            EmbeddedAuditEngine::decode_for_test(&entry.value).is_ok_and(|ev| ev.id == e2.id)
        })
        .expect("e2 must be in storage")
        .key
        .clone();

    let mut tampered = e2.clone();
    tampered.actor = "attacker".to_string();

    let forged_hashable = serde_json::json!({
        "id": tampered.id,
        "realm_id": tampered.realm_id,
        "actor": tampered.actor,
        "action": tampered.action,
        "resource_type": tampered.resource_type,
        "resource_id": tampered.resource_id,
        "timestamp": tampered.timestamp,
        "metadata": tampered.metadata,
    });
    let prev_hash = &e1.integrity_hash;
    let data = format!("{prev_hash}{forged_hashable}");
    let sha_tag = digest::digest(&digest::SHA256, data.as_bytes());
    let forged_hash: String = sha_tag.as_ref().iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    tampered.integrity_hash = forged_hash;

    let forged_bytes =
        EmbeddedAuditEngine::encode_for_test(&tampered).expect("encode tampered event");
    storage
        .put(&realm, &e2_key, &forged_bytes)
        .expect("put forged event");

    let after = storage
        .scan(&realm, b"audit:evt:", b"audit:evt;")
        .expect("rescan audit event keys");
    assert_eq!(
        after.len(),
        3,
        "the forgery must overwrite e2, not add a key next to it"
    );

    let valid = engine
        .verify_integrity(&realm, None, None)
        .expect("verify after tampering");
    assert!(
        !valid,
        "verify_integrity must detect SHA-256 forgery — HMAC tag will not match"
    );
}

#[test]
fn verify_integrity_alarms_on_undecodable_record() {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (engine, storage, _dir) = make_engine(Arc::clone(&clock) as Arc<dyn Clock>);
    let realm = RealmId::generate();

    let failures_before = hearth::metrics::metrics()
        .audit_integrity_failures_total
        .get();

    append(&*engine, &realm, "alice", AuditAction::UserCreated, "u1");

    let entries = storage
        .scan(&realm, b"audit:evt:", b"audit:evt;")
        .expect("scan audit event keys");
    assert!(!entries.is_empty(), "must have at least one event");

    let garbage: Vec<u8> = vec![0xFF, 0xFE, 0x00, 0x01, 0x02, 0x03];
    storage
        .put(&realm, &entries[0].key, &garbage)
        .expect("write corrupted bytes");

    let result = engine.verify_integrity(&realm, None, None);
    assert!(
        result.is_ok(),
        "verify_integrity must not propagate a decode error — got: {result:?}"
    );
    assert!(
        !result.expect("verify_integrity returned Err on undecodable record"),
        "verify_integrity must return false for an undecodable record"
    );

    let failures_after = hearth::metrics::metrics()
        .audit_integrity_failures_total
        .get();
    assert!(
        failures_after > failures_before,
        "audit_integrity_failures_total must increment on undecodable record \
         (before={failures_before}, after={failures_after})"
    );
}

#[test]
fn exported_chain_material_verifies_the_exported_events() {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (engine, _storage, _dir) = make_engine(Arc::clone(&clock) as Arc<dyn Clock>);
    let realm = RealmId::generate();

    for i in 0..4 {
        append(
            &*engine,
            &realm,
            &format!("actor_{i}"),
            AuditAction::UserCreated,
            &format!("u{i}"),
        );
        clock.advance(1_000_000);
    }

    let events = engine
        .query(&AuditQuery::for_realm(realm.clone()))
        .expect("query");
    let material = engine
        .export_chain_material(&realm)
        .expect("export chain material")
        .expect("a realm with events has chain material");
    let key = base64::engine::general_purpose::STANDARD
        .decode(&material.chain_key_b64)
        .expect("chain key is base64");

    assert_eq!(
        hearth::audit::first_broken_link(&events, &key, &material.anchor),
        None,
        "an untouched export must chain cleanly under its own material"
    );

    let mut tampered = events.clone();
    tampered[2].actor = "attacker".to_string();
    assert_eq!(
        hearth::audit::first_broken_link(&tampered, &key, &material.anchor),
        Some(2),
        "an edited event must break the chain at its own index"
    );

    let mut truncated = events.clone();
    truncated.remove(1);
    assert!(
        hearth::audit::first_broken_link(&truncated, &key, &material.anchor).is_some(),
        "a removed event must break the chain"
    );
}

#[test]
fn a_realm_with_no_audit_chain_exports_no_material() {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (engine, _storage, _dir) = make_engine(Arc::clone(&clock) as Arc<dyn Clock>);

    assert!(engine
        .export_chain_material(&RealmId::generate())
        .expect("export chain material")
        .is_none());
}

#[tokio::test]
async fn the_audit_page_gets_what_the_audit_log_holds() {
    use hearth::audit::off_thread;

    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (engine, storage, _dir) = make_engine(Arc::clone(&clock) as Arc<dyn Clock>);
    let engine = engine as Arc<dyn AuditEngine>;
    let realm = RealmId::generate();
    for n in 0..4 {
        append(
            &*engine,
            &realm,
            "alice",
            AuditAction::UserCreated,
            &n.to_string(),
        );
        clock.advance(1_000_000);
    }
    let intact = || off_thread::verify_integrity(&engine, realm.clone());

    let found = off_thread::query(&engine, AuditQuery::for_realm(realm.clone())).await;
    assert_eq!(found.expect("query").len(), 4);
    let counted = off_thread::count_events(&engine, realm.clone()).await;
    assert_eq!(counted.expect("count"), 4);
    let cutoff = Timestamp::from_micros(3_000_000);
    let pruned = off_thread::prune_before(&engine, realm.clone(), cutoff).await;
    assert_eq!(pruned.expect("prune"), 2);
    assert!(intact().await.expect("verify"));

    let rows = storage
        .scan(&realm, b"audit:evt:", b"audit:evt;")
        .expect("scan");
    let last = rows.last().expect("two events are left");
    storage.delete(&realm, &last.key).expect("delete");
    assert!(!intact().await.expect("verify after a deletion"));
}

#[test]
fn every_changed_event_of_an_exported_log_is_counted_and_the_first_are_named() {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (engine, _storage, _dir) = make_engine(clock as Arc<dyn Clock>);
    let realm = RealmId::generate();
    for n in 0..204 {
        append(
            &*engine,
            &realm,
            "alice",
            AuditAction::UserCreated,
            &n.to_string(),
        );
    }
    let mut events = Vec::new();
    let exported = engine.export_events(&realm, &mut |event| {
        events.push(event);
        std::ops::ControlFlow::Continue(())
    });
    exported.expect("export");
    let material = engine.export_chain_material(&realm).expect("material");
    let material = material.expect("a chain");
    let breaks_of = |events: &[hearth::audit::AuditEvent]| {
        let mut verifier = material.verifier().expect("verifier");
        let mut breaks = hearth::audit::ChainBreaks::default();
        for event in events {
            breaks.observe(&mut verifier, event);
        }
        breaks
    };
    let intact = breaks_of(&events);
    assert!(intact.is_empty());
    assert_eq!(intact.count(), 0);

    for event in events.iter_mut().skip(1).step_by(2) {
        event.actor = "mallory".to_string();
    }
    let breaks = breaks_of(&events);
    assert!(!breaks.is_empty());
    assert_eq!(breaks.count(), 102);
    assert_eq!(breaks.listed().len(), 100);
    let second = format!("event 2 ({})", events[1].id.as_uuid());
    assert_eq!(breaks.listed()[0], second);
    let shown = breaks.to_string();
    assert!(shown.starts_with(&second) && shown.ends_with(" and 2 more"));
    let one = breaks_of(&events[..2]);
    assert_eq!(one.to_string(), second);
}
