use super::*;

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
fn an_import_chunk_reaches_the_leader_with_every_event() {
    let mut events = archived_events(&RealmId::generate(), 1_000, 3);
    for event in &mut events {
        event.integrity_hash = "ab".repeat(32);
    }
    let chunk = import_stream::ImportChunk {
        events: events.clone(),
        restamp: true,
        our_seq: Some(7),
    };

    let sent = append::encode(&chunk).expect("encode");
    let received: import_stream::ImportChunk = crate::codec::decode(&sent).expect("decode");

    let fields = |events: &[AuditEvent]| -> Vec<_> {
        let rows = events
            .iter()
            .map(|e| serde_json::to_string(e).expect("JSON"));
        rows.collect()
    };
    assert_eq!(fields(&received.events), fields(&events));
    assert!(received.restamp);
    assert_eq!(received.our_seq, Some(7));
}
