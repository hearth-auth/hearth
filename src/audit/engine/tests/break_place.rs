use super::*;

type Damage = fn(&EmbeddedAuditEngine, &RealmId, &[(Vec<u8>, AuditEvent)]);

fn place_after(damage: Damage) -> (Vec<AuditEvent>, String) {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(storage, Arc::clone(&clock) as Arc<dyn Clock>);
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
    let intact = engine.chain_break(&realm_id, None, None).expect("check");
    assert_eq!(intact, None);
    let prefix = keys::event_scan_prefix();
    let rows: Vec<(Vec<u8>, AuditEvent)> = engine
        .storage
        .scan(&realm_id, &prefix, &keys::prefix_end(&prefix))
        .expect("scan")
        .into_iter()
        .map(|row| (row.key, decode_event(&row.value).expect("event")))
        .collect();

    damage(&engine, &realm_id, &rows);

    let place = engine.chain_break(&realm_id, None, None).expect("check");
    let events = rows.into_iter().map(|(_, event)| event).collect();
    (events, place.expect("the chain is broken"))
}

#[test]
fn a_failed_check_names_the_event_that_was_changed() {
    let (events, place) = place_after(|engine, realm, rows| {
        let mut event = rows[2].1.clone();
        event.resource_id = "someone-else".to_string();
        let value = serde_json::to_vec(&event).expect("event");
        engine.storage.put(realm, &rows[2].0, &value).expect("put");
    });
    assert!(place.contains("number 3"), "{place}");
    let id = events[2].id.as_uuid().to_string();
    assert!(place.contains(&id), "{place}");
}

#[test]
fn a_failed_check_names_the_first_event_that_is_missing() {
    let (_, place) = place_after(|engine, realm, rows| {
        engine.storage.delete(realm, &rows[1].0).expect("delete");
    });
    assert!(place.contains("event number 2 is missing"), "{place}");
}

#[test]
fn a_failed_check_names_the_event_that_is_there_twice() {
    let (_, place) = place_after(|engine, realm, rows| {
        let mut address = keys::decode_event_key(&rows[1].0).expect("key");
        address.id = uuid::Uuid::from_u128(u128::MAX);
        let value = serde_json::to_vec(&rows[1].1).expect("event");
        let added = engine.storage.put(realm, &address.key(), &value);
        added.expect("put");
    });
    assert!(place.contains("has the number 2"), "{place}");
}

#[test]
fn a_failed_check_says_that_the_newest_events_are_missing() {
    let (_, place) = place_after(|engine, realm, rows| {
        for (key, _) in &rows[3..] {
            engine.storage.delete(realm, key).expect("delete");
        }
    });
    assert!(place.contains("the log ends at number 3"), "{place}");
    assert!(place.contains("its head at number 5"), "{place}");
}

#[test]
fn a_failed_check_says_that_the_head_is_missing() {
    let (_, place) = place_after(|engine, realm, _| {
        let head = keys::chain_head_key();
        engine.storage.delete(realm, &head).expect("delete");
    });
    assert!(place.contains("the head or the key"), "{place}");
}
