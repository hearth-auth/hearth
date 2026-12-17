use hearth_test_support::common;

use hearth::audit::{AuditAction, AuditEngine, AuditQuery, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::core::RealmId;
use hearth::identity::CreateRealmRequest;

#[tokio::test]
async fn audit_lifecycle_via_embedded_api() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let audit = harness.audit();

    let identity = harness.identity();
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "audit-test-realm".to_string(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let events_to_create = vec![
        CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "admin".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "user_001".to_string(),
            metadata: Some(hearth::audit::AuditMetadata::of(
                &serde_json::json!({"email": "alice@example.com"}),
            )),
        },
        CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "user_001".to_string(),
            action: AuditAction::CredentialSet,
            resource_type: "credential".to_string(),
            resource_id: "user_001".to_string(),
            metadata: None,
        },
        CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "user_001".to_string(),
            action: AuditAction::SessionCreated,
            resource_type: "session".to_string(),
            resource_id: "session_001".to_string(),
            metadata: None,
        },
    ];

    for request in &events_to_create {
        audit.append(request).expect("append event");
    }

    let all_events = audit
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("query all");
    assert_eq!(
        all_events.len(),
        4,
        "should have 4 audit events (1 engine-emitted RealmCreated + 3 manual), got {}",
        all_events.len()
    );

    assert_eq!(all_events[0].action, AuditAction::RealmCreated);
    assert_eq!(all_events[1].action, AuditAction::UserCreated);
    assert_eq!(all_events[2].action, AuditAction::CredentialSet);
    assert_eq!(all_events[3].action, AuditAction::SessionCreated);

    for i in 1..all_events.len() {
        assert!(
            all_events[i].timestamp >= all_events[i - 1].timestamp,
            "events should be in chronological order"
        );
    }

    let valid = audit
        .verify_integrity(&realm_id, None, None)
        .expect("verify");
    assert!(valid, "audit log integrity should be valid");
}

#[tokio::test]
async fn audit_events_persist_across_engine_recreation() {
    use hearth::audit::EmbeddedAuditEngine;
    use hearth::core::SystemClock;
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    use std::sync::Arc;

    let temp_dir = tempfile::tempdir().expect("temp dir");
    let realm_id = RealmId::generate();

    {
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(SystemClock) as Arc<dyn hearth::core::Clock>;
        let audit = EmbeddedAuditEngine::new(storage as Arc<dyn StorageEngine>, clock);

        audit
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "admin".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u1".to_string(),
                metadata: None,
            })
            .expect("append 1");

        audit
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "admin".to_string(),
                action: AuditAction::CredentialSet,
                resource_type: "credential".to_string(),
                resource_id: "u1".to_string(),
                metadata: None,
            })
            .expect("append 2");
    }

    {
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage reopen"));
        let clock = Arc::new(SystemClock) as Arc<dyn hearth::core::Clock>;
        let audit = EmbeddedAuditEngine::new(storage as Arc<dyn StorageEngine>, clock);

        let events = audit
            .query(&AuditQuery::for_realm(realm_id.clone()))
            .expect("query after reopen");
        assert_eq!(
            events.len(),
            2,
            "both events should survive engine recreation"
        );
        assert_eq!(events[0].action, AuditAction::UserCreated);
        assert_eq!(events[1].action, AuditAction::CredentialSet);

        let valid = audit
            .verify_integrity(&realm_id, None, None)
            .expect("verify after reopen");
        assert!(valid, "integrity chain should survive restart");
    }
}

#[tokio::test]
async fn compliance_query_auth_events_by_user_and_date() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let audit = harness.audit();
    let realm_id = RealmId::generate();

    let events = vec![
        ("alice", AuditAction::CredentialVerified, "Login attempt"),
        ("alice", AuditAction::SessionCreated, "Session created"),
        ("bob", AuditAction::CredentialVerified, "Login attempt"),
        ("alice", AuditAction::TokenIssued, "Token issued"),
        ("alice", AuditAction::UserUpdated, "Profile update"),
    ];

    for (actor, action, resource_id) in &events {
        audit
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: (*actor).to_string(),
                action: action.clone(),
                resource_type: "user".to_string(),
                resource_id: (*resource_id).to_string(),
                metadata: None,
            })
            .expect("append");
    }

    let alice_events = audit
        .query(&AuditQuery {
            realm_id: realm_id.clone(),
            actor: Some("alice".to_string()),
            ..AuditQuery::for_realm(realm_id.clone())
        })
        .expect("alice query");

    assert_eq!(
        alice_events.len(),
        4,
        "alice should have 4 events, got {}",
        alice_events.len()
    );
    assert!(
        alice_events.iter().all(|e| e.actor == "alice"),
        "all events should be alice's"
    );

    let auth_events = audit
        .query(&AuditQuery {
            realm_id: realm_id.clone(),
            action: Some(AuditAction::CredentialVerified),
            ..AuditQuery::for_realm(realm_id.clone())
        })
        .expect("auth events query");

    assert_eq!(
        auth_events.len(),
        2,
        "should have 2 credential verification events"
    );
}

#[tokio::test]
async fn tamper_detection_detects_modified_entries() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let audit = harness.audit();
    let storage = harness.storage();
    let realm_id = RealmId::generate();

    for i in 0..5 {
        audit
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

    let valid_before = audit
        .verify_integrity(&realm_id, None, None)
        .expect("verify before");
    assert!(valid_before, "should be valid before tampering");

    let events = audit
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("query");
    assert_eq!(events.len(), 5);

    let stored = storage
        .scan(&realm_id, b"audit:evt:", b"audit:evt;")
        .expect("scan audit event keys");
    assert_eq!(stored.len(), 5, "five events are stored");
    let target = stored
        .iter()
        .find(|e| {
            EmbeddedAuditEngine::decode_for_test(&e.value).is_ok_and(|ev| ev.id == events[2].id)
        })
        .expect("the third event must be in storage");

    let mut tampered_event = events[2].clone();
    tampered_event.actor = "TAMPERED_ACTOR".to_string();
    let tampered_value =
        EmbeddedAuditEngine::encode_for_test(&tampered_event).expect("encode tampered");

    storage
        .put(&realm_id, &target.key, &tampered_value)
        .expect("put tampered");

    let after = storage
        .scan(&realm_id, b"audit:evt:", b"audit:evt;")
        .expect("rescan audit event keys");
    assert_eq!(
        after.len(),
        5,
        "the tamper must overwrite the event, not add a key next to it"
    );

    let valid_after = audit
        .verify_integrity(&realm_id, None, None)
        .expect("verify after");
    assert!(
        !valid_after,
        "should detect tampered entry and return false"
    );
}

#[tokio::test]
async fn multi_realm_audit_isolation() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let audit = harness.audit();

    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    audit
        .append(&CreateAuditEvent {
            realm_id: realm_a.clone(),
            actor: "admin_a".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "ua1".to_string(),
            metadata: None,
        })
        .expect("append to A");

    audit
        .append(&CreateAuditEvent {
            realm_id: realm_b.clone(),
            actor: "admin_b".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "ub1".to_string(),
            metadata: None,
        })
        .expect("append to B");

    let events_a = audit
        .query(&AuditQuery::for_realm(realm_a.clone()))
        .expect("query A");
    assert_eq!(events_a.len(), 1);
    assert_eq!(events_a[0].actor, "admin_a");

    let events_b = audit
        .query(&AuditQuery::for_realm(realm_b.clone()))
        .expect("query B");
    assert_eq!(events_b.len(), 1);
    assert_eq!(events_b[0].actor, "admin_b");

    let valid_a = audit
        .verify_integrity(&realm_a, None, None)
        .expect("verify A");
    let valid_b = audit
        .verify_integrity(&realm_b, None, None)
        .expect("verify B");
    assert!(valid_a);
    assert!(valid_b);
}

#[tokio::test]
async fn retention_config_defaults_to_90_days() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let audit = harness.audit();
    let realm_id = RealmId::generate();

    let config = audit.get_retention_config(&realm_id).expect("get config");
    assert_eq!(
        config.retention_days, 90,
        "default retention should be 90 days"
    );
}

#[tokio::test]
async fn retention_config_roundtrip() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let audit = harness.audit();
    let realm_id = RealmId::generate();

    audit
        .set_retention_config(
            &realm_id,
            &hearth::audit::AuditRetentionConfig {
                retention_days: 30,
                max_rows: None,
            },
        )
        .expect("set config");

    let back = audit.get_retention_config(&realm_id).expect("get config");
    assert_eq!(back.retention_days, 30);

    audit
        .set_retention_config(
            &realm_id,
            &hearth::audit::AuditRetentionConfig {
                retention_days: 0,
                max_rows: None,
            },
        )
        .expect("set config");
    let back2 = audit.get_retention_config(&realm_id).expect("get config");
    assert_eq!(back2.retention_days, 0, "0 means unlimited");
}

#[tokio::test]
async fn prune_before_removes_old_events_only() {
    use hearth::audit::EmbeddedAuditEngine;
    use hearth::core::{FakeClock, Timestamp};
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    use std::sync::Arc;

    let temp = tempfile::tempdir().expect("tmp");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().to_path_buf()))
            .expect("storage"),
    );
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn hearth::core::Clock>,
    );
    let realm_id = RealmId::generate();

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "a".into(),
            action: AuditAction::UserCreated,
            resource_type: "user".into(),
            resource_id: "u1".into(),
            metadata: None,
        })
        .expect("append 1");

    clock.advance(1_000_000);
    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "b".into(),
            action: AuditAction::SessionCreated,
            resource_type: "session".into(),
            resource_id: "s1".into(),
            metadata: None,
        })
        .expect("append 2");

    clock.advance(1_000_000);
    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "c".into(),
            action: AuditAction::TokenIssued,
            resource_type: "token".into(),
            resource_id: "t1".into(),
            metadata: None,
        })
        .expect("append 3");

    let cutoff = Timestamp::from_micros(2_500_000);
    let deleted = engine.prune_before(&realm_id, cutoff).expect("prune");
    assert_eq!(deleted, 2, "should delete 2 events (t=1s and t=2s)");

    let remaining = engine
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("query");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].action, AuditAction::TokenIssued);

    let by_actor_a = engine
        .query(&hearth::audit::AuditQuery {
            realm_id: realm_id.clone(),
            actor: Some("a".to_string()),
            ..AuditQuery::for_realm(realm_id.clone())
        })
        .expect("query actor a");
    assert!(
        by_actor_a.is_empty(),
        "actor index for pruned event must be gone"
    );
}

#[tokio::test]
async fn prune_before_cutoff_all_leaves_empty() {
    use hearth::audit::EmbeddedAuditEngine;
    use hearth::core::{FakeClock, Timestamp};
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    use std::sync::Arc;

    let temp = tempfile::tempdir().expect("tmp");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().to_path_buf()))
            .expect("storage"),
    );
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn hearth::core::Clock>,
    );
    let realm_id = RealmId::generate();

    engine
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "x".into(),
            action: AuditAction::UserCreated,
            resource_type: "user".into(),
            resource_id: "u1".into(),
            metadata: None,
        })
        .expect("append");

    let deleted = engine
        .prune_before(&realm_id, Timestamp::from_micros(999_999_999_999_999))
        .expect("prune all");
    assert_eq!(deleted, 1);

    let remaining = engine
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("query");
    assert!(remaining.is_empty(), "all events should be pruned");
}

#[test]
fn audit_export_ndjson_format_matches_spec() {
    let event = hearth::audit::AuditEvent {
        id: hearth::core::AuditEventId::generate(),
        realm_id: RealmId::generate(),
        actor: "admin".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "u1".to_string(),
        timestamp: hearth::core::Timestamp::from_micros(1_700_000_000_000_000),
        metadata: Some(serde_json::json!({"ip": "127.0.0.1"})),
        integrity_hash: "abc".to_string(),
    };

    let mut ndjson = String::new();
    let line = serde_json::to_string(&event).expect("serialize");
    ndjson.push_str(&line);
    ndjson.push('\n');

    let lines: Vec<&str> = ndjson.lines().collect();
    assert_eq!(lines.len(), 1, "NDJSON must have one line per event");
    let parsed: serde_json::Value =
        serde_json::from_str(lines[0]).expect("each line must be valid JSON");
    assert!(
        parsed.is_object(),
        "each line must be a JSON object, not array"
    );
    assert_eq!(parsed["actor"], "admin");
}
