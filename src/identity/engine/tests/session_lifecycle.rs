use super::*;

#[test]
fn the_cleanup_sweep_deletes_a_session_an_hour_after_it_expires() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let id_key = keys::encode_session_id(session.id());
    let index_key = keys::encode_user_session(user.id(), session.id());
    let rows = |engine: &EmbeddedIdentityEngine| {
        (
            engine.storage.get(&realm, &id_key).expect("get").is_some(),
            engine
                .storage
                .get(&realm, &index_key)
                .expect("get")
                .is_some(),
        )
    };
    let minute = 60 * 1_000_000;

    clock.set(session.expires_at().add_micros(30 * minute));
    let stats = engine.sweep_expired(&realm).expect("sweep");
    assert_eq!(stats.sessions_deleted, 0, "30 minutes after expiry");
    assert_eq!(rows(&engine), (true, true), "30 minutes after expiry");

    clock.set(session.expires_at().add_micros(61 * minute));
    let stats = engine.sweep_expired(&realm).expect("sweep");
    assert_eq!(stats.sessions_deleted, 1, "61 minutes after expiry");
    assert_eq!(
        rows(&engine),
        (false, false),
        "the session row and its index row are both deleted"
    );
}

#[test]
fn create_session_returns_valid_session() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    assert_eq!(session.user_id(), user.id());
    assert_eq!(session.created_at(), Timestamp::from_micros(1_000_000));
    let expected_expiry = Timestamp::from_micros(1_000_000 + 86_400_000_000);
    assert_eq!(session.expires_at(), expected_expiry);
    assert_eq!(session.last_refreshed_at(), session.created_at());
}

#[test]
fn create_session_nonexistent_user_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .create_session(&realm, &UserId::generate(), &SessionContext::default())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::UserNotFound));
}

#[test]
fn session_with_full_context_persists_metadata() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let ctx = SessionContext {
        ip_address: Some("203.0.113.42".to_string()),
        user_agent_raw: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".to_string()),
        device_label: Some("Chrome, Mac OSX".to_string()),
        mfa_proof: crate::identity::types::MfaProof::None,
        sign_in: crate::identity::types::SignInMethod::Unknown,
        access_generation: None,
    };

    let session = engine
        .create_session(&realm, user.id(), &ctx)
        .expect("create session");

    assert_eq!(session.ip_address(), Some("203.0.113.42"));
    assert_eq!(session.device_label(), Some("Chrome, Mac OSX"));
    assert!(session.user_agent_raw().is_some());

    let fetched = engine
        .get_session(&realm, session.id())
        .expect("get session")
        .expect("should exist");

    assert_eq!(fetched.ip_address(), Some("203.0.113.42"));
    assert_eq!(fetched.device_label(), Some("Chrome, Mac OSX"));
    assert_eq!(fetched.user_agent_raw(), session.user_agent_raw());
}

#[test]
fn session_with_default_context_has_none_metadata() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    assert!(session.ip_address().is_none());
    assert!(session.user_agent_raw().is_none());
    assert!(session.device_label().is_none());

    let fetched = engine
        .get_session(&realm, session.id())
        .expect("get session")
        .expect("should exist");

    assert!(fetched.ip_address().is_none());
    assert!(fetched.device_label().is_none());
}

#[test]
fn session_deserialized_without_metadata_fields_has_none() {
    let old_json = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "user_id": "00000000-0000-0000-0000-000000000002",
            "created_at": 1000000,
            "expires_at": 87400000000,
            "last_refreshed_at": 1000000,
            "revoked": false
        }"#;

    let session: Session = serde_json::from_str(old_json).expect("deserialize old format");

    assert!(session.ip_address().is_none());
    assert!(session.user_agent_raw().is_none());
    assert!(session.device_label().is_none());
}

#[test]
fn lookup_session_by_id_returns_correct_data() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let fetched = engine
        .get_session(&realm, session.id())
        .expect("get session")
        .expect("should exist");

    assert_eq!(fetched.id(), session.id());
    assert_eq!(fetched.user_id(), user.id());
    assert_eq!(fetched.created_at(), session.created_at());
    assert_eq!(fetched.expires_at(), session.expires_at());
}

#[test]
fn lookup_nonexistent_session_returns_none() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let result = engine
        .get_session(&realm, &SessionId::generate())
        .expect("get");
    assert!(result.is_none());
}

#[test]
fn revoke_session_immediate_invalidation() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    engine.revoke_session(&realm, session.id()).expect("revoke");

    let result = engine.get_session(&realm, session.id()).expect("get");
    assert!(result.is_none(), "revoked session should not be found");
}

#[test]
fn revoke_nonexistent_session_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .revoke_session(&realm, &SessionId::generate())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::SessionNotFound));
}

#[test]
fn session_expires_after_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let valid = engine.get_session(&realm, session.id()).expect("get");
    assert!(valid.is_some(), "session should be valid before TTL");

    let ttl = 24 * 60 * 60 * 1_000_000_i64;
    clock.advance(ttl + 1);

    let expired = engine.get_session(&realm, session.id()).expect("get");
    assert!(expired.is_none(), "session should be expired after TTL");
}

#[test]
fn session_valid_just_before_expiry() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let ttl = 24 * 60 * 60 * 1_000_000_i64;
    clock.advance(ttl - 1);

    let still_valid = engine.get_session(&realm, session.id()).expect("get");
    assert!(
        still_valid.is_some(),
        "session should still be valid 1μs before expiry"
    );
}

#[test]
fn refresh_session_extends_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let ttl = 24 * 60 * 60 * 1_000_000_i64;

    clock.advance(ttl / 2);

    let refreshed = engine
        .refresh_session(&realm, session.id())
        .expect("refresh");

    let now = clock.now();
    assert_eq!(refreshed.expires_at(), now.add_micros(ttl));
    assert_eq!(refreshed.last_refreshed_at(), now);

    assert_eq!(refreshed.created_at(), session.created_at());

    clock.advance(ttl - ttl / 2 + 1_000_000);

    let still_valid = engine.get_session(&realm, session.id()).expect("get");
    assert!(
        still_valid.is_some(),
        "refreshed session should still be valid past original expiry"
    );
}

#[test]
fn refresh_expired_session_fails() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let ttl = 24 * 60 * 60 * 1_000_000_i64;
    clock.advance(ttl + 1);

    let err = engine
        .refresh_session(&realm, session.id())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::SessionNotFound));
}

#[test]
fn refresh_revoked_session_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    engine.revoke_session(&realm, session.id()).expect("revoke");

    let err = engine
        .refresh_session(&realm, session.id())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::SessionNotFound));
}

#[test]
fn refresh_session_records_no_session_created_audit_event() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let mut query = crate::audit::AuditQuery::for_realm(realm.clone());
    query.action = Some(AuditAction::SessionCreated);
    let created_before = audit.query(&query).expect("query audit").len();
    assert_eq!(
        created_before, 1,
        "setup: create_session must record exactly one SessionCreated event"
    );

    clock.advance(1_000_000);
    engine
        .refresh_session(&realm, session.id())
        .expect("refresh");

    let created_after = audit.query(&query).expect("query audit").len();
    assert_eq!(
        created_after, created_before,
        "refresh_session must not record a SessionCreated audit event"
    );
}

fn create_realm_with_session_policy(
    engine: &EmbeddedIdentityEngine,
    idle_timeout_secs: Option<u32>,
    absolute_timeout_secs: Option<u32>,
) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                idle_timeout_secs,
                absolute_timeout_secs,
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone()
}

fn audit_events(
    audit: &EmbeddedAuditEngine,
    realm_id: &RealmId,
    action: AuditAction,
) -> Vec<crate::audit::AuditEvent> {
    let mut query = crate::audit::AuditQuery::for_realm(realm_id.clone());
    query.action = Some(action);
    audit.query(&query).expect("query audit")
}

fn eviction_reason(audit: &EmbeddedAuditEngine, realm_id: &RealmId, session: &Session) -> String {
    let events = audit_events(audit, realm_id, AuditAction::SessionEvicted);
    assert_eq!(events.len(), 1, "exactly one SessionEvicted event expected");
    assert_eq!(events[0].resource_id, session.id().as_uuid().to_string());
    events[0]
        .metadata
        .as_ref()
        .and_then(|m| m.get("reason"))
        .and_then(serde_json::Value::as_str)
        .expect("SessionEvicted carries a reason")
        .to_string()
}

#[test]
fn refresh_session_at_the_idle_deadline_evicts_with_reason_idle_timeout() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm_id = create_realm_with_session_policy(&engine, Some(300), None);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");

    clock.advance(300 * 1_000_000);
    assert!(matches!(
        engine.refresh_session(&realm_id, session.id()),
        Err(IdentityError::SessionNotFound)
    ));
    assert_eq!(eviction_reason(&audit, &realm_id, &session), "idle_timeout");
    let stored = engine
        .load_session_raw(&realm_id, session.id())
        .expect("load")
        .expect("the evicted row is kept, revoked");
    assert!(stored.is_revoked(), "an evicted session must be revoked");
}

#[test]
fn refresh_session_at_the_absolute_deadline_evicts_with_reason_absolute_timeout() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm_id = create_realm_with_session_policy(&engine, None, Some(600));
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");

    clock.advance(600 * 1_000_000);
    assert!(matches!(
        engine.refresh_session(&realm_id, session.id()),
        Err(IdentityError::SessionNotFound)
    ));
    assert_eq!(
        eviction_reason(&audit, &realm_id, &session),
        "absolute_timeout"
    );
}

#[test]
fn refresh_session_of_a_revoked_session_records_no_eviction() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm_id = create_realm_with_session_policy(&engine, Some(300), None);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    engine
        .revoke_session(&realm_id, session.id())
        .expect("revoke");

    clock.advance(300 * 1_000_000);
    assert!(matches!(
        engine.refresh_session(&realm_id, session.id()),
        Err(IdentityError::SessionNotFound)
    ));
    assert!(
        audit_events(&audit, &realm_id, AuditAction::SessionEvicted).is_empty(),
        "a revoked session must not be evicted"
    );
}

#[test]
fn revoke_all_user_sessions_revokes_past_the_first_page() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let count = crate::core::MAX_PAGE_LIMIT + 1;
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(
            engine
                .create_session(&realm_id, user.id(), &SessionContext::default())
                .expect("create session")
                .id()
                .clone(),
        );
    }

    assert_eq!(
        engine
            .revoke_all_user_sessions(&realm_id, user.id(), None)
            .expect("revoke all"),
        count
    );
    for id in &ids {
        assert!(
            engine.get_session(&realm_id, id).expect("get").is_none(),
            "every session must be revoked, across pages"
        );
    }
}

#[test]
fn revoke_all_user_sessions_audits_only_a_non_empty_revocation() {
    let (_dir, engine, _clock, audit) = setup_engine_with_audit();
    let realm_id = create_test_realm(&engine);
    let idle_user = create_test_user(&engine, &realm_id);
    assert_eq!(
        engine
            .revoke_all_user_sessions(&realm_id, idle_user.id(), None)
            .expect("revoke all"),
        0
    );
    assert!(
        audit_events(&audit, &realm_id, AuditAction::SessionsRevoked).is_empty(),
        "revoking no session must record no SessionsRevoked event"
    );

    let user = create_test_user(&engine, &realm_id);
    for _ in 0..2 {
        engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
    }
    engine
        .revoke_all_user_sessions(&realm_id, user.id(), None)
        .expect("revoke all");
    let events = audit_events(&audit, &realm_id, AuditAction::SessionsRevoked);
    assert_eq!(events.len(), 1, "one SessionsRevoked event expected");
    assert_eq!(
        events[0].metadata.as_ref().and_then(|m| m.get("count")),
        Some(&serde_json::json!(2))
    );
}

#[test]
fn create_session_honours_a_positive_realm_session_ttl_only() {
    let (_dir, engine, clock) = setup_engine();
    let default_ttl = engine.config.session.ttl_micros;
    for (realm_ttl, expected) in [
        (3_600_000_000, 3_600_000_000),
        (0, default_ttl),
        (-1, default_ttl),
    ] {
        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    session_ttl_micros: Some(realm_ttl),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        assert_eq!(
            session.expires_at().as_micros() - clock.now().as_micros(),
            expected,
            "realm session_ttl_micros = {realm_ttl}"
        );
    }
}

#[test]
fn cascade_user_sessions_and_memberships_reports_each_kind_of_row() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = UserId::generate();
    let cascade = || {
        engine
            .cascade_user_sessions_and_memberships(&realm_id, &user)
            .expect("cascade")
    };
    assert!(!cascade(), "a user with no rows must report none found");

    for (kind, key) in [
        (
            "session index",
            keys::encode_user_session(&user, &SessionId::generate()),
        ),
        (
            "organization membership",
            keys::encode_membership_by_user(&user, &OrganizationId::generate()),
        ),
        (
            "OAuth consent",
            keys::encode_consent_prefix_for_client(&user, &ClientId::generate()),
        ),
    ] {
        engine.storage.put(&realm_id, &key, b"row").expect("put");
        assert!(cascade(), "a {kind} row alone must be reported found");
        assert!(!cascade(), "the {kind} row must be gone after the cascade");
    }
}

#[test]
fn issued_access_token_carries_the_current_session_version() {
    let (_dir, engine, _clock) = setup_engine();
    let mut config = RealmConfig::default();
    config.session_version.enabled = true;
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(config),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let bumped = engine
        .sv_store
        .bump(&realm_id, session.id(), 3600)
        .expect("bump");
    assert!(bumped > 1, "setup: the bump must move the version past 1");

    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    let claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    assert_eq!(claims.sv, Some(bumped));
}

#[test]
fn sweep_expired_sessions_evicts_every_expired_session_past_the_first_page() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                absolute_timeout_secs: Some(600),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);
    let count = 2 * u64::from(crate::core::MAX_PAGE_LIMIT) + 1;
    for _ in 0..count {
        engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
    }

    clock.advance(600 * 1_000_000);
    assert_eq!(
        engine.sweep_expired_sessions(&realm_id).expect("sweep"),
        count,
        "one sweep must evict every policy-expired session"
    );
    let left = engine
        .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
        .expect("list");
    assert_eq!(left.total, 0, "no policy-expired session may stay live");
}

#[test]
fn suspend_revokes_every_session_past_the_first_page() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let count = 2 * u64::from(crate::core::MAX_PAGE_LIMIT) + 1;
    for _ in 0..count {
        engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
    }
    let before = engine
        .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
        .expect("list");
    assert_eq!(before.total, count, "every session starts live");

    engine
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                only_from_status: None,
                status: Some(RealmStatus::Suspended),
                name: None,
                config: None,
            },
        )
        .expect("suspend");

    let left = engine
        .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
        .expect("list");
    assert_eq!(left.total, 0, "a suspend must revoke every live session");
}

#[test]
fn sweep_expired_sessions_keeps_live_sessions_between_expired_ones() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                absolute_timeout_secs: Some(600),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);
    let each = u64::from(crate::core::MAX_PAGE_LIMIT) + 50;
    let create = || {
        for _ in 0..each {
            engine
                .create_session(&realm_id, user.id(), &SessionContext::default())
                .expect("create session");
        }
    };
    create();
    clock.advance(300 * 1_000_000);
    create();
    clock.advance(300 * 1_000_000);

    assert_eq!(
        engine.sweep_expired_sessions(&realm_id).expect("sweep"),
        each,
        "the sweep must evict exactly the older, policy-expired sessions"
    );
    let left = engine
        .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
        .expect("list");
    assert_eq!(left.total, each, "the newer sessions must stay live");
}

#[test]
fn session_cache_populated_on_create() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");

    let key = (realm_id.clone(), session.id().clone());
    assert!(
        engine.session_cache.load().contains_key(&key),
        "session must be in cache immediately after create_session"
    );

    clock.advance(1_000_000);
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    engine
        .validate_token(&realm_id, pair.access_token())
        .expect("validate_token must succeed from session cache");
}

#[test]
fn session_cache_evicted_on_revoke() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);

    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let key = (realm_id.clone(), session.id().clone());
    assert!(
        engine.session_cache.load().contains_key(&key),
        "session must be in cache before revoke"
    );

    engine
        .revoke_session(&realm_id, session.id())
        .expect("revoke session");

    assert!(
        !engine.session_cache.load().contains_key(&key),
        "session must be evicted from cache after revoke_session"
    );

    let err = engine
        .validate_token(&realm_id, pair.access_token())
        .expect_err("revoked session must reject token");
    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken for revoked session, got {err:?}"
    );
}

#[test]
fn session_cache_lazy_evict_on_expiry() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);

    clock.advance(8 * 24 * 60 * 60 * 1_000_000);

    let key = (realm_id.clone(), session.id().clone());
    assert!(
        engine.session_cache.load().contains_key(&key),
        "session should still be in cache before first post-expiry access"
    );

    let result = engine
        .get_session(&realm_id, session.id())
        .expect("get_session must not error");
    assert!(result.is_none(), "expired session must return None");

    assert!(
        !engine.session_cache.load().contains_key(&key),
        "expired session must be lazily evicted after get_session"
    );
}

#[test]
fn session_cache_insert_evicts_a_session_that_is_no_longer_live() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let key = (realm_id.clone(), session.id().clone());
    assert!(engine.session_cache.load().contains_key(&key));

    clock.advance(8 * 24 * 60 * 60 * 1_000_000);
    engine.session_cache_insert(&realm_id, &session);
    assert!(
        !engine.session_cache.load().contains_key(&key),
        "an expired session must be evicted, not cached"
    );

    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                idle_timeout_secs: Some(300),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let key = (realm_id.clone(), session.id().clone());
    assert!(engine.session_cache.load().contains_key(&key));

    clock.advance(10 * 60 * 1_000_000);
    engine.session_cache_insert(&realm_id, &session);
    assert!(
        !engine.session_cache.load().contains_key(&key),
        "a session past its idle timeout must be evicted, not cached"
    );
}

struct CountingWriteStorage {
    inner: Arc<dyn StorageEngine>,
    writes: std::sync::atomic::AtomicUsize,
}

impl CountingWriteStorage {
    fn new(inner: Arc<dyn StorageEngine>) -> Self {
        Self {
            inner,
            writes: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn writes(&self) -> usize {
        self.writes.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn bump(&self) {
        self.writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl StorageEngine for CountingWriteStorage {
    fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.inner.get(realm_id, key)
    }
    fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.bump();
        self.inner.put(realm_id, key, value)
    }
    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), crate::storage::StorageError> {
        self.bump();
        self.inner.delete(realm_id, key)
    }
    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
        self.inner.scan(realm_id, start, end)
    }
    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), crate::storage::StorageError> {
        self.bump();
        self.inner.put_batch(realm_id, entries)
    }
    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, crate::storage::StorageError> {
        self.bump();
        self.inner.put_if_absent(realm_id, key, value)
    }
    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), crate::storage::StorageError> {
        self.bump();
        self.inner.write_batch(realm_id, puts, deletes)
    }

    fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(
        &self,
        snapshot_id: &str,
    ) -> Result<(), crate::storage::StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[test]
fn c5_policy_expired_read_path_performs_no_storage_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let counting = Arc::new(CountingWriteStorage::new(inner));
    let storage = Arc::clone(&counting) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));

    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                idle_timeout_secs: Some(300),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let key = (realm_id.clone(), session.id().clone());
    assert!(
        engine.session_cache.load().contains_key(&key),
        "session must be cached before idle timeout"
    );

    clock.advance(10 * 60 * 1_000_000);

    let writes_before = counting.writes();
    let arc = engine
        .get_session_arc(&realm_id, session.id())
        .expect("get_session_arc must not error");
    assert!(
        arc.is_none(),
        "policy-expired session must be rejected on read (fail-closed)"
    );
    assert_eq!(
        counting.writes(),
        writes_before,
        "read path must perform zero storage writes for a policy-expired session"
    );

    let before_validate = counting.writes();
    let err = engine
        .validate_token(&realm_id, pair.access_token())
        .expect_err("policy-expired session must reject token");
    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken for policy-expired session, got {err:?}"
    );
    assert_eq!(
        counting.writes(),
        before_validate,
        "validate_token read path must perform zero storage writes"
    );

    let before_sweep = counting.writes();
    let stats = engine.sweep_expired(&realm_id).expect("sweep");
    assert_eq!(
        stats.sessions_evicted, 1,
        "background sweep must evict the deferred policy-expired session"
    );
    assert!(
        counting.writes() > before_sweep,
        "background sweep must persist the eviction (storage write)"
    );
}

#[test]
fn get_session_and_arc_agree_on_validity() {
    let (_dir, engine, clock) = setup_engine();

    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                idle_timeout_secs: Some(300),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let sid = session.id().clone();

    let owned = engine.get_session(&realm_id, &sid).expect("get_session");
    let arc = engine
        .get_session_arc(&realm_id, &sid)
        .expect("get_session_arc");
    assert!(owned.is_some() && arc.is_some(), "valid session: both Some");
    assert_eq!(
        owned.as_ref(),
        arc.as_deref(),
        "valid session: both paths must return byte-identical Session"
    );

    clock.advance(10 * 60 * 1_000_000);
    let owned = engine.get_session(&realm_id, &sid).expect("get_session");
    let arc = engine
        .get_session_arc(&realm_id, &sid)
        .expect("get_session_arc");
    assert!(
        owned.is_none() && arc.is_none(),
        "policy-expired session: both paths must reject fail-closed"
    );

    let session2 = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session 2");
    let sid2 = session2.id().clone();
    engine
        .revoke_session(&realm_id, &sid2)
        .expect("revoke session");
    let owned = engine.get_session(&realm_id, &sid2).expect("get_session");
    let arc = engine
        .get_session_arc(&realm_id, &sid2)
        .expect("get_session_arc");
    assert!(
        owned.is_none() && arc.is_none(),
        "revoked session: both paths must return None"
    );

    let missing = SessionId::generate();
    let owned = engine
        .get_session(&realm_id, &missing)
        .expect("get_session");
    let arc = engine
        .get_session_arc(&realm_id, &missing)
        .expect("get_session_arc");
    assert!(
        owned.is_none() && arc.is_none(),
        "absent session: both paths must return None"
    );
}

#[test]
fn revoke_all_user_sessions_keeps_only_the_named_session() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let kept = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let other = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");

    let revoked = engine
        .revoke_all_user_sessions(&realm_id, user.id(), Some(kept.id()))
        .expect("revoke all");
    assert_eq!(revoked, 1, "only the other session is revoked");
    let live = |id: &SessionId| {
        engine
            .get_session(&realm_id, id)
            .expect("get session")
            .is_some_and(|s| s.is_valid(engine.clock.now()))
    };
    assert!(live(kept.id()), "the named session must be kept");
    assert!(!live(other.id()), "every other session must be revoked");
}
