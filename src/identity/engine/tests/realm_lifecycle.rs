use super::*;
use crate::audit::{acting_as, Actor, AuditContext, AuditQuery};

#[test]
fn create_realm_returns_assigned_id() {
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "acme-corp".to_string(),
            config: None,
        })
        .expect("create realm");

    assert_eq!(realm.name(), "acme-corp");
    assert_eq!(realm.status(), RealmStatus::Active);

    let loaded = engine
        .get_realm(realm.id())
        .expect("get realm")
        .expect("realm should exist");
    assert_eq!(loaded.id(), realm.id());
    assert_eq!(loaded.name(), "acme-corp");
}

#[test]
fn create_realm_with_custom_config() {
    let (_dir, engine, _clock) = setup_engine();

    let config = RealmConfig {
        session_ttl_micros: Some(3_600_000_000),
        password_memory_cost: Some(65536),
        password_time_cost: Some(3),
        ..RealmConfig::default()
    };
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "custom-corp".to_string(),
            config: Some(config.clone()),
        })
        .expect("create realm");

    assert_eq!(realm.config(), &config);
}

#[test]
fn get_nonexistent_realm_returns_none() {
    let (_dir, engine, _clock) = setup_engine();

    let result = engine.get_realm(&RealmId::generate()).expect("get realm");
    assert!(result.is_none());
}

#[test]
fn create_realm_rejects_duplicate_name() {
    let (_dir, engine, _clock) = setup_engine();

    engine
        .create_realm(&CreateRealmRequest {
            name: "duplicate-corp".to_string(),
            config: None,
        })
        .expect("first create_realm should succeed");

    let err = engine
        .create_realm(&CreateRealmRequest {
            name: "duplicate-corp".to_string(),
            config: None,
        })
        .expect_err("second create_realm with same name should fail");

    assert!(
        matches!(err, IdentityError::DuplicateRealmName),
        "expected DuplicateRealmName, got {err:?}"
    );

    let realm = engine
        .get_realm_by_name("duplicate-corp")
        .expect("get_realm_by_name")
        .expect("realm should exist");
    assert_eq!(realm.name(), "duplicate-corp");
}

#[test]
fn realm_scoped_user_isolation() {
    let (_dir, engine, _clock) = setup_engine();

    let realm_a = engine
        .create_realm(&CreateRealmRequest {
            name: "realm-a".to_string(),
            config: None,
        })
        .expect("create realm A");
    let realm_b = engine
        .create_realm(&CreateRealmRequest {
            name: "realm-b".to_string(),
            config: None,
        })
        .expect("create realm B");

    let user_a = engine
        .create_user(
            realm_a.id(),
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create user in A");

    let found = engine
        .get_user(realm_a.id(), user_a.id())
        .expect("get user in A");
    assert!(found.is_some());

    let not_found = engine
        .get_user(realm_b.id(), user_a.id())
        .expect("get user in B");
    assert!(not_found.is_none());

    let user_b = engine
        .create_user(
            realm_b.id(),
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice B".to_string(),
                ..Default::default()
            },
        )
        .expect("create same email in B");
    assert_ne!(user_a.id(), user_b.id());
}

#[test]
fn per_realm_signing_keys_are_independent() {
    let (_dir, engine, _clock) = setup_engine();

    let realm_a = engine
        .create_realm(&CreateRealmRequest {
            name: "realm-a".to_string(),
            config: None,
        })
        .expect("create realm A");
    let realm_b = engine
        .create_realm(&CreateRealmRequest {
            name: "realm-b".to_string(),
            config: None,
        })
        .expect("create realm B");

    let jwks_a = engine.realm_jwks(realm_a.id()).expect("jwks A");
    let jwks_b = engine.realm_jwks(realm_b.id()).expect("jwks B");

    assert_eq!(jwks_a.keys.len(), 1);
    assert_eq!(jwks_b.keys.len(), 1);

    assert_ne!(jwks_a.keys[0].kid, jwks_b.keys[0].kid);
    assert_ne!(jwks_a.keys[0].x, jwks_b.keys[0].x);
}

#[test]
fn update_realm_config_applies_only_to_target() {
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "original-name".to_string(),
            config: None,
        })
        .expect("create realm");

    assert!(realm.config().session_ttl_micros.is_none());

    let new_config = RealmConfig {
        session_ttl_micros: Some(7_200_000_000),
        password_memory_cost: Some(32768),
        ..RealmConfig::default()
    };
    let updated = engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                name: Some("updated-name".to_string()),
                status: None,
                config: Some(new_config.clone()),
            },
        )
        .expect("update realm");

    assert_eq!(updated.name(), "updated-name");
    assert_eq!(updated.config(), &new_config);

    let loaded = engine
        .get_realm(realm.id())
        .expect("get")
        .expect("should exist");
    assert_eq!(loaded.name(), "updated-name");
    assert_eq!(loaded.config(), &new_config);
}

#[test]
fn update_nonexistent_realm_returns_not_found() {
    let (_dir, engine, _clock) = setup_engine();

    let err = engine
        .update_realm(
            &RealmId::generate(),
            &UpdateRealmRequest {
                name: Some("nope".to_string()),
                ..UpdateRealmRequest::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::RealmNotFound));
}

#[test]
fn update_realm_rejects_webhook_config_without_hmac_secret() {
    use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "webhook-realm".to_string(),
            config: None,
        })
        .expect("create realm");

    let err = engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    pre_token_webhook: Some(PreTokenWebhookConfig {
                        url: "https://localhost:9999/enrich".to_string(),
                        timeout_ms: 1000,
                        on_error: PreTokenWebhookErrorPolicy::FailOpen,
                        hmac_secret: None,
                    }),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect_err("must reject webhook without hmac_secret");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got {err:?}"
    );
    if let IdentityError::InvalidInput { reason } = err {
        assert!(
            reason.contains("hmac_secret"),
            "error reason must mention hmac_secret, got: {reason}"
        );
    }
}

#[test]
fn update_realm_rejects_webhook_config_with_empty_hmac_secret() {
    use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "webhook-realm-empty".to_string(),
            config: None,
        })
        .expect("create realm");

    let err = engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    pre_token_webhook: Some(PreTokenWebhookConfig {
                        url: "https://localhost:9999/enrich".to_string(),
                        timeout_ms: 1000,
                        on_error: PreTokenWebhookErrorPolicy::FailOpen,
                        hmac_secret: Some(String::new()),
                    }),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect_err("must reject webhook with empty hmac_secret");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got {err:?}"
    );
}

#[test]
fn update_realm_accepts_webhook_config_with_hmac_secret() {
    use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "webhook-realm-ok".to_string(),
            config: None,
        })
        .expect("create realm");

    engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    pre_token_webhook: Some(PreTokenWebhookConfig {
                        url: "https://localhost:9999/enrich".to_string(),
                        timeout_ms: 1000,
                        on_error: PreTokenWebhookErrorPolicy::FailOpen,
                        hmac_secret: Some("my-strong-secret".to_string()),
                    }),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("webhook config with hmac_secret must be accepted");
}

#[test]
fn create_realm_rejects_webhook_config_without_hmac_secret() {
    use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

    let (_dir, engine, _clock) = setup_engine();

    let err = engine
        .create_realm(&CreateRealmRequest {
            name: "webhook-realm-create".to_string(),
            config: Some(RealmConfig {
                pre_token_webhook: Some(PreTokenWebhookConfig {
                    url: "https://localhost:9999/enrich".to_string(),
                    timeout_ms: 1000,
                    on_error: PreTokenWebhookErrorPolicy::FailOpen,
                    hmac_secret: None,
                }),
                ..RealmConfig::default()
            }),
        })
        .expect_err("must reject webhook without hmac_secret on create");

    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got {err:?}"
    );
}

#[test]
fn delete_realm_leaves_no_keys_in_the_realms_key_space() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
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
    .expect("engine creation");

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "swept-corp".to_string(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let user = engine
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "sweep-me@example.com".to_string(),
                display_name: "Sweep Me".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    let pw1 = CleartextPassword::from_string("valid-password123".to_string());
    engine
        .set_password(&realm_id, user.id(), &pw1)
        .expect("set password 1");
    let pw2 = CleartextPassword::from_string("valid-password456".to_string());
    engine
        .set_password(&realm_id, user.id(), &pw2)
        .expect("set password 2");
    engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");

    archive_test_realm(&engine, &realm_id);
    engine.delete_realm(&realm_id).expect("delete realm");

    let survivors = storage
        .scan(&realm_id, &[], &[0xFF; 256])
        .expect("full key-space scan");
    let names: Vec<String> = survivors
        .iter()
        .map(|e| String::from_utf8_lossy(&e.key).into_owned())
        .collect();
    assert!(
        names.is_empty(),
        "{} key(s) survived realm deletion: {names:?}",
        names.len()
    );
}

async fn system_realm_keys_after_realm_delete(background_threshold: usize) -> Vec<String> {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        cascade_background_threshold: background_threshold,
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
    .expect("engine creation");

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "cascade-corp".to_string(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let user = engine
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "cascade@example.com".to_string(),
                display_name: "Cascade".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    let pw = CleartextPassword::from_string("valid-password123".to_string());
    engine
        .set_password(&realm_id, user.id(), &pw)
        .expect("set password");

    archive_test_realm(&engine, &realm_id);
    engine.delete_realm(&realm_id).expect("delete realm");

    for _ in 0..16 {
        tokio::task::yield_now().await;
    }

    let uuid = realm_id.as_uuid().to_string();
    let mut survivors: Vec<String> = storage
        .scan(&keys::system_realm_id(), &[], &[0xFF; 256])
        .expect("system realm scan")
        .iter()
        .map(|e| String::from_utf8_lossy(&e.key).replace(&uuid, "<realm>"))
        .filter(|k| !k.starts_with("audit:"))
        .collect();
    survivors.sort();
    survivors
}

#[tokio::test]
async fn both_cascade_branches_leave_the_same_system_realm_state() {
    let synchronous = system_realm_keys_after_realm_delete(usize::MAX).await;
    let backgrounded = system_realm_keys_after_realm_delete(0).await;

    assert_eq!(
        synchronous, backgrounded,
        "the backgrounded cascade must leave the same system-realm state as \
         the synchronous one; deletion completeness must not depend on realm size"
    );
}

#[test]
fn archived_realm_refuses_mutations() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    engine
        .update_realm(
            &realm,
            &UpdateRealmRequest {
                name: None,
                status: Some(RealmStatus::Archived),
                config: None,
            },
        )
        .expect("archive realm");

    let pw = CleartextPassword::from_string("valid-password789".to_string());
    assert!(
        matches!(
            engine.set_password(&realm, user.id(), &pw),
            Err(IdentityError::RealmSuspended)
        ),
        "set_password must be refused on an archived realm"
    );

    assert!(
        matches!(
            engine.register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "Late App".to_string(),
                    redirect_uris: vec!["https://late.example.com/cb".to_string()],
                    grant_types: vec!["authorization_code".to_string()],
                    ..Default::default()
                },
            ),
            Err(IdentityError::RealmSuspended)
        ),
        "register_client must be refused on an archived realm"
    );

    assert!(
        matches!(
            engine.delete_user(&realm, user.id()),
            Err(IdentityError::RealmSuspended)
        ),
        "delete_user must be refused on an archived realm"
    );

    let session = {
        engine
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    name: None,
                    status: Some(RealmStatus::Active),
                    config: None,
                },
            )
            .expect("reactivate");
        let s = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");
        engine
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    name: None,
                    status: Some(RealmStatus::Archived),
                    config: None,
                },
            )
            .expect("re-archive");
        s
    };
    assert!(
        matches!(
            engine.revoke_session(&realm, session.id()),
            Err(IdentityError::RealmSuspended)
        ),
        "revoke_session must be refused on an archived realm"
    );

    engine
        .delete_realm(&realm)
        .expect("delete_realm must succeed on an archived realm");
}

#[test]
fn delete_realm_cascades_all_data() {
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "doomed-corp".to_string(),
            config: None,
        })
        .expect("create realm");

    let user1 = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "user1@example.com".to_string(),
                display_name: "User 1".to_string(),
                ..Default::default()
            },
        )
        .expect("create user 1");
    let user2 = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "user2@example.com".to_string(),
                display_name: "User 2".to_string(),
                ..Default::default()
            },
        )
        .expect("create user 2");

    let pw = CleartextPassword::from_string("valid-password123".to_string());
    engine
        .set_password(realm.id(), user1.id(), &pw)
        .expect("set password");

    let session = engine
        .create_session(realm.id(), user1.id(), &SessionContext::default())
        .expect("create session");

    archive_test_realm(&engine, realm.id());
    engine.delete_realm(realm.id()).expect("delete realm");

    let loaded = engine.get_realm(realm.id()).expect("get realm");
    assert!(loaded.is_none(), "realm record should be deleted");

    assert!(engine
        .get_user(realm.id(), user1.id())
        .expect("get")
        .is_none());
    assert!(engine
        .get_user(realm.id(), user2.id())
        .expect("get")
        .is_none());

    assert!(engine
        .get_session(realm.id(), session.id())
        .expect("get")
        .is_none());

    let jwks_err = engine.realm_jwks(realm.id());
    assert!(jwks_err.is_err(), "signing key should be deleted");
}

#[test]
fn delete_nonexistent_realm_returns_not_found() {
    let (_dir, engine, _clock) = setup_engine();

    let err = engine
        .delete_realm(&RealmId::generate())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::RealmNotFound));
}

#[test]
fn realm_status_cache_active_after_create() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);

    let cache = engine.realm_status_cache.load();
    let status = cache.get(&realm_id).copied();
    assert_eq!(
        status,
        Some(RealmStatus::Active),
        "realm_status_cache must contain Active immediately after create_realm"
    );
}

#[test]
fn validate_token_reflects_suspend_via_cache() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);

    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    clock.advance(1_000_000);

    engine
        .validate_token(&realm_id, pair.access_token())
        .expect("token valid for active realm");

    engine
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                name: None,
                status: Some(RealmStatus::Suspended),
                config: None,
            },
        )
        .expect("suspend realm");

    {
        let cache = engine.realm_status_cache.load();
        assert_eq!(
            cache.get(&realm_id).copied(),
            Some(RealmStatus::Suspended),
            "cache must reflect Suspended after update_realm"
        );
    }

    let err = engine
        .validate_token(&realm_id, pair.access_token())
        .expect_err("suspended realm must reject tokens");
    assert!(
        matches!(err, IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[test]
fn realm_status_cache_cleared_after_delete() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);

    assert!(
        engine.realm_status_cache.load().contains_key(&realm_id),
        "realm must be in cache after create"
    );

    archive_test_realm(&engine, &realm_id);
    engine.delete_realm(&realm_id).expect("delete realm");

    assert!(
        !engine.realm_status_cache.load().contains_key(&realm_id),
        "realm must be removed from cache after delete"
    );
}

#[test]
fn realm_status_cache_populated_on_restart() {
    use crate::audit::EmbeddedAuditEngine;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    let dir = tempfile::tempdir().expect("tempdir");
    let realm_id;
    let suspended_id;

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine");

        realm_id = create_test_realm(&engine);
        suspended_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("suspended-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create suspended realm")
            .id()
            .clone();

        engine
            .update_realm(
                &suspended_id,
                &UpdateRealmRequest {
                    status: Some(RealmStatus::Suspended),
                    name: None,
                    config: None,
                },
            )
            .expect("suspend");
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("reopen"))
            as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine2 = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine2");

        let cache = engine2.realm_status_cache.load();
        assert_eq!(
            cache.get(&realm_id).copied(),
            Some(RealmStatus::Active),
            "active realm must be Active in cache after restart"
        );
        assert_eq!(
            cache.get(&suspended_id).copied(),
            Some(RealmStatus::Suspended),
            "suspended realm must be Suspended in cache after restart"
        );
    }
}

#[test]
fn populate_realm_status_cache_fails_hard_on_corrupted_record() {
    use crate::audit::EmbeddedAuditEngine;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    let dir = tempfile::tempdir().expect("tempdir");

    let realm_id;
    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine");

        realm_id = create_test_realm(&engine);

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(&realm_id);
        storage
            .put(&sys_realm, &realm_key, b"not-valid-json{{{")
            .expect("corrupt put");
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("reopen"))
            as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let result = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        );

        assert!(
            result.is_err(),
            "engine must refuse to initialize when a realm record is corrupted \
             (fail-closed, not fail-open)"
        );
    }
}

#[tokio::test]
async fn a_realm_deletion_in_the_background_names_the_admin_before_it_starts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000))) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::new(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            cascade_background_threshold: 0,
            ..IdentityConfig::default()
        },
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");
    let realm = create_test_realm(&engine);
    archive_test_realm(&engine, &realm);
    let admin = UserId::generate();
    let who = AuditContext {
        actor: Actor::User(admin.clone()),
        metadata: None,
    };

    acting_as(Some(who), || engine.delete_realm(&realm)).expect("delete realm");

    let query = AuditQuery {
        action: Some(AuditAction::RealmDeleted),
        ..AuditQuery::for_realm(keys::system_realm_id())
    };
    let events = || audit.query(&query).expect("audit query");
    assert_eq!(events().len(), 1, "recorded before the deletion runs");
    assert_eq!(events()[0].actor, admin.as_uuid().to_string());
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    while engine.get_realm(&realm).expect("get realm").is_some() {
        assert!(tokio::time::Instant::now() < deadline, "the deletion ends");
        tokio::task::yield_now().await;
    }
    assert_eq!(events().len(), 1, "one event for one deletion");
}
