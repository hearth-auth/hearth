use super::*;

#[tokio::test]
async fn bootstrap_returns_404_in_production_mode() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_returns_admin_credentials_in_dev_mode() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");

    assert!(json.get("realm_id").is_some(), "missing realm_id");
    assert!(json.get("user_id").is_some(), "missing user_id");
    assert!(json.get("access_token").is_some(), "missing access_token");
    assert!(json.get("refresh_token").is_some(), "missing refresh_token");

    let realm_str = json["realm_id"].as_str().expect("realm_id string");
    let _: uuid::Uuid = realm_str.parse().expect("valid realm UUID");
    let user_str = json["user_id"].as_str().expect("user_id string");
    let _: uuid::Uuid = user_str.parse().expect("valid user UUID");

    let token = json["access_token"].as_str().expect("access_token string");
    assert!(!token.is_empty(), "access_token should not be empty");
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_system_token_can_rotate_other_realm_signing_key() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let dev_token = json["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();
    let dev_realm_id = json["realm_id"].as_str().expect("realm_id").to_string();

    let system_token = json["system_access_token"]
        .as_str()
        .expect("system_access_token present")
        .to_string();
    assert!(
        !system_token.is_empty(),
        "system_access_token must be non-empty on first bootstrap"
    );
    let system_realm_id = json["system_realm_id"]
        .as_str()
        .expect("system_realm_id present")
        .to_string();
    assert_eq!(
        system_realm_id,
        uuid::Uuid::nil().to_string(),
        "system_realm_id must be the nil UUID (the reserved system realm)"
    );

    let other = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "other-realm".to_string(),
            config: None,
        })
        .await
        .expect("create other realm");
    let other_id = other.id().as_uuid().to_string();
    let rotate_uri = format!("/admin/realms/{other_id}/rotate-signing-key");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(&rotate_uri)
                .header("Authorization", format!("Bearer {dev_token}"))
                .header("X-Realm-ID", &dev_realm_id)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "dev-realm-scoped token must NOT be able to rotate another realm's key"
    );

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(&rotate_uri)
                .header("Authorization", format!("Bearer {system_token}"))
                .header("X-Realm-ID", &system_realm_id)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "system-realm token must be able to rotate another realm's signing key cross-realm"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn rebootstrap_returns_working_system_token() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let first: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let dev_token = first["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .header("Authorization", format!("Bearer {dev_token}"))
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "re-bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let second: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let system_token = second["system_access_token"]
        .as_str()
        .expect("system_access_token present on re-bootstrap")
        .to_string();
    assert!(
        !system_token.is_empty(),
        "system_access_token must be non-empty on re-bootstrap"
    );
    let system_realm_id = second["system_realm_id"]
        .as_str()
        .expect("system_realm_id present");
    assert_eq!(system_realm_id, uuid::Uuid::nil().to_string());

    let other = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "other-realm".to_string(),
            config: None,
        })
        .await
        .expect("create other realm");
    let other_id = other.id().as_uuid().to_string();
    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/admin/realms/{other_id}/rotate-signing-key"))
                .header("Authorization", format!("Bearer {system_token}"))
                .header("X-Realm-ID", uuid::Uuid::nil().to_string())
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "re-bootstrap system token must manage realms cross-realm"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_returns_admin_password_on_first_call() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let sys = crate::identity::keys::system_realm_id();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let pwd_str = json["admin_password"]
        .as_str()
        .expect("admin_password field present");
    assert!(
        !pwd_str.is_empty(),
        "admin_password must be non-empty on first bootstrap"
    );
    assert_eq!(
        pwd_str,
        crate::protocol::dev_accounts::SYSTEM_ADMIN_PASSWORD,
        "admin_password must match the well-known dev constant"
    );

    let admin = state
        .identity
        .get_user_by_email(&sys, "admin@hearth.test")
        .expect("lookup")
        .expect("user exists");
    let cleartext = crate::identity::CleartextPassword::from_string(pwd_str.to_string());
    assert!(
        state
            .identity
            .verify_password(&sys, admin.id(), cleartext)
            .await
            .expect("verify"),
        "returned admin_password must authenticate the system admin user"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_does_not_reset_password_on_second_call() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let sys = crate::identity::keys::system_realm_id();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let first: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let access_token = first["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let admin = state
        .identity
        .get_user_by_email(&sys, "admin@hearth.test")
        .expect("lookup")
        .expect("user exists");
    let new_pwd = crate::identity::CleartextPassword::from_string("ChangedPassword!99".to_string());
    state
        .identity
        .set_password(&sys, admin.id(), new_pwd)
        .await
        .expect("set changed password");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .header("Authorization", format!("Bearer {access_token}"))
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "re-bootstrap must succeed");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let second: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let pwd_on_reboot = second
        .get("admin_password")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(
        pwd_on_reboot.is_empty(),
        "admin_password must NOT be returned on re-bootstrap"
    );
    assert!(
        state
            .identity
            .verify_password(
                &sys,
                admin.id(),
                crate::identity::CleartextPassword::from_string("ChangedPassword!99".to_string()),
            )
            .await
            .expect("verify"),
        "re-bootstrap must NOT reset the admin password"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_seed_password_sets_verifiable_credential() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let realm = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "seedpw-realm".to_string(),
            config: None,
        })
        .await
        .expect("create realm");
    let user = state
        .identity
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: "loaduser@loadtest.test".to_string(),
                display_name: "Load User".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create user");

    let pw = "L0adT3st!KnownPassword";
    let body = serde_json::json!({
        "user_id": user.id().as_uuid().to_string(),
        "password": pw,
    });
    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/dev/seed-password")
                .header("X-Realm-ID", realm.id().as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "seed-password must succeed in dev mode"
    );

    let cleartext = crate::identity::CleartextPassword::from_string(pw.to_string());
    assert!(
        state
            .identity
            .verify_password(realm.id(), user.id(), cleartext)
            .await
            .expect("verify"),
        "seeded password must authenticate the user (login / KDF plane)"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_probe_user_returns_user_id_for_known_email() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let realm = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "probe-realm".to_string(),
            config: None,
        })
        .await
        .expect("create realm");
    let user = state
        .identity
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: "probe@probe.test".to_string(),
                display_name: "Probe User".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create user");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri(
                    "/dev/probe-user?realm_id=<RID>&email=probe%40probe.test"
                        .replace("<RID>", &realm.id().as_uuid().to_string()),
                )
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(
        json.get("user_id").and_then(serde_json::Value::as_str),
        Some(user.id().as_uuid().to_string().as_str()),
        "probe must resolve a known email to its user id"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_seed_token_and_session_work_in_a_realm_that_requires_mfa() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let realm = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "seed-mfa-realm".to_string(),
            config: Some(crate::identity::RealmConfig {
                mfa_required: Some(true).into(),
                ..Default::default()
            }),
        })
        .await
        .expect("create realm");
    let user = state
        .identity
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: "seed@seed.test".to_string(),
                display_name: "Seed User".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create user");
    assert!(
        state
            .identity
            .effective_mfa_requirement(realm.id(), user.id(), None)
            .await
            .expect("mfa requirement"),
        "precondition: the default realm policy requires MFA"
    );

    for path in ["/dev/seed-token", "/dev/seed-session"] {
        let resp = router(Arc::clone(&state))
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "application/json")
                    .header("x-realm-id", realm.id().as_uuid().to_string())
                    .body(axum::body::Body::from(
                        serde_json::json!({"user_id": user.id().as_uuid().to_string()}).to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::CREATED, "{path}");
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_probe_user_unknown_email_is_200_with_null_id() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let realm = crate::core::RealmId::generate();

    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri(
                    "/dev/probe-user?realm_id=<RID>&email=nobody%40probe.test"
                        .replace("<RID>", &realm.as_uuid().to_string()),
                )
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "an absent user must stay a 200 — the sweep measures latency, not existence"
    );
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert!(
        json.get("user_id").is_some_and(serde_json::Value::is_null),
        "unknown email must report user_id: null, got {json}"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_seed_password_rejects_invalid_user_id() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let realm = crate::core::RealmId::generate();

    let body = serde_json::json!({"user_id": "not-a-uuid", "password": "x"});
    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/dev/seed-password")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dev_seed_password_absent_in_production_mode() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());

    let body = serde_json::json!({"user_id": uuid::Uuid::nil().to_string(), "password": "x"});
    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/dev/seed-password")
                .header("X-Realm-ID", uuid::Uuid::nil().to_string())
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_requires_auth_on_second_call() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "unauthenticated re-bootstrap must return 401"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_returns_fixed_dev_password_on_first_call() {
    async fn first_password(dir: &std::path::Path) -> String {
        let state = test_state_dev(dir);
        let resp = router(state)
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/admin/bootstrap")
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 10_000)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        json["admin_password"]
            .as_str()
            .expect("admin_password")
            .to_string()
    }

    let dir_a = tempfile::tempdir().expect("tempdir a");
    let dir_b = tempfile::tempdir().expect("tempdir b");
    let pwd_a = first_password(dir_a.path()).await;
    let pwd_b = first_password(dir_b.path()).await;

    assert_eq!(
        pwd_a,
        crate::protocol::dev_accounts::SYSTEM_ADMIN_PASSWORD,
        "first bootstrap must return the well-known dev constant"
    );
    assert_eq!(
        pwd_b,
        crate::protocol::dev_accounts::SYSTEM_ADMIN_PASSWORD,
        "second fresh install must also return the well-known dev constant"
    );
}
