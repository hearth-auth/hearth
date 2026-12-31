use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::RealmId;
use hearth::identity::{
    AttributeDefinition, AttributeDefinitions, CleartextPassword, CreateUserRequest, IdentityError,
    RealmQuotaConfig, RequiredAction, SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

fn build_app(harness: &common::TestHarness) -> axum::Router {
    let state = Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    router(state)
}

fn admin_token(harness: &common::TestHarness, realm: &RealmId) -> String {
    let user = harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: "admin@test.example".into(),
                display_name: "Admin User".into(),
                first_name: "Admin".into(),
                last_name: "User".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create admin");

    let role = harness
        .rbac()
        .get_role_by_name(realm, "realm.admin")
        .expect("lookup role")
        .expect("realm.admin seeded");
    harness
        .rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign admin role");

    let session = harness
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    harness
        .identity()
        .issue_tokens(realm, user.id(), session.id())
        .expect("issue tokens")
        .access_token()
        .to_string()
}

async fn resp_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("parse JSON")
}

async fn resp_text(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("UTF-8")
}

#[tokio::test]
async fn search_users_returns_matching_results() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    for (email, name) in &[
        ("alice@example.com", "Alice Smith"),
        ("bob@example.com", "Bob Jones"),
    ] {
        h.identity()
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: (*email).into(),
                    display_name: (*name).into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user");
    }

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?search=alice")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    let items = body["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1, "expected one match");
    assert_eq!(items[0]["email"], "alice@example.com");
}

#[tokio::test]
async fn search_users_short_query_matches_the_start_of_the_email() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    for (email, name) in [
        ("alice@example.com", "Alice Clark"),
        ("carla@example.com", "Carla"),
    ] {
        h.identity()
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: email.into(),
                    display_name: name.into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user");
    }

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?search=c")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    let emails: Vec<&str> = body["items"]
        .as_array()
        .expect("items array")
        .iter()
        .map(|u| u["email"].as_str().expect("email"))
        .collect();
    assert_eq!(emails, ["carla@example.com"]);
    assert_eq!(body["total"], 1);
}

#[tokio::test]
async fn search_users_too_broad_glob_is_a_bad_request() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?search=*a*")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn list_users_without_search_returns_paginated_results() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "user@example.com".into(),
                display_name: "Test User".into(),
                first_name: "Test".into(),
                last_name: "User".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    assert!(
        !body["items"].as_array().expect("items").is_empty(),
        "at least one user"
    );
}

#[tokio::test]
async fn import_users_creates_all_valid_entries() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let payload = serde_json::json!({
        "users": [
            {
                "email": "import1@example.com",
                "display_name": "Import One",
                "first_name": "Import",
                "last_name": "One",
                "status": "active"
            },
            {
                "email": "import2@example.com",
                "display_name": "Import Two",
                "status": "disabled",
                "attributes": {"plan": "enterprise"}
            }
        ]
    });

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/import")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    assert_eq!(body["imported"], 2, "both users should be imported");
    assert_eq!(body["failed"], 0, "no failures expected");
    assert_eq!(body["total"], 2);

    let u1 = h
        .identity()
        .get_user_by_email(&realm, "import1@example.com")
        .expect("lookup")
        .expect("import1 must exist");
    assert_eq!(u1.display_name(), "Import One");

    let u2 = h
        .identity()
        .get_user_by_email(&realm, "import2@example.com")
        .expect("lookup")
        .expect("import2 must exist");
    assert_eq!(u2.status(), hearth::identity::UserStatus::Disabled);
}

#[tokio::test]
async fn import_users_reports_per_item_errors() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "existing@example.com".into(),
                display_name: "Existing User".into(),
                first_name: "Existing".into(),
                last_name: "User".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create existing user");

    let payload = serde_json::json!({
        "users": [
            {"email": "new@example.com", "display_name": "New User"},
            {"email": "existing@example.com", "display_name": "Existing User"}
        ]
    });

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/import")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    assert_eq!(body["imported"], 1);
    assert_eq!(body["failed"], 1);

    let results = body["results"].as_array().expect("results array");
    let failed = results
        .iter()
        .find(|r| !r["error"].is_null())
        .expect("one failed result");
    assert_eq!(failed["email"], "existing@example.com");
}

#[tokio::test]
async fn import_users_invalid_status_returns_per_item_error() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let payload = serde_json::json!({
        "users": [
            {"email": "good@example.com", "display_name": "Good User", "status": "active"},
            {"email": "bad@example.com", "display_name": "Bad User", "status": "bogus_status"}
        ]
    });

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/import")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    assert_eq!(body["imported"], 1);
    assert_eq!(body["failed"], 1);
}

#[tokio::test]
async fn import_users_empty_array_returns_400() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/import")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"users":[]}"#))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

async fn post_import(
    h: &common::TestHarness,
    realm: &RealmId,
    token: &str,
    payload: &serde_json::Value,
) -> (StatusCode, String) {
    post_import_raw(h, realm, Some(token), payload.to_string()).await
}

async fn post_import_raw(
    h: &common::TestHarness,
    realm: &RealmId,
    token: Option<&str>,
    body: String,
) -> (StatusCode, String) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/users/import")
        .header("X-Realm-ID", realm.as_uuid().to_string())
        .header("Content-Type", "application/json");
    if let Some(token) = token {
        req = req.header("Authorization", format!("Bearer {token}"));
    }
    let resp = build_app(h)
        .oneshot(req.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    let status = resp.status();
    (status, resp_text(resp).await)
}

fn head(text: &str) -> &str {
    text.get(..300).unwrap_or(text)
}

fn import_body_of(len: usize) -> String {
    let frame = r#"{"users":[{"email":"big@example.com","display_name":""}]}"#;
    let name = "x".repeat(len - frame.len());
    let body = format!(r#"{{"users":[{{"email":"big@example.com","display_name":"{name}"}}]}}"#);
    assert_eq!(body.len(), len);
    body
}

#[tokio::test]
async fn import_users_takes_10000_entries_with_password_hashes_in_one_request() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let hash = bcrypt::hash("Bulk-Import-1", 4).expect("bcrypt hash");
    let users: Vec<serde_json::Value> = (0..10_000)
        .map(|i| {
            serde_json::json!({
                "email": format!("bulk{i:05}@example.com"),
                "display_name": format!("Bulk User {i}"),
                "first_name": "Bulk",
                "last_name": format!("User {i}"),
                "password_hash": hash,
            })
        })
        .collect();
    let payload = serde_json::json!({ "users": users });
    let size = payload.to_string().len();
    assert!(
        size > 1024 * 1024,
        "the request must be above 1 MiB to test the limit: {size} bytes"
    );

    let (status, text) = post_import(&h, &realm, &token, &payload).await;
    assert_eq!(status, StatusCode::OK, "{}", head(&text));
    let body: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(body["imported"], 10_000, "{}", head(&text));
    assert_eq!(body["failed"], 0, "{}", head(&text));

    let last = h
        .identity()
        .get_user_by_email(&realm, "bulk09999@example.com")
        .expect("lookup")
        .expect("the last entry must exist");
    assert!(
        h.identity()
            .verify_password(
                &realm,
                last.id(),
                &CleartextPassword::from_string("Bulk-Import-1".to_string()),
            )
            .expect("verify"),
        "the last entry must sign in with the imported hash"
    );
}

#[tokio::test]
async fn import_users_without_a_token_is_refused_before_the_body_is_read() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let (status, text) = post_import_raw(&h, &realm, None, import_body_of(17 * 1024 * 1024)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{}", head(&text));
}

#[tokio::test]
async fn import_users_refuses_a_body_above_16_mib() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let (status, text) = post_import_raw(
        &h,
        &realm,
        Some(&token),
        import_body_of(16 * 1024 * 1024 + 1),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{}", head(&text));
}

#[tokio::test]
async fn import_users_refuses_a_deeply_nested_body() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let nested = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let body = format!(
        r#"{{"users":[{{"email":"a@example.com","display_name":"A","attributes":{{"x":{nested}}}}}]}}"#
    );
    let (status, text) = post_import_raw(&h, &realm, Some(&token), body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{}", head(&text));
    assert!(text.contains("nesting depth"), "{}", head(&text));
}

fn assert_entry_refused(
    h: &common::TestHarness,
    realm: &RealmId,
    body: &serde_json::Value,
    email: &str,
) -> String {
    let results = body["results"].as_array().expect("results array");
    let entry = results
        .iter()
        .find(|r| r["email"] == email)
        .unwrap_or_else(|| panic!("no result for {email}: {body}"));
    let error = entry["error"]
        .as_str()
        .unwrap_or_else(|| panic!("{email} must be refused: {entry}"))
        .to_string();
    assert!(
        h.identity()
            .get_user_by_email(realm, email)
            .expect("lookup")
            .is_none(),
        "a refused entry must create no user: {email}"
    );
    error
}

#[tokio::test]
async fn import_users_with_password_hash_signs_in_with_that_password() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let bcrypt_hash = bcrypt::hash("Bcrypt-Import-1", 4).expect("bcrypt hash");
    let bcrypt_2y_hash = bcrypt::hash("Bcrypt-2y-Import-1", 4)
        .expect("bcrypt hash")
        .replacen("$2b$", "$2y$", 1);
    let argon2_hash = {
        use argon2::password_hash::{PasswordHasher as _, SaltString};
        let salt = SaltString::encode_b64(b"import-test-salt").expect("salt");
        argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(64, 1, 1, None).expect("params"),
        )
        .hash_password(b"Argon2-Import-1", &salt)
        .expect("argon2 hash")
        .to_string()
    };

    let payload = serde_json::json!({
        "users": [
            {"email": "bcrypt@example.com", "display_name": "Bcrypt", "password_hash": bcrypt_hash},
            {"email": "argon2@example.com", "display_name": "Argon2", "password_hash": argon2_hash},
            {"email": "bcrypt2y@example.com", "display_name": "Bcrypt 2y", "password_hash": bcrypt_2y_hash},
            {"email": "nohash@example.com", "display_name": "No Hash"}
        ]
    });
    let (status, text) = post_import(&h, &realm, &token, &payload).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let body: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(body["imported"], 4, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert!(
        !text.contains(&bcrypt_hash)
            && !text.contains(&argon2_hash)
            && !text.contains(&bcrypt_2y_hash),
        "the response must not echo a password hash: {text}"
    );

    for (email, password) in [
        ("bcrypt@example.com", "Bcrypt-Import-1"),
        ("argon2@example.com", "Argon2-Import-1"),
        ("bcrypt2y@example.com", "Bcrypt-2y-Import-1"),
    ] {
        let user = h
            .identity()
            .get_user_by_email(&realm, email)
            .expect("lookup")
            .unwrap_or_else(|| panic!("{email} must exist"));
        let wrong = h
            .identity()
            .verify_password(
                &realm,
                user.id(),
                &CleartextPassword::from_string("Wrong-Password-1".to_string()),
            )
            .expect("verify wrong password");
        assert!(!wrong, "{email}: a wrong password must not match");
        let right = h
            .identity()
            .verify_password(
                &realm,
                user.id(),
                &CleartextPassword::from_string(password.to_string()),
            )
            .expect("verify imported password");
        assert!(
            right,
            "{email}: the password of the imported hash must match"
        );
    }

    let no_hash = h
        .identity()
        .get_user_by_email(&realm, "nohash@example.com")
        .expect("lookup")
        .expect("nohash must exist");
    assert!(
        !h.identity()
            .has_password_credential(&realm, no_hash.id())
            .expect("credential lookup"),
        "an entry without password_hash gets no password"
    );
}

#[tokio::test]
async fn import_users_refuses_a_password_hash_it_cannot_verify() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let refused = [
        (
            "md5@example.com",
            "5f4dcc3b5aa765d61d8327deb882cf99".to_string(),
        ),
        ("short-bcrypt@example.com", "$2b$10$tooshort".to_string()),
        (
            "argon2i@example.com",
            format!(
                "$argon2i$v=19$m=65536,t=2,p=1$c2FsdHNhbHQ${}",
                "A".repeat(43)
            ),
        ),
        (
            "pbkdf2@example.com",
            "$pbkdf2-sha256$i=27500$c2FsdHNhbHQ".to_string(),
        ),
        (
            "pbkdf2-empty@example.com",
            "$pbkdf2-sha256$i=27500$c2FsdHNhbHQ$".to_string(),
        ),
        ("empty@example.com", String::new()),
    ];
    let mut users: Vec<serde_json::Value> = refused
        .iter()
        .map(|(email, hash)| {
            serde_json::json!({"email": email, "display_name": "Refused", "password_hash": hash})
        })
        .collect();
    users.push(serde_json::json!({"email": "valid@example.com", "display_name": "Valid"}));

    let payload = serde_json::json!({ "users": users });
    let (status, text) = post_import(&h, &realm, &token, &payload).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let body: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(body["imported"], 1, "{body}");
    assert_eq!(body["failed"], refused.len(), "{body}");

    for (email, hash) in &refused {
        let error = assert_entry_refused(&h, &realm, &body, email);
        assert!(
            error.contains("password_hash"),
            "{email}: the error must name the field: {error}"
        );
        if !hash.is_empty() {
            assert!(!text.contains(hash.as_str()), "the response echoed {hash}");
        }
    }
}

async fn import_hashes(
    h: &common::TestHarness,
    realm: &RealmId,
    hashes: &[(&str, String)],
) -> serde_json::Value {
    let users: Vec<serde_json::Value> = hashes
        .iter()
        .map(|(email, hash)| {
            serde_json::json!({"email": email, "display_name": "Imported", "password_hash": hash})
        })
        .collect();
    let payload = serde_json::json!({ "users": users });
    let (status, text) = post_import(h, realm, &admin_token(h, realm), &payload).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    serde_json::from_str(&text).expect("JSON")
}

fn argon2_import_hash(memory_kib: u32, time: u32) -> String {
    let digest = "A".repeat(43);
    format!("$argon2id$v=19$m={memory_kib},t={time},p=1$c2FsdHNhbHQ${digest}")
}

#[tokio::test]
async fn import_users_limits_the_work_factor_of_a_password_hash() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let digest = "A".repeat(43);
    let bcrypt_of_cost = |cost: u32| {
        let hash = bcrypt::hash("Limit-1", 4).expect("bcrypt hash");
        hash.replacen("$04$", &format!("${cost}$"), 1)
    };
    let scrypt = |log_n: u32| format!("$scrypt$ln={log_n},r=8,p=1$c2FsdHNhbHQ${digest}");
    let pbkdf2 = |rounds: u32| format!("$pbkdf2-sha256$i={rounds}$c2FsdHNhbHQ${digest}");
    let accepted = [
        ("bcrypt-13@example.com", bcrypt_of_cost(13)),
        ("argon2-at@example.com", argon2_import_hash(19_456, 16)),
        ("scrypt-17@example.com", scrypt(17)),
        ("pbkdf2-at@example.com", pbkdf2(1_200_000)),
    ];
    let refused = [
        ("bcrypt-14@example.com", bcrypt_of_cost(14)),
        ("argon2-over@example.com", argon2_import_hash(19_456, 17)),
        ("scrypt-18@example.com", scrypt(18)),
        ("pbkdf2-over@example.com", pbkdf2(1_200_001)),
    ];
    let body = import_hashes(&h, &realm, &[accepted.clone(), refused.clone()].concat()).await;

    assert_eq!(body["imported"], accepted.len(), "{body}");
    assert_eq!(body["failed"], refused.len(), "{body}");
    for (email, _) in &refused {
        let error = assert_entry_refused(&h, &realm, &body, email);
        for part in ["password_hash", "above the import limit", "password email"] {
            assert!(error.contains(part), "{email}: no '{part}' in: {error}");
        }
    }
}

#[tokio::test]
async fn import_users_accepts_argon2_hashes_up_to_the_cost_of_the_realm() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let config = hearth::identity::RealmConfig {
        password_memory_cost: Some(131_072),
        password_time_cost: Some(4),
        ..hearth::identity::RealmConfig::default()
    };
    let realm = h
        .identity()
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: "costly".to_string(),
            config: Some(config),
        })
        .expect("create realm")
        .id()
        .clone();
    h.rbac().seed_realm(&realm).expect("seed");

    let hashes = [
        ("same@example.com", argon2_import_hash(131_072, 4)),
        ("over@example.com", argon2_import_hash(131_072, 5)),
    ];
    let body = import_hashes(&h, &realm, &hashes).await;

    assert_eq!(body["imported"], 1, "{body}");
    let error = assert_entry_refused(&h, &realm, &body, "over@example.com");
    assert!(error.contains("limit of 524288"), "{error}");
}

#[tokio::test]
async fn export_users_returns_all_users_as_json() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    for i in 0..3u32 {
        h.identity()
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: format!("user{i}@example.com"),
                    display_name: format!("User {i}"),
                    first_name: format!("User{i}"),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user");
    }

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users/export")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    assert_eq!(
        body["count"],
        serde_json::json!(4),
        "expected 4 users in export"
    );
    let users = body["users"].as_array().expect("users array");
    for u in users {
        assert!(u["email"].is_string(), "email must be present");
        assert!(u["id"].is_string(), "id must be present");
        assert!(u["status"].is_string(), "status must be present");
    }
}

#[tokio::test]
async fn export_users_includes_attributes() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    h.identity()
        .import_user(
            &realm,
            &hearth::identity::ImportUserRequest {
                id: None,
                email: "tagged@example.com".into(),
                display_name: "Tagged User".into(),
                first_name: "Tagged".into(),
                last_name: "User".into(),
                status: hearth::identity::UserStatus::Active,
                credential: None,
                attributes: {
                    let mut m = std::collections::BTreeMap::new();
                    m.insert("tier".into(), "gold".into());
                    m
                },
                restored: None,
            },
        )
        .expect("import user with attributes");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users/export")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    let users = body["users"].as_array().expect("users");
    let tagged = users
        .iter()
        .find(|u| u["email"] == "tagged@example.com")
        .expect("tagged user must appear in export");
    assert_eq!(tagged["attributes"]["tier"], "gold");
}

#[tokio::test]
async fn export_users_ndjson_format() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "ndjson@example.com".into(),
                display_name: "NDJSON User".into(),
                first_name: "NDJSON".into(),
                last_name: "User".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users/export?format=ndjson")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/x-ndjson"),
        "content-type must be ndjson"
    );

    let text = resp_text(resp).await;
    for line in text.lines() {
        let _: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("line is not valid JSON: {e}\nLine: {line}"));
    }
    assert!(
        text.lines().count() >= 2,
        "at least two NDJSON lines, got: {text}"
    );
}

#[tokio::test]
async fn export_requires_admin_token() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users/export")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn import_requires_admin_token() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/import")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"users":[{"email":"x@example.com","display_name":"X"}]}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn create_user_returns_201_with_user_body() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let app = build_app(&h);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"email":"newuser@example.com","display_name":"New User"}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = resp_json(resp).await;
    assert_eq!(body["email"], "newuser@example.com");
    assert!(body["id"].is_string(), "response must include user id");
}

#[tokio::test]
async fn get_user_by_id_returns_correct_user() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let app = build_app(&h);

    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "getme@example.com".into(),
                display_name: "Get Me".into(),
                first_name: "Get".into(),
                last_name: "Me".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/admin/users/{}", user.id().as_uuid()))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    assert_eq!(body["email"], "getme@example.com");
    assert_eq!(body["id"], user.id().as_uuid().to_string());
}

#[tokio::test]
async fn get_user_unknown_id_returns_404() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let app = build_app(&h);

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users/00000000-0000-0000-0000-000000000001")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn get_user_invalid_id_returns_400() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let app = build_app(&h);

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users/not-a-uuid")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn update_user_returns_updated_display_name() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "updateme@example.com".into(),
                display_name: "Before".into(),
                first_name: "Before".into(),
                last_name: "Name".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/admin/users/{}", user.id().as_uuid()))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"display_name":"After"}"#))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    assert_eq!(body["display_name"], "After");
}

#[tokio::test]
async fn delete_user_returns_204_and_user_gone() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "deleteme@example.com".into(),
                display_name: "Delete Me".into(),
                first_name: "Delete".into(),
                last_name: "Me".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    let app = build_app(&h);
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/admin/users/{}", user.id().as_uuid()))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    let get_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/admin/users/{}", user.id().as_uuid()))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(get_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cross_realm_token_denied_on_list() {
    let h = common::TestHarness::in_process().await.expect("harness");

    let realm_a = h.create_realm();
    let realm_b = h.create_realm();
    h.rbac().seed_realm(&realm_a).expect("seed a");
    h.rbac().seed_realm(&realm_b).expect("seed b");

    let token_a = admin_token(&h, &realm_a);
    let app = build_app(&h);

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users")
                .header("X-Realm-ID", realm_b.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token_a}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn import_duplicate_email_reported_as_per_item_error() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let payload = r#"{"users":[{"email":"dup@example.com","display_name":"Dup"}]}"#;

    let app = build_app(&h);

    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/import")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(payload))
                .expect("request"),
        )
        .await
        .expect("response");
    let b1 = resp_json(resp1).await;
    assert_eq!(b1["imported"], 1);
    assert_eq!(b1["failed"], 0);

    let resp2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/import")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(payload))
                .expect("request"),
        )
        .await
        .expect("response");
    let b2 = resp_json(resp2).await;
    assert_eq!(b2["imported"], 0);
    assert_eq!(b2["failed"], 1);
    assert!(
        b2["results"][0]["error"].as_str().is_some(),
        "duplicate import must surface per-item error"
    );
}

#[tokio::test]
async fn update_user_put_returns_405() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "puttest@example.com".into(),
                display_name: "Put Test".into(),
                first_name: "Put".into(),
                last_name: "Test".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}", user.id().as_uuid()))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"display_name":"New Name"}"#))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn filter_users_by_email_returns_exact_match() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    for (email, name) in &[
        ("filter-alice@example.com", "Alice Filter"),
        ("filter-bob@example.com", "Bob Filter"),
    ] {
        h.identity()
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: (*email).into(),
                    display_name: (*name).into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user");
    }

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?email=filter-alice@example.com")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    let items = body["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1, "expected exactly one match");
    assert_eq!(items[0]["email"], "filter-alice@example.com");
}

#[tokio::test]
async fn filter_users_by_username_returns_substring_matches() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    for (email, name) in &[
        ("un1@example.com", "Alice Wonder"),
        ("un2@example.com", "Bob Stone"),
        ("un3@example.com", "Alice Cooper"),
    ] {
        h.identity()
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: (*email).into(),
                    display_name: (*name).into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user");
    }

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?username=Alice")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    let items = body["items"].as_array().expect("items array");
    assert_eq!(items.len(), 2, "expected two Alice matches");
    let emails: Vec<&str> = items
        .iter()
        .map(|u| u["email"].as_str().expect("email string"))
        .collect();
    assert!(emails.contains(&"un1@example.com"));
    assert!(emails.contains(&"un3@example.com"));
}

#[tokio::test]
async fn filter_users_by_status_returns_only_matching_status() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    h.identity()
        .import_user(
            &realm,
            &hearth::identity::ImportUserRequest {
                id: None,
                email: "status-active@example.com".into(),
                display_name: "Active User".into(),
                first_name: String::new(),
                last_name: String::new(),
                status: hearth::identity::UserStatus::Active,
                credential: None,
                attributes: BTreeMap::new(),
                restored: None,
            },
        )
        .expect("import active user");

    h.identity()
        .import_user(
            &realm,
            &hearth::identity::ImportUserRequest {
                id: None,
                email: "status-disabled@example.com".into(),
                display_name: "Disabled User".into(),
                first_name: String::new(),
                last_name: String::new(),
                status: hearth::identity::UserStatus::Disabled,
                credential: None,
                attributes: BTreeMap::new(),
                restored: None,
            },
        )
        .expect("import disabled user");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?status=disabled")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    let items = body["items"].as_array().expect("items array");
    assert!(
        items
            .iter()
            .all(|u| { u["email"].as_str() != Some("status-active@example.com") }),
        "active user must not appear in disabled filter results"
    );
    assert!(
        items
            .iter()
            .any(|u| u["email"] == "status-disabled@example.com"),
        "disabled user must appear in results"
    );
}

#[tokio::test]
async fn filter_users_invalid_status_returns_400() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?status=bogus")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn filter_users_by_attr_returns_matching_users() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let mut central_attrs = std::collections::BTreeMap::new();
    central_attrs.insert("isCentralUser".into(), "true".into());
    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "attr-central@example.com".into(),
                display_name: "Central User".into(),
                first_name: "Central".into(),
                last_name: "User".into(),
                attributes: central_attrs,
            },
        )
        .expect("create central user");

    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "attr-normal@example.com".into(),
                display_name: "Normal User".into(),
                first_name: "Normal".into(),
                last_name: "User".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create normal user");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?attr=isCentralUser:true")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    let items = body["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1, "only the central user should match");
    assert_eq!(items[0]["email"], "attr-central@example.com");
}

#[tokio::test]
async fn filter_users_by_attr_excludes_non_matching() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let mut gold_attrs = std::collections::BTreeMap::new();
    gold_attrs.insert("tier".into(), "gold".into());
    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "attr-gold@example.com".into(),
                display_name: "Gold User".into(),
                first_name: "Gold".into(),
                last_name: "User".into(),
                attributes: gold_attrs,
            },
        )
        .expect("create gold user");

    let mut silver_attrs = std::collections::BTreeMap::new();
    silver_attrs.insert("tier".into(), "silver".into());
    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "attr-silver@example.com".into(),
                display_name: "Silver User".into(),
                first_name: "Silver".into(),
                last_name: "User".into(),
                attributes: silver_attrs,
            },
        )
        .expect("create silver user");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?attr=tier:gold")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_json(resp).await;
    let items = body["items"].as_array().expect("items array");
    assert!(
        items
            .iter()
            .all(|u| u["email"] != "attr-silver@example.com"),
        "silver user must not appear in gold tier results"
    );
    assert!(
        items.iter().any(|u| u["email"] == "attr-gold@example.com"),
        "gold user must appear in results"
    );
}

#[tokio::test]
async fn filter_users_by_attr_missing_colon_returns_400() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users?attr=nocolon")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_user_does_not_wait_for_a_kdf_permit() {
    assert!(hearth::identity::init_gate(
        hearth::identity::KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: std::time::Duration::from_millis(20),
            retry_after: std::time::Duration::from_secs(1),
            ..hearth::identity::KdfGateConfig::default()
        }
    ));
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let app = build_app(&h);

    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = tokio::spawn(async move {
        let _ = hearth::identity::gate()
            .run(move || {
                let _ = held_tx.send(());
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(30));
            })
            .await;
    });
    held_rx.await.expect("holder admitted");

    let mut statuses = Vec::new();
    for (i, uri) in ["/admin/users", "/users"].into_iter().enumerate() {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Authorization", format!("Bearer {token}"))
                    .header("X-Realm-ID", realm.as_uuid().to_string())
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": format!("gate{i}@example.com"),
                            "display_name": format!("Gate {i}"),
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        statuses.push((uri, resp.status()));
    }
    release_tx.send(()).expect("release");
    holder.await.expect("holder joins");

    assert_eq!(
        statuses,
        [
            ("/admin/users", StatusCode::CREATED),
            ("/users", StatusCode::CREATED)
        ],
        "a create must not be shed while a password hash holds the KDF permit"
    );
}

#[tokio::test]
async fn an_administrator_unlocks_an_account_through_the_admin_api() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let request = CreateUserRequest {
        email: "locked@example.com".to_owned(),
        display_name: "Locked".to_owned(),
        ..CreateUserRequest::default()
    };
    let user = h.identity().create_user(&realm, &request).expect("user");
    let password = |text: &str| CleartextPassword::from_string(text.to_owned());
    let right = "correct-horse-battery-staple-42";
    let id = h.identity();
    id.set_password(&realm, user.id(), &password(right))
        .expect("password");
    let sign_in = |text: &str| id.verify_password(&realm, user.id(), &password(text));
    while sign_in("wrong-guess").is_ok() {}
    let locked = sign_in(right);
    assert!(matches!(locked, Err(IdentityError::RateLimited)));

    let app = build_app(&h);
    for (body, unlocked) in [
        (serde_json::json!({"display_name": "Renamed"}), false),
        (serde_json::json!({"status": "USER_STATUS_ACTIVE"}), true),
    ] {
        let request = Request::builder()
            .method("PATCH")
            .uri(format!("/admin/users/{}", user.id().as_uuid()))
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let answer = app.clone().oneshot(request).await.expect("answer");
        assert_eq!(answer.status(), StatusCode::OK, "{body}");
        assert_eq!(matches!(sign_in(right), Ok(true)), unlocked, "{body}");
    }
}

#[tokio::test]
async fn export_users_takes_the_filters_of_the_list_and_refuses_any_other() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    for (name, customer) in [("ann", "acme"), ("bob", "acme"), ("cid", "other")] {
        let request = CreateUserRequest {
            email: format!("{name}@example.com"),
            display_name: name.to_uppercase(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::from([("customer".to_owned(), customer.to_owned())]),
        };
        let user = h.identity().create_user(&realm, &request).expect("user");
        let status = hearth::identity::UpdateUserRequest {
            status: (name == "bob").then_some(hearth::identity::UserStatus::Disabled),
            ..Default::default()
        };
        h.identity()
            .update_user(&realm, user.id(), &status)
            .expect("status");
    }
    let app = build_app(&h);
    let export = |query: &str| {
        let request = Request::builder()
            .uri(format!("/admin/users/export?format=ndjson&{query}"))
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .body(Body::empty())
            .expect("request");
        let answer = app.clone().oneshot(request);
        async move {
            let answer = answer.await.expect("answer");
            let status = answer.status();
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
            let body = String::from_utf8(body.expect("body").to_vec()).expect("text");
            let names = ["ann@", "bob@", "cid@"];
            (status, names.map(|name| body.contains(name)))
        }
    };
    for (query, users) in [
        ("attr=customer:acme", [true, true, false]),
        ("attr=customer:acme&status=disabled", [false, true, false]),
        ("email=CID@example.com", [false, false, true]),
        ("username=an", [true, false, false]),
    ] {
        assert_eq!(export(query).await, (StatusCode::OK, users), "{query}");
    }
    for query in [
        "attr=customer",
        "status=gone",
        "search=ann",
        "atr=customer:acme",
    ] {
        let refused = (StatusCode::BAD_REQUEST, [false; 3]);
        assert_eq!(export(query).await, refused, "{query}");
    }
}

#[tokio::test]
async fn every_answer_with_a_user_shows_the_attributes_as_they_were_written() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let app = build_app(&h);
    let send = |method: &str, path: &str, body: serde_json::Value| {
        let request = Request::builder()
            .method(method)
            .uri(format!("/admin/users{path}"))
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let answer = app.clone().oneshot(request);
        async move { resp_json(answer.await.expect("answer")).await }
    };
    let nothing = serde_json::Value::Null;
    let written = serde_json::json!({"employee_id": "00123", "team": "red"});
    let user = serde_json::json!({
        "email": "ann@example.com", "display_name": "Ann", "attributes": written
    });

    let created = send("POST", "", user).await;
    assert_eq!(created["attributes"], written, "create: {created}");
    let id = format!("/{}", created["id"].as_str().expect("id"));
    let read = send("GET", &id, nothing.clone()).await;
    assert_eq!(read["attributes"], written, "read: {read}");
    for query in ["?attr=team:red", "?email=ann@example.com", "?search=ann@"] {
        let list = send("GET", query, nothing.clone()).await;
        assert_eq!(list["items"][0]["attributes"], written, "{query}: {list}");
    }

    let empty = serde_json::json!({"attributes": {}});
    let same = send("PATCH", &id, empty).await;
    assert_eq!(same["attributes"], written, "an empty map changes nothing");
    let clear = serde_json::json!({"clear_attributes": true});
    let cleared = send("PATCH", &id, clear).await;
    assert_eq!(cleared["id"], created["id"], "{cleared}");
    assert!(cleared["attributes"].is_null(), "cleared: {cleared}");
}

fn assert_import_is_audited(
    h: &common::TestHarness,
    realm: &RealmId,
    user: &hearth::identity::User,
) {
    let created = h
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::UserCreated),
            ..AuditQuery::for_realm(realm.clone())
        })
        .expect("audit");
    let id = user.id().as_uuid().to_string();
    let event = created.iter().find(|e| e.resource_id == id);
    let event = event.expect("the import is audited");
    assert_ne!(event.actor, "system", "the event names the administrator");
    assert_eq!(
        event.metadata,
        Some(serde_json::json!({
            "password": "imported", "source": "import", "via": "admin_api"
        }))
    );
}

#[tokio::test]
async fn an_imported_user_follows_the_rules_of_the_realm_like_a_created_one() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let mut department: AttributeDefinition =
        serde_json::from_value(serde_json::json!({"key": "department"})).expect("definition");
    department.required = true;
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed roles");
    let token = admin_token(&h, &realm);
    let gone = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "reserved@example.com".to_string(),
                display_name: "Gone".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");
    h.identity()
        .delete_user(&realm, gone.id())
        .expect("a deleted address is reserved");
    let set = |quotas, attribute_definitions| {
        let mut config = h
            .identity()
            .get_realm(&realm)
            .expect("read")
            .expect("realm")
            .config()
            .clone();
        config.default_required_actions = vec![RequiredAction::VerifyEmail];
        config.quotas = quotas;
        config.attribute_definitions = attribute_definitions;
        h.identity()
            .update_realm(
                &realm,
                &hearth::identity::UpdateRealmRequest {
                    config: Some(config),
                    ..Default::default()
                },
            )
            .expect("update realm");
    };
    set(
        Some(RealmQuotaConfig {
            max_users: Some(3),
            ..RealmQuotaConfig::default()
        }),
        Some(AttributeDefinitions {
            users: vec![department],
            organizations: Vec::new(),
        }),
    );
    let entry = |email: &str, attributes: serde_json::Value| serde_json::json!({"email": email, "display_name": "User", "attributes": attributes});
    let ok = serde_json::json!({"department": "sales"});
    let mut with_password = entry("one@example.com", ok.clone());
    with_password["password_hash"] =
        "$2b$04$abcdefghijklmnopqrstuuS8GxNXZYjLFxV1Xbqc2I44TmWcAb90a".into();
    let payload = serde_json::json!({"users": [
        entry("reserved@example.com", ok.clone()),
        entry("missing@example.com", serde_json::json!({})),
        entry("unknown@example.com", serde_json::json!({"department": "sales", "x": "y"})),
        with_password,
        entry("two@example.com", ok.clone()),
        entry("over@example.com", ok),
    ]});

    let (status, text) = post_import(&h, &realm, &token, &payload).await;

    assert_eq!(status, StatusCode::OK, "{text}");
    let body: serde_json::Value = serde_json::from_str(&text).expect("json");
    let errors: Vec<&str> = body["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| r["error"].as_str().unwrap_or(""))
        .collect();
    for (error, expected) in
        errors
            .iter()
            .zip(["already exists", "department", "x", "", "", "quota"])
    {
        assert!(
            error.contains(expected) && (error.is_empty() == expected.is_empty()),
            "expected '{expected}': {errors:?}"
        );
    }
    let one = h
        .identity()
        .get_user_by_email(&realm, "one@example.com")
        .expect("read")
        .expect("imported");
    assert_eq!(one.required_actions(), [RequiredAction::VerifyEmail]);
    assert_import_is_audited(&h, &realm, &one);
}

#[tokio::test]
async fn an_export_format_that_does_not_exist_is_refused() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let app = build_app(&h);
    for (format, expected) in [
        ("json", StatusCode::OK),
        ("ndjson", StatusCode::OK),
        ("csv", StatusCode::BAD_REQUEST),
        ("", StatusCode::BAD_REQUEST),
    ] {
        let request = Request::get(format!("/admin/users/export?format={format}"))
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .body(Body::empty())
            .expect("request");
        let answer = app.clone().oneshot(request).await.expect("answer");
        assert_eq!(answer.status(), expected, "{format}");
        if expected == StatusCode::BAD_REQUEST {
            let body: serde_json::Value =
                serde_json::from_str(&resp_text(answer).await).expect("a JSON body");
            assert_eq!(body["error"], "invalid_request", "{format}");
        }
    }
}
