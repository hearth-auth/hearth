use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, AuditQuery};
use hearth::backup::{BackupArchive, BackupSigningKey};
use hearth::core::RealmId;
use hearth::core::{Clock, SystemClock};
use hearth::identity::{CreateUserRequest, SessionContext};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

const TEST_SIGNING_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIBJga6BJyucFOXunA+oAB3JEXBR0Q+ZWepPJ0QZdsprJ
-----END PRIVATE KEY-----
";
const TEST_VERIFY_KEY_B64: &str = "5settUVm3ZDqg9RWtbbLjmbA1RK2KOvVu_PmihsFk-8";

fn test_signing_key() -> BackupSigningKey {
    BackupSigningKey::from_pem(TEST_SIGNING_KEY_PEM).expect("test signing key")
}

fn test_verify_key() -> [u8; 32] {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    URL_SAFE_NO_PAD
        .decode(TEST_VERIFY_KEY_B64)
        .expect("base64url")
        .try_into()
        .expect("32 bytes")
}

fn build_app(h: &common::TestHarness) -> axum::Router {
    build_app_with(h, Some(test_verify_key()), false)
}

fn build_app_with(
    h: &common::TestHarness,
    verify_key: Option<[u8; 32]>,
    dev_mode: bool,
) -> axum::Router {
    let state = if dev_mode {
        AppState::new_dev(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
    } else {
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
    };
    router(Arc::new(
        state
            .with_webhook(h.webhooks_arc())
            .with_backup_verify_key(verify_key),
    ))
}

fn sign_bytes(archive: &[u8], key: &BackupSigningKey) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("a.hearth-backup");
    std::fs::write(&path, archive).expect("write");
    hearth::backup::sign_archive(&path, &path, key).expect("sign");
    std::fs::read(&path).expect("read")
}

fn make_admin_token(h: &common::TestHarness, realm: &RealmId) -> String {
    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("admin-{}@backup-test.example", uuid::Uuid::new_v4()),
                display_name: "Backup Admin".into(),
                first_name: "Backup".into(),
                last_name: "Admin".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create admin user");

    let role = h
        .rbac()
        .get_role_by_name(realm, "realm.admin")
        .expect("look up realm.admin role")
        .expect("realm.admin must be seeded");

    h.rbac()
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

    let session = h
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("create session");

    h.identity()
        .issue_tokens(realm, user.id(), session.id())
        .expect("issue tokens")
        .access_token()
        .to_string()
}

async fn resp_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body bytes");
    serde_json::from_slice(&bytes).expect("parse JSON")
}

async fn resp_bytes(resp: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body bytes")
        .to_vec()
}

#[tokio::test]
async fn backup_create_requires_auth() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let app = build_app(&h);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn backup_create_requires_admin_role() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "nonadmin@backup-test.example".into(),
                display_name: "Non Admin".into(),
                first_name: "Non".into(),
                last_name: "Admin".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = h
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let token = h
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens")
        .access_token()
        .to_string();

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn backup_create_returns_archive() {
    std::env::set_var(
        "HEARTH_MASTER_KEY",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    );
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);

    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@backup-test.example".into(),
                display_name: "Alice".into(),
                first_name: "Alice".into(),
                last_name: "Test".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);

    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        content_type, "application/octet-stream",
        "must be octet-stream"
    );

    let content_disposition = resp
        .headers()
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        content_disposition.contains("attachment"),
        "content-disposition must be attachment: {content_disposition}"
    );
    assert!(
        content_disposition.contains(".hearth-backup"),
        "filename must end in .hearth-backup: {content_disposition}"
    );

    let body = resp_bytes(resp).await;
    assert!(!body.is_empty(), "archive body must not be empty");

    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    std::fs::write(tmp.path(), &body).expect("write archive");
    let reader = BackupArchive::open(tmp.path()).expect("open archive");
    assert_eq!(reader.realms().len(), 1, "one realm exported");
}

#[tokio::test]
async fn backup_create_realm_filter() {
    std::env::set_var(
        "HEARTH_MASTER_KEY",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    );
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);

    let realm_obj = h
        .identity()
        .get_realm(&realm)
        .expect("get realm")
        .expect("realm exists");
    let slug = realm_obj.name().to_string();

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/backup?realm={slug}"))
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_bytes(resp).await;
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    std::fs::write(tmp.path(), &body).expect("write");
    let reader = BackupArchive::open(tmp.path()).expect("open");
    assert_eq!(reader.realms().len(), 1);
    assert_eq!(reader.realms()[0].slug, slug);
}

#[tokio::test]
async fn backup_restore_requires_auth() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let app = build_app(&h);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", "multipart/form-data; boundary=boundary")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

fn make_realm_admin_token_no_export(h: &common::TestHarness, realm: &RealmId) -> String {
    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("realm-admin-{}@backup-test.example", uuid::Uuid::new_v4()),
                display_name: "Realm Admin".into(),
                first_name: "Realm".into(),
                last_name: "Admin".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create realm admin user");

    let role = h
        .rbac()
        .get_role_by_name(realm, "hearth.realm.admin")
        .expect("look up hearth.realm.admin role")
        .expect("hearth.realm.admin must be seeded");

    h.rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign hearth.realm.admin role");

    let session = h
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("create session");

    h.identity()
        .issue_tokens(realm, user.id(), session.id())
        .expect("issue tokens")
        .access_token()
        .to_string()
}

#[tokio::test]
async fn backup_restore_requires_export_capability() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let token = make_realm_admin_token_no_export(&h, &realm);
    let app = build_app(&h);

    let body = "--boundary\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\ndata\r\n--boundary--\r\n";
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", "multipart/form-data; boundary=boundary")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "restore must be 403 for a token without hearth.export"
    );
    let json = resp_json(resp).await;
    assert!(
        json["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("hearth.export"),
        "error_description must mention hearth.export: {json}"
    );
}

#[tokio::test]
async fn backup_restore_emits_pre_restore_audit_event() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);

    let archive = export_archive(&h, &realm, &token).await;
    let (ct, body_bytes) = multipart_body(&archive);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore?dry_run=true")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body_bytes))
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "dry-run with valid admin token must succeed"
    );

    let events = h
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::BackupRestored),
            ..AuditQuery::for_realm(realm.clone())
        })
        .expect("audit query");

    assert!(
        !events.is_empty(),
        "BackupRestored audit event must be recorded before restore completes"
    );
    let ev = &events[0];
    assert_eq!(ev.resource_type, "backup");
    let meta = ev.metadata.as_ref().expect("metadata must be present");
    assert_eq!(
        meta.get("dry_run").and_then(serde_json::Value::as_bool),
        Some(true),
        "audit metadata must reflect dry_run=true"
    );
}

#[tokio::test]
async fn backup_restore_missing_file_field_returns_400() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let app = build_app(&h);

    let body = "--boundary\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\ndata\r\n--boundary--\r\n";

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", "multipart/form-data; boundary=boundary")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json = resp_json(resp).await;
    assert!(json["error"]
        .as_str()
        .unwrap_or("")
        .contains("missing 'file'"));
}

const TEST_MASTER_KEY: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

fn set_master_key() {
    std::env::set_var("HEARTH_MASTER_KEY", TEST_MASTER_KEY);
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
}

async fn export_archive(harness: &common::TestHarness, realm: &RealmId, token: &str) -> Vec<u8> {
    sign_bytes(
        &export_unsigned_archive(harness, realm, token).await,
        &test_signing_key(),
    )
}

async fn export_unsigned_archive(
    harness: &common::TestHarness,
    realm: &RealmId,
    token: &str,
) -> Vec<u8> {
    let app = build_app(harness);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "export must succeed before a restore can be tested"
    );
    let bytes = resp_bytes(resp).await;
    assert!(!bytes.is_empty(), "exported archive must not be empty");
    bytes
}

fn make_test_archive(harness: &common::TestHarness, realm_id: &RealmId) -> Vec<u8> {
    use hearth::backup::{BackupManifest, RealmManifest, RecordCounts};

    let realm_obj = harness
        .identity()
        .get_realm(realm_id)
        .expect("get realm")
        .expect("exists");
    let realm_slug = realm_obj.name().to_string();
    let realm_json = serde_json::to_vec(&realm_obj).expect("serialize realm");

    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let mut writer = BackupArchive::create(tmp.path()).expect("create archive");

    writer
        .add_file(&format!("realms/{realm_slug}/realm.json"), &realm_json)
        .expect("add realm.json");
    writer
        .add_file(&format!("realms/{realm_slug}/users.ndjson"), b"")
        .expect("add users");
    writer
        .add_file(&format!("realms/{realm_slug}/clients.ndjson"), b"")
        .expect("add clients");

    let manifest = BackupManifest::new(
        vec![RealmManifest {
            realm_id: format!("realm_{}", realm_id.as_uuid()),
            slug: realm_slug.clone(),
            record_counts: RecordCounts::default(),
            audit_chain_included: false,
            direct_grants_included: false,
        }],
        SystemClock.now(),
    );
    writer.finish(manifest).expect("finish archive");

    std::fs::read(tmp.path()).expect("read archive")
}

fn multipart_body(archive_bytes: &[u8]) -> (String, Vec<u8>) {
    let boundary = "hearth_test_boundary_42";
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test.hearth-backup\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
    body.extend_from_slice(archive_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

#[tokio::test]
async fn backup_restore_dry_run_returns_counts() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);

    let archive = export_archive(&h, &realm, &token).await;
    let (ct, body_bytes) = multipart_body(&archive);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore?dry_run=true")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body_bytes))
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK, "dry-run should succeed");
    let json = resp_json(resp).await;
    assert_eq!(json["dry_run"], true, "dry_run flag must be echoed");
    assert!(json["counts"].is_object(), "counts must be an object");
    assert!(json["errors"].is_array(), "errors must be an array");
    assert_eq!(json["records_not_restored"], 0, "{json}");
    let counts = &json["counts"][realm_slug(&h, &realm)];
    assert!(counts["roles"]["skipped"].as_u64() > Some(0), "{json}");
    assert_eq!(counts["assignments"]["skipped"], 1, "{json}");
    assert_eq!(
        counts["roles"]["created"], 0,
        "the realm holds them: {json}"
    );
}

#[tokio::test]
async fn a_restore_lists_a_thousand_conflicts_of_one_kind_and_counts_the_rest() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    for i in 0..1_002 {
        h.identity()
            .create_user(
                &realm,
                &hearth::identity::CreateUserRequest {
                    email: format!("listed{i}@example.com"),
                    display_name: "Listed".to_string(),
                    ..Default::default()
                },
            )
            .expect("user");
    }
    let archive = export_archive(&h, &realm, &token).await;

    let (status, json) = post_restore(&h, "/admin/backup/restore", &token, &realm, &archive).await;

    assert_eq!(status, StatusCode::OK);
    let skipped = json["counts"][realm_slug(&h, &realm)]["users"]["skipped"].as_u64();
    let of_users = |list: &serde_json::Value| -> Vec<serde_json::Value> {
        let list = list.as_array().expect("a list").iter();
        list.filter(|e| e["entity_type"] == "user")
            .cloned()
            .collect()
    };
    assert_eq!(of_users(&json["errors"]).len(), 1_000);
    let more = of_users(&json["errors_not_listed"]);
    assert_eq!(more.len(), 1, "{more:?}");
    assert_eq!(more[0]["count"].as_u64(), skipped.map(|n| n - 1_000));
    assert!(more[0]["count"].as_u64() >= Some(2), "{more:?}");
}

#[tokio::test]
async fn a_restore_says_how_many_records_it_refused() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let billing = |permission: &str| {
        h.rbac()
            .create_role(
                &realm,
                &hearth::rbac::CreateRoleRequest {
                    name: "billing".to_string(),
                    permissions: vec![hearth::rbac::Permission::new(permission).expect("name")],
                    ..Default::default()
                },
            )
            .expect("role")
            .id
    };
    let archived = billing("invoice.read");
    let archive = export_archive(&h, &realm, &token).await;
    h.rbac()
        .delete_role(&realm, &archived, true)
        .expect("delete");
    billing("docs.delete");

    let (status, json) = post_restore(&h, "/admin/backup/restore", &token, &realm, &archive).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["records_not_restored"], 1, "{json}");
    let counts = &json["counts"][realm_slug(&h, &realm)];
    assert_eq!(counts["roles"]["errored"], 1, "{json}");
}

#[tokio::test]
async fn backup_restore_invalid_mode_returns_400() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);

    let archive = make_test_archive(&h, &realm);
    let (ct, body_bytes) = multipart_body(&archive);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore?mode=invalidmode")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body_bytes))
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json = resp_json(resp).await;
    assert!(
        json["error"]
            .as_str()
            .unwrap_or("")
            .contains("unknown mode"),
        "error must mention 'unknown mode'"
    );
}

#[tokio::test]
async fn an_upload_above_the_configured_limit_is_answered_with_413() {
    use hearth::protocol::http::limits::{init_server_limits, ServerLimits};

    const LIMIT: usize = 1024 * 1024;
    assert!(init_server_limits(ServerLimits {
        max_restore_upload_bytes: LIMIT,
        ..ServerLimits::default()
    }));
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let archive = export_archive(&h, &realm, &token).await;
    let restore = async |bytes: &[u8]| {
        let (content_type, body) = multipart_body(bytes);
        let request = Request::builder()
            .method("POST")
            .uri("/admin/backup/restore?dry_run=true")
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .header("Content-Type", content_type)
            .body(Body::from(body))
            .expect("request");
        build_app(&h).oneshot(request).await.expect("response")
    };

    assert_eq!(restore(&archive).await.status(), StatusCode::OK);
    let refused = restore(&vec![b'x'; LIMIT]).await;
    assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body = resp_json(refused).await;
    assert!(
        body["error"]
            .as_str()
            .expect("error")
            .contains("operational.max_restore_upload_mb"),
        "{body}"
    );
}

#[tokio::test]
async fn backup_restore_overwrite_refuses_over_a_live_realm() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");

    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);

    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "victim@backup-test.example".into(),
                display_name: "Victim".into(),
                first_name: "Victim".into(),
                last_name: "User".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let archive = export_archive(&h, &realm, &token).await;
    let (ct, body_bytes) = multipart_body(&archive);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore?mode=overwrite")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body_bytes))
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "overwrite over a live realm must be refused, not half-executed"
    );

    assert!(
        h.identity().get_realm(&realm).expect("get realm").is_some(),
        "a refused overwrite must leave the realm in place"
    );
    assert!(
        h.identity()
            .get_user(&realm, user.id())
            .expect("get user")
            .is_some(),
        "a refused overwrite must leave the realm's users in place"
    );
}

fn realm_slug(harness: &common::TestHarness, realm: &RealmId) -> String {
    harness
        .identity()
        .get_realm(realm)
        .expect("get realm")
        .expect("realm exists")
        .name()
        .to_string()
}

#[tokio::test]
async fn backup_create_refuses_peer_realm_slug() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");

    let realm_a = h.create_realm();
    h.rbac().seed_realm(&realm_a).expect("seed a");
    let token_a = make_admin_token(&h, &realm_a);

    let realm_b = h.create_realm();
    h.rbac().seed_realm(&realm_b).expect("seed b");
    let slug_b = realm_slug(&h, &realm_b);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/backup?realm={slug_b}"))
                .header("Authorization", format!("Bearer {token_a}"))
                .header("X-Realm-ID", realm_a.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a realm admin must not export a peer tenant by naming its slug"
    );
}

#[tokio::test]
async fn backup_create_without_realm_param_exports_only_caller_realm() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");

    let realm_a = h.create_realm();
    h.rbac().seed_realm(&realm_a).expect("seed a");
    let token_a = make_admin_token(&h, &realm_a);
    let slug_a = realm_slug(&h, &realm_a);

    let realm_b = h.create_realm();
    h.rbac().seed_realm(&realm_b).expect("seed b");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup")
                .header("Authorization", format!("Bearer {token_a}"))
                .header("X-Realm-ID", realm_a.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "own-realm export must succeed"
    );

    let body = resp_bytes(resp).await;
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    std::fs::write(tmp.path(), &body).expect("write archive");
    let reader = BackupArchive::open(tmp.path()).expect("open archive");

    let slugs: Vec<&str> = reader.realms().iter().map(|r| r.slug.as_str()).collect();
    assert_eq!(
        slugs,
        vec![slug_a.as_str()],
        "an export with no realm parameter must carry the caller's realm only"
    );
}

#[tokio::test]
async fn backup_restore_refuses_archive_naming_a_peer_realm() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");

    let realm_a = h.create_realm();
    h.rbac().seed_realm(&realm_a).expect("seed a");
    let token_a = make_admin_token(&h, &realm_a);

    let realm_b = h.create_realm();
    h.rbac().seed_realm(&realm_b).expect("seed b");
    let token_b = make_admin_token(&h, &realm_b);

    let archive_b = export_archive(&h, &realm_b, &token_b).await;
    let (ct, body_bytes) = multipart_body(&archive_b);

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore?mode=overwrite")
                .header("Authorization", format!("Bearer {token_a}"))
                .header("X-Realm-ID", realm_a.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body_bytes))
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a realm admin must not restore over a peer tenant"
    );

    assert!(
        h.identity()
            .get_realm(&realm_b)
            .expect("get realm b")
            .is_some(),
        "the refused restore must not have deleted the peer realm"
    );
}

fn archive_without_member(archive: &[u8], drop_member: &str) -> Vec<u8> {
    use std::io::Read as _;

    let src = tempfile::NamedTempFile::new().expect("src tempfile");
    std::fs::write(src.path(), archive).expect("write src");
    let dst = tempfile::NamedTempFile::new().expect("dst tempfile");

    let decoder =
        zstd::Decoder::new(std::fs::File::open(src.path()).expect("open src")).expect("dec");
    let mut tar_in = tar::Archive::new(decoder);
    let encoder =
        zstd::Encoder::new(std::fs::File::create(dst.path()).expect("create dst"), 0).expect("enc");
    let mut builder = tar::Builder::new(encoder);
    let mut dropped = false;
    for entry in tar_in.entries().expect("entries") {
        let mut entry = entry.expect("entry");
        let path = entry.path().expect("path").to_string_lossy().into_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).expect("read");
        if path.ends_with(drop_member) {
            dropped = true;
            continue;
        }
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder
            .append_data(&mut header, &path, bytes.as_slice())
            .expect("append");
    }
    builder
        .into_inner()
        .expect("into_inner")
        .finish()
        .expect("finish");
    assert!(
        dropped,
        "'{drop_member}' was not in the archive — the mutation this helper exists \
         to make did not happen"
    );
    std::fs::read(dst.path()).expect("read dst")
}

#[tokio::test]
async fn backup_restore_refuses_an_archive_that_fails_verification() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);

    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "integrity@backup-test.example".into(),
                display_name: "Integrity".into(),
                first_name: "In".into(),
                last_name: "Tegrity".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let archive = export_archive(&h, &realm, &token).await;

    let (ct, body_bytes) = multipart_body(&archive);
    let ok = build_app(&h)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore?dry_run=true")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body_bytes))
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(
        ok.status(),
        StatusCode::OK,
        "control: an untouched archive must restore"
    );

    let elided = archive_without_member(&archive, "users.ndjson");
    let (ct, body_bytes) = multipart_body(&elided);
    let resp = build_app(&h)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore?dry_run=true")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body_bytes))
                .expect("req"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "an archive missing a member the manifest checksums must be refused"
    );
    let body = String::from_utf8_lossy(&resp_bytes(resp).await).into_owned();
    assert!(
        body.contains("integrity") && body.contains("users.ndjson"),
        "the refusal must say what is wrong and name the missing member; got: {body}"
    );
}

async fn dry_run_restore(
    app: axum::Router,
    realm: &RealmId,
    token: &str,
    archive: &[u8],
) -> (StatusCode, String) {
    let (ct, body_bytes) = multipart_body(archive);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/restore?dry_run=true")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body_bytes))
                .expect("req"),
        )
        .await
        .expect("response");
    let status = resp.status();
    (
        status,
        String::from_utf8_lossy(&resp_bytes(resp).await).into_owned(),
    )
}

#[tokio::test]
async fn restore_without_a_verify_key_is_refused_outside_dev_mode() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let archive = export_archive(&h, &realm, &token).await;

    let (ok, body) = dry_run_restore(build_app(&h), &realm, &token, &archive).await;
    assert_eq!(ok, StatusCode::OK, "control must restore; got {body}");

    let (status, body) =
        dry_run_restore(build_app_with(&h, None, false), &realm, &token, &archive).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "no verify key in production must refuse; got {body}"
    );
    assert!(
        body.contains("security.backup.verify_key"),
        "the refusal must say how to configure the key; got {body}"
    );
    assert!(
        body.contains("backup_verify_key_not_configured"),
        "the refusal must carry a stable machine-readable code; got {body}"
    );
}

#[tokio::test]
async fn restore_without_a_verify_key_is_allowed_in_dev_mode() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let archive = export_unsigned_archive(&h, &realm, &token).await;

    let (status, body) =
        dry_run_restore(build_app_with(&h, None, true), &realm, &token, &archive).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "dev mode keeps unsigned restores; got {body}"
    );
}

#[tokio::test]
async fn unsigned_archive_is_refused_when_a_verify_key_is_configured() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let archive = export_unsigned_archive(&h, &realm, &token).await;

    for dev in [false, true] {
        let (status, body) = dry_run_restore(
            build_app_with(&h, Some(test_verify_key()), dev),
            &realm,
            &token,
            &archive,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "dev={dev}: {body}");
        assert!(body.contains("unsigned"), "dev={dev}: {body}");
        assert!(
            body.contains("missing_manifest_signature"),
            "dev={dev}: {body}"
        );
    }
}

#[tokio::test]
async fn archive_signed_by_another_key_is_refused() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let (other, _pem) = BackupSigningKey::generate().expect("generate");
    let archive = sign_bytes(&export_unsigned_archive(&h, &realm, &token).await, &other);

    let (status, body) = dry_run_restore(build_app(&h), &realm, &token, &archive).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("signature is invalid"), "{body}");
    assert!(body.contains("invalid_manifest_signature"), "{body}");
}

fn system_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn make_system_token(h: &common::TestHarness, email: &str) -> String {
    let sys = system_realm();
    let user = h
        .identity()
        .create_admin_user(&CreateUserRequest {
            email: email.to_string(),
            display_name: "Operator".into(),
            ..Default::default()
        })
        .expect("operator");
    h.rbac().seed_realm(&sys).expect("seed system roles");
    let role = h
        .rbac()
        .get_role_by_name(&sys, "realm.admin")
        .expect("role")
        .expect("seeded");
    h.rbac()
        .assign_role(
            &sys,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("grant realm.admin");
    let session = h
        .identity()
        .create_session(&sys, user.id(), &SessionContext::default())
        .expect("session");
    h.identity()
        .issue_tokens(&sys, user.id(), session.id())
        .expect("tokens")
        .access_token()
        .to_string()
}

async fn post_backup(h: &common::TestHarness, uri: &str, token: &str, realm: &RealmId) -> Vec<u8> {
    let resp = build_app(h)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "export {uri} must succeed");
    resp_bytes(resp).await
}

fn archive_realm_ids(bytes: &[u8]) -> Vec<String> {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    std::fs::write(tmp.path(), bytes).expect("write");
    let reader = BackupArchive::open(tmp.path()).expect("open archive");
    reader.realms().iter().map(|r| r.realm_id.clone()).collect()
}

fn nil_realm_id_string() -> String {
    uuid::Uuid::nil().to_string()
}

#[tokio::test]
async fn a_system_realm_export_carries_the_system_realm_and_a_tenant_export_never_does() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let tenant = h.create_realm();
    h.rbac().seed_realm(&tenant).expect("seed");
    let tenant_token = make_admin_token(&h, &tenant);
    let system_token = make_system_token(&h, "operator@hearth.test");

    let ids =
        archive_realm_ids(&post_backup(&h, "/admin/backup", &system_token, &system_realm()).await);
    assert!(
        ids.contains(&nil_realm_id_string()),
        "a system-realm caller's full export must carry the system realm: {ids:?}"
    );
    assert!(
        ids.contains(&tenant.as_uuid().to_string()),
        "and every tenant realm: {ids:?}"
    );

    let ids = archive_realm_ids(
        &post_backup(
            &h,
            "/admin/backup?realm=system",
            &system_token,
            &system_realm(),
        )
        .await,
    );
    assert_eq!(
        ids,
        vec![nil_realm_id_string()],
        "?realm=system exports the system realm only"
    );

    let ids = archive_realm_ids(&post_backup(&h, "/admin/backup", &tenant_token, &tenant).await);
    assert!(
        !ids.contains(&nil_realm_id_string()),
        "a tenant export must never carry the system realm: {ids:?}"
    );
    let resp = build_app(&h)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup?realm=system")
                .header("Authorization", format!("Bearer {tenant_token}"))
                .header("X-Realm-ID", tenant.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a tenant caller naming the system realm is refused"
    );
}

async fn post_restore(
    h: &common::TestHarness,
    uri: &str,
    token: &str,
    realm: &RealmId,
    archive: &[u8],
) -> (StatusCode, serde_json::Value) {
    let (ct, body) = multipart_body(archive);
    let resp = build_app(h)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("response");
    let status = resp.status();
    (status, resp_json(resp).await)
}

#[tokio::test]
async fn only_a_system_realm_caller_restores_the_system_realm_over_http() {
    set_master_key();
    let src = common::TestHarness::in_process().await.expect("src");
    let src_token = make_system_token(&src, "recovered@hearth.test");
    let archive = sign_bytes(
        &post_backup(
            &src,
            "/admin/backup?realm=system",
            &src_token,
            &system_realm(),
        )
        .await,
        &test_signing_key(),
    );

    let dst = common::TestHarness::in_process().await.expect("dst");
    let tenant = dst.create_realm();
    dst.rbac().seed_realm(&tenant).expect("seed");
    let tenant_token = make_admin_token(&dst, &tenant);

    for uri in [
        "/admin/backup/restore",
        "/admin/backup/restore?mode=overwrite",
        "/admin/backup/restore?realm=system",
    ] {
        let (status, body) = post_restore(&dst, uri, &tenant_token, &tenant, &archive).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
    }
    assert!(
        dst.identity()
            .get_user_by_email(&system_realm(), "recovered@hearth.test")
            .expect("lookup")
            .is_none(),
        "a tenant-scoped restore must never create a system-realm principal"
    );

    let dst_token = make_system_token(&dst, "live@hearth.test");
    let (status, body) = post_restore(
        &dst,
        "/admin/backup/restore",
        &dst_token,
        &system_realm(),
        &archive,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "system-realm restore: {body}");
    assert_eq!(body["counts"]["system"]["users"]["created"], 1, "{body}");
    assert!(
        dst.identity()
            .get_user_by_email(&system_realm(), "recovered@hearth.test")
            .expect("lookup")
            .is_some(),
        "the archived operator is restored"
    );
    assert!(
        dst.identity()
            .get_user_by_email(&system_realm(), "live@hearth.test")
            .expect("lookup")
            .is_some(),
        "the live operator is untouched"
    );
}

fn make_system_token_with(h: &common::TestHarness, email: &str, roles: &[&str]) -> String {
    let sys = system_realm();
    let user = h
        .identity()
        .create_admin_user(&CreateUserRequest {
            email: email.to_string(),
            display_name: "Delegated operator".into(),
            ..Default::default()
        })
        .expect("operator");
    h.rbac().seed_realm(&sys).expect("seed system roles");
    grant(h, &sys, user.id(), roles);
    let session = h
        .identity()
        .create_session(&sys, user.id(), &SessionContext::default())
        .expect("session");
    h.identity()
        .issue_tokens(&sys, user.id(), session.id())
        .expect("tokens")
        .access_token()
        .to_string()
}

async fn post_backup_status(
    h: &common::TestHarness,
    uri: &str,
    token: &str,
    realm: &RealmId,
) -> StatusCode {
    build_app(h)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response")
        .status()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_system_realm_backup_or_restore_needs_hearth_admin_not_a_sub_admin() {
    set_master_key();
    let src = common::TestHarness::in_process().await.expect("src");
    let src_token = make_system_token(&src, "recovered@hearth.test");
    let archive = sign_bytes(
        &post_backup(
            &src,
            "/admin/backup?realm=system",
            &src_token,
            &system_realm(),
        )
        .await,
        &test_signing_key(),
    );

    let dst = common::TestHarness::in_process().await.expect("dst");
    let tenant = dst.create_realm();
    dst.rbac().seed_realm(&tenant).expect("seed");
    let tenant_archive = {
        let tenant_token = make_admin_token(&dst, &tenant);
        export_archive(&dst, &tenant, &tenant_token).await
    };
    let key_before = dst
        .identity()
        .export_realm_signing_key_pkcs8(&system_realm())
        .expect("system key");

    for sub_admin in [
        "hearth.users.admin",
        "hearth.realm.admin",
        "hearth.clients.admin",
        "hearth.agents.admin",
    ] {
        let token = make_system_token_with(
            &dst,
            &format!("{sub_admin}@hearth.test"),
            &[sub_admin, "hearth.export"],
        );
        for uri in ["/admin/backup", "/admin/backup?realm=system"] {
            assert_eq!(
                post_backup_status(&dst, uri, &token, &system_realm()).await,
                StatusCode::FORBIDDEN,
                "{sub_admin} + hearth.export must not export {uri}"
            );
        }
        for uri in [
            "/admin/backup/restore",
            "/admin/backup/restore?mode=merge",
            "/admin/backup/restore?mode=overwrite",
            "/admin/backup/restore?dry_run=true",
        ] {
            let (status, body) = post_restore(&dst, uri, &token, &system_realm(), &archive).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{sub_admin} + hearth.export must not restore the system realm ({uri}): {body}"
            );
            let (status, body) =
                post_restore(&dst, uri, &token, &system_realm(), &tenant_archive).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{sub_admin} + hearth.export must not restore a tenant realm from the \
                 system realm ({uri}): {body}"
            );
        }
    }

    assert!(
        dst.identity()
            .get_user_by_email(&system_realm(), "recovered@hearth.test")
            .expect("lookup")
            .is_none(),
        "a refused restore must not create the archived operator"
    );
    assert_eq!(
        dst.identity()
            .export_realm_signing_key_pkcs8(&system_realm())
            .expect("system key"),
        key_before,
        "a refused restore must not touch the system signing key"
    );
    let restored_events = dst
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::BackupRestored),
            ..AuditQuery::for_realm(system_realm())
        })
        .expect("audit query");
    assert!(
        restored_events.is_empty(),
        "a refused restore records no BackupRestored event: {restored_events:?}"
    );

    let admin = make_system_token_with(&dst, "superuser@hearth.test", &["realm.admin"]);
    assert_eq!(
        post_backup_status(&dst, "/admin/backup?realm=system", &admin, &system_realm()).await,
        StatusCode::OK,
        "hearth.admin + hearth.export exports the system realm"
    );
    let (status, body) = post_restore(
        &dst,
        "/admin/backup/restore",
        &admin,
        &system_realm(),
        &archive,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "hearth.admin restores: {body}");
    assert!(
        dst.identity()
            .get_user_by_email(&system_realm(), "recovered@hearth.test")
            .expect("lookup")
            .is_some(),
        "the archived operator is restored"
    );
}

#[tokio::test]
async fn a_tenant_restore_naming_the_system_realm_is_refused_before_any_write() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let tenant = h.create_realm();
    h.rbac().seed_realm(&tenant).expect("seed");
    let tenant_token = make_admin_token(&h, &tenant);
    let victim = h
        .identity()
        .create_user(
            &tenant,
            &CreateUserRequest {
                email: "victim@backup-test.example".into(),
                display_name: "Victim".into(),
                ..Default::default()
            },
        )
        .expect("user");

    let system_token = make_system_token(&h, "operator@hearth.test");
    let archive = sign_bytes(
        &post_backup(&h, "/admin/backup", &system_token, &system_realm()).await,
        &test_signing_key(),
    );
    let ids = archive_realm_ids(&archive);
    assert_eq!(
        ids,
        vec![tenant.as_uuid().to_string(), nil_realm_id_string()],
        "precondition: the caller's realm comes first"
    );

    h.identity()
        .delete_user(&tenant, victim.id())
        .expect("delete the user the archive still carries");

    let (status, body) = post_restore(
        &h,
        "/admin/backup/restore",
        &tenant_token,
        &tenant,
        &archive,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        h.identity()
            .get_user_by_email(&tenant, "victim@backup-test.example")
            .expect("lookup")
            .is_none(),
        "the caller's own realm must be untouched by a refused restore"
    );
    let events = h
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::BackupRestored),
            ..AuditQuery::for_realm(tenant.clone())
        })
        .expect("audit query");
    assert!(
        events.is_empty(),
        "a refused restore records nothing in the caller's realm: {events:?}"
    );
}

fn imported_events(h: &common::TestHarness, realm: &RealmId) -> usize {
    h.audit()
        .query(&AuditQuery::for_realm(realm.clone()))
        .expect("audit query")
        .iter()
        .filter(|e| {
            e.metadata
                .as_ref()
                .is_some_and(|m| m.get("backup_restore").is_some())
        })
        .count()
}

fn chain_ok(h: &common::TestHarness, realm: &RealmId) -> bool {
    h.audit()
        .verify_integrity(realm, None, None)
        .expect("verify_integrity")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn restoring_audit_history_into_a_live_realm_keeps_its_chain_verifiable() {
    set_master_key();
    let src = common::TestHarness::in_process().await.expect("src");
    let tenant = src.create_realm();
    src.rbac().seed_realm(&tenant).expect("seed");
    let _ = make_admin_token(&src, &tenant);
    let src_token = make_system_token(&src, "operator@hearth.test");
    let first = sign_bytes(
        &post_backup(
            &src,
            "/admin/backup?include_audit=true",
            &src_token,
            &system_realm(),
        )
        .await,
        &test_signing_key(),
    );
    let _ = make_admin_token(&src, &tenant);
    let _ = make_system_token(&src, "second@hearth.test");
    let second = sign_bytes(
        &post_backup(
            &src,
            "/admin/backup?include_audit=true",
            &src_token,
            &system_realm(),
        )
        .await,
        &test_signing_key(),
    );

    let (status, body) = post_restore(
        &src,
        "/admin/backup/restore?mode=merge",
        &src_token,
        &system_realm(),
        &first,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(chain_ok(&src, &system_realm()), "src system chain verifies");
    assert!(chain_ok(&src, &tenant), "src tenant chain verifies");
    assert_eq!(imported_events(&src, &tenant), 0, "nothing is duplicated");

    let dst = common::TestHarness::in_process().await.expect("dst");
    let dst_token = make_system_token(&dst, "dst-operator@hearth.test");
    let (status, body) = post_restore(
        &dst,
        "/admin/backup/restore",
        &dst_token,
        &system_realm(),
        &first,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        chain_ok(&dst, &system_realm()),
        "the live system realm's audit chain must verify after the restore"
    );
    assert!(
        chain_ok(&dst, &tenant),
        "the restored tenant realm verifies"
    );
    let after_first = (
        imported_events(&dst, &system_realm()),
        imported_events(&dst, &tenant),
    );
    assert!(
        after_first.0 > 0 && after_first.1 > 0,
        "the archived history is imported and marked: {after_first:?}"
    );

    let _ = make_admin_token(&dst, &tenant);
    for round in 1..=2 {
        let (status, body) = post_restore(
            &dst,
            "/admin/backup/restore?mode=merge",
            &dst_token,
            &system_realm(),
            &second,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "round {round}: {body}");
        assert!(
            chain_ok(&dst, &system_realm()),
            "round {round}: the system realm verifies"
        );
        assert!(
            chain_ok(&dst, &tenant),
            "round {round}: a tenant realm merged while live verifies"
        );
    }
    let after_second = (
        imported_events(&dst, &system_realm()),
        imported_events(&dst, &tenant),
    );
    assert!(
        after_second.0 > after_first.0 && after_second.1 > after_first.1,
        "the second archive's later events are imported: {after_first:?} -> {after_second:?}"
    );
    let (status, body) = post_restore(
        &dst,
        "/admin/backup/restore?mode=merge",
        &dst_token,
        &system_realm(),
        &second,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            imported_events(&dst, &system_realm()),
            imported_events(&dst, &tenant)
        ),
        after_second,
        "re-importing the same archive must not duplicate events"
    );
}

async fn post_status_on(app: &axum::Router, uri: &str, token: &str, realm: &RealmId) -> StatusCode {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response")
        .status()
}

async fn post_restore_on(
    app: &axum::Router,
    uri: &str,
    token: &str,
    realm: &RealmId,
    archive: &[u8],
) -> (StatusCode, serde_json::Value) {
    let (ct, body) = multipart_body(archive);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("content-type", ct)
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("response");
    let status = resp.status();
    (status, resp_json(resp).await)
}

fn delegate(
    h: &common::TestHarness,
    realm: &RealmId,
    email: &str,
    roles: &[&str],
) -> (hearth::core::UserId, Vec<hearth::rbac::RoleAssignment>) {
    let request = CreateUserRequest {
        email: email.to_string(),
        display_name: "Delegated".into(),
        ..Default::default()
    };
    let user = if realm.as_uuid().is_nil() {
        h.identity().create_admin_user(&request)
    } else {
        h.identity().create_user(realm, &request)
    }
    .expect("user");
    h.rbac().seed_realm(realm).expect("seed roles");
    let assignments = grant(h, realm, user.id(), roles);
    (user.id().clone(), assignments)
}

fn grant(
    h: &common::TestHarness,
    realm: &RealmId,
    user: &hearth::core::UserId,
    roles: &[&str],
) -> Vec<hearth::rbac::RoleAssignment> {
    roles
        .iter()
        .map(|name| {
            let role = h
                .rbac()
                .get_role_by_name(realm, name)
                .expect("role lookup")
                .unwrap_or_else(|| panic!("seed role {name} is missing"));
            h.rbac()
                .assign_role(
                    realm,
                    &AssignRoleRequest {
                        subject: Subject::User(user.clone()),
                        role_id: role.id,
                        scope: Scope::Realm,
                        assigned_by: None,
                    },
                )
                .expect("grant role")
        })
        .collect()
}

fn token_for(h: &common::TestHarness, realm: &RealmId, user: &hearth::core::UserId) -> String {
    let session = h
        .identity()
        .create_session(realm, user, &SessionContext::default())
        .expect("session");
    h.identity()
        .issue_tokens(realm, user, session.id())
        .expect("tokens")
        .access_token()
        .to_string()
}

#[tokio::test]
async fn an_operator_restores_into_a_realm_with_a_limit_only_from_the_server() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let tenant = h.create_realm();
    h.rbac().seed_realm(&tenant).expect("seed");
    let admin_token = make_admin_token(&h, &tenant);
    let (former, revoked) = delegate(&h, &tenant, "former@backup-test.example", &["realm.admin"]);
    let archive = export_archive(&h, &tenant, &admin_token).await;
    h.rbac()
        .unassign_role(&tenant, &revoked[0].id)
        .expect("take the role away");
    let held = || h.rbac().list_user_assignments(&tenant, &former);
    let operator = make_system_token(&h, "operator@hearth.test");
    let operator_id = h
        .identity()
        .get_user_by_email(&system_realm(), "operator@hearth.test");
    let operator_id = operator_id.expect("lookup").expect("operator");
    let restore = "/admin/backup/restore";
    let permit = |capabilities: &[&str], expires_in_secs| {
        let policy = hearth::identity::CreateCrossRealmPolicyRequest {
            source_realm_id: system_realm(),
            allowed_capabilities: capabilities.iter().map(ToString::to_string).collect(),
            expires_in_secs,
        };
        h.identity()
            .create_cross_realm_policy(&tenant, &policy)
            .expect("policy")
    };

    for policy in [permit(&[], None), permit(&["hearth.admin"], Some(3600))] {
        for mode in ["", "?mode=merge", "?dry_run=true"] {
            let uri = format!("{restore}{mode}");
            let (status, body) = post_restore(&h, &uri, &operator, &system_realm(), &archive).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}, {policy:?}: {body}");
            assert_eq!(body["error"], "realm_limits_operators", "{body}");
        }
        assert!(held().expect("roles").is_empty(), "the role is still gone");
    }

    let on_the_server = h
        .identity()
        .issue_operator_token(
            operator_id.id(),
            std::time::Duration::from_secs(600),
            &hearth::identity::OperatorTokenIssuer::HostCli,
        )
        .expect("token");
    let on_the_server = on_the_server.access_token();
    let (status, body) = post_restore(&h, restore, on_the_server, &system_realm(), &archive).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(held().expect("roles").len(), 1);
    let (status, body) = post_restore(&h, restore, &admin_token, &tenant, &archive).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the realm's own administrator: {body}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_tenant_restore_needs_the_realm_admin_not_a_sub_admin() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let tenant = h.create_realm();
    h.rbac().seed_realm(&tenant).expect("seed");
    let admin_token = make_admin_token(&h, &tenant);
    let app = build_app(&h);

    let (grantee, revoked) = delegate(
        &h,
        &tenant,
        "grantee@backup-test.example",
        &["hearth.realm.admin"],
    );
    let archive = export_archive(&h, &tenant, &admin_token).await;
    h.rbac()
        .unassign_role(&tenant, &revoked[0].id)
        .expect("revoke the grant");

    for sub_admin in [
        "hearth.users.admin",
        "hearth.realm.admin",
        "hearth.clients.admin",
        "hearth.agents.admin",
    ] {
        let (user, _) = delegate(
            &h,
            &tenant,
            &format!("{sub_admin}@backup-test.example"),
            &[sub_admin, "hearth.export"],
        );
        let token = token_for(&h, &tenant, &user);
        for uri in [
            "/admin/backup/restore",
            "/admin/backup/restore?mode=merge",
            "/admin/backup/restore?dry_run=true",
        ] {
            let (status, body) = post_restore_on(&app, uri, &token, &tenant, &archive).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{sub_admin} + hearth.export must not restore ({uri}): {body}"
            );
        }
        assert_eq!(
            post_status_on(&app, "/admin/backup", &token, &tenant).await,
            StatusCode::OK,
            "{sub_admin} + hearth.export still exports its own realm"
        );
    }

    assert!(
        h.rbac()
            .list_user_assignments(&tenant, &grantee)
            .expect("assignments")
            .is_empty(),
        "a refused restore must not bring the revoked grant back"
    );
    let restored_events = h
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::BackupRestored),
            ..AuditQuery::for_realm(tenant.clone())
        })
        .expect("audit query");
    assert!(
        restored_events.is_empty(),
        "a refused restore records no BackupRestored event: {restored_events:?}"
    );

    let (status, body) = post_restore_on(
        &app,
        "/admin/backup/restore?mode=merge",
        &admin_token,
        &tenant,
        &archive,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the realm admin restores: {body}");
    assert_eq!(
        h.rbac()
            .list_user_assignments(&tenant, &grantee)
            .expect("assignments")
            .len(),
        1,
        "the realm admin's restore brings the archived grant back"
    );
}

#[tokio::test]
async fn the_permission_checks_answer_before_the_export_rate_limit() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let tenant = h.create_realm();
    h.rbac().seed_realm(&tenant).expect("seed");
    let admin_token = make_admin_token(&h, &tenant);
    let tenant_archive = export_archive(&h, &tenant, &admin_token).await;
    let app = router(Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_webhook(h.webhooks_arc())
            .with_backup_verify_key(Some(test_verify_key()))
            .with_rate_limits(None, None, Some(1)),
    ));

    for (realm, uri) in [
        (system_realm(), "/admin/backup?realm=system"),
        (tenant.clone(), "/admin/backup"),
    ] {
        let (user, full) = delegate(
            &h,
            &realm,
            &format!("quota-{}@hearth.test", uuid::Uuid::new_v4()),
            &["realm.admin"],
        );
        let full_token = token_for(&h, &realm, &user);
        assert_eq!(
            post_status_on(&app, uri, &full_token, &realm).await,
            StatusCode::OK,
            "precondition: {uri} spends the user's one export"
        );
        assert_eq!(
            post_status_on(&app, uri, &full_token, &realm).await,
            StatusCode::TOO_MANY_REQUESTS,
            "precondition: {uri} — the user's export quota is spent"
        );

        h.rbac().unassign_role(&realm, &full[0].id).expect("demote");
        grant(&h, &realm, &user, &["hearth.users.admin", "hearth.export"]);
        let demoted = token_for(&h, &realm, &user);
        if realm.as_uuid().is_nil() {
            assert_eq!(
                post_status_on(&app, uri, &demoted, &realm).await,
                StatusCode::FORBIDDEN,
                "a system-realm export by a sub-admin is refused before the quota"
            );
        }
        let (status, body) = post_restore_on(
            &app,
            "/admin/backup/restore",
            &demoted,
            &realm,
            &tenant_archive,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{realm:?}: a restore by a sub-admin is refused before the quota: {body}"
        );
    }
}

#[tokio::test]
async fn a_backup_of_a_realm_that_the_caller_may_not_export_spends_no_quota() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let (own, other) = (h.create_realm(), h.create_realm());
    h.rbac().seed_realm(&own).expect("seed");
    let token = make_admin_token(&h, &own);
    let app = router(Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_webhook(h.webhooks_arc())
            .with_rate_limits(None, None, Some(1)),
    ));

    let foreign = format!("/admin/backup?realm={}", other.as_uuid());
    assert_eq!(
        post_status_on(&app, &foreign, &token, &own).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_status_on(&app, "/admin/backup", &token, &own).await,
        StatusCode::OK,
        "the refused export left the caller's one export"
    );
}

#[tokio::test]
async fn an_online_backup_records_its_completion_time() {
    use hearth::backup::marker::{last_success, BackupSource};

    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let data_dir = tempfile::tempdir().expect("tempdir");
    let app = router(Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_webhook(h.webhooks_arc())
            .with_backup_marker_dir(Some(data_dir.path().to_path_buf())),
    ));

    let before = u64::try_from(SystemClock.now().as_secs()).unwrap_or_default();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "the backup must succeed");
    let after = u64::try_from(SystemClock.now().as_secs()).unwrap_or_default();

    let recorded = last_success(data_dir.path(), BackupSource::Online)
        .expect("a successful online backup must record its completion time");
    assert!(
        (before..=after).contains(&recorded),
        "recorded {recorded}, the backup ran from {before} to {after}"
    );
    assert_eq!(
        last_success(data_dir.path(), BackupSource::Offline),
        None,
        "an online backup must not set the offline marker"
    );
}

#[tokio::test]
async fn a_refused_online_backup_records_nothing() {
    use hearth::backup::marker::{last_success, BackupSource};

    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let data_dir = tempfile::tempdir().expect("tempdir");
    let app = router(Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_webhook(h.webhooks_arc())
            .with_backup_marker_dir(Some(data_dir.path().to_path_buf())),
    ));
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(last_success(data_dir.path(), BackupSource::Online), None);
}

const TEST_BACKUP_PASSPHRASE: &str = "a backup passphrase that is not the master key";

async fn send_backup(h: &common::TestHarness, realm: &RealmId) -> axum::response::Response {
    let token = make_admin_token(h, realm);
    build_app(h)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response")
}

#[tokio::test]
async fn a_backup_wraps_its_key_with_the_backup_passphrase_not_the_master_key() {
    std::env::set_var("HEARTH_MASTER_KEY", TEST_MASTER_KEY);
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", TEST_BACKUP_PASSPHRASE);
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let resp = send_backup(&h, &realm).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp_bytes(resp).await;
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    std::fs::write(tmp.path(), &body).expect("write archive");
    let reader = BackupArchive::open(tmp.path()).expect("open archive");
    let wrapped = reader
        .manifest
        .wrapped_dek_b64
        .as_deref()
        .expect("an encrypted archive has a wrapped key");
    let params = reader
        .manifest
        .dek_wrapping_params
        .as_ref()
        .expect("an encrypted archive has wrapping parameters");

    let unwrap = |passphrase: &str| {
        hearth::backup::BackupExporter::unwrap_dek(
            wrapped,
            params,
            &secrecy::SecretString::from(passphrase.to_string()),
        )
    };
    assert!(
        unwrap(TEST_BACKUP_PASSPHRASE).is_ok(),
        "the backup passphrase must open the archive"
    );
    assert!(
        unwrap(TEST_MASTER_KEY).is_err(),
        "the master key must not open the archive"
    );
}

#[tokio::test]
async fn a_backup_without_a_backup_passphrase_is_refused() {
    std::env::set_var("HEARTH_MASTER_KEY", TEST_MASTER_KEY);
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    std::env::remove_var("HEARTH_BACKUP_PASSPHRASE");
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let resp = send_backup(&h, &realm).await;
    let status = resp.status();
    let body = String::from_utf8_lossy(&resp_bytes(resp).await).into_owned();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body.contains("HEARTH_BACKUP_PASSPHRASE"),
        "the refusal must name HEARTH_BACKUP_PASSPHRASE, got {status}: {body}"
    );
}

#[tokio::test]
async fn an_overwrite_with_an_archive_that_already_restored_the_realm_is_refused() {
    set_master_key();
    let source = common::TestHarness::in_process().await.expect("harness");
    let realm = source.create_realm();
    source.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&source, &realm);
    let archive = export_archive(&source, &realm, &token).await;
    let target = common::TestHarness::in_process().await.expect("harness");
    let system = system_realm();
    let operator = make_system_token(&target, "operator@backup-test.example");
    let uri = "/admin/backup/restore?mode=overwrite";

    let (status, json) = post_restore(&target, uri, &operator, &system, &archive).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let (status, json) = post_restore(&target, uri, &operator, &system, &archive).await;

    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert!(
        json["error"].to_string().contains("already restored"),
        "{json}"
    );
    assert_eq!(json["records_not_restored"], 0, "{json}");
    assert!(json["counts"].is_object(), "{json}");
}

#[tokio::test]
async fn a_restore_whose_caller_disconnects_is_recorded_with_the_admin() {
    use std::future::Future as _;
    use std::io::{Seek as _, Write as _};

    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let lost = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "lost@example.com".to_string(),
                display_name: "Lost".to_string(),
                ..Default::default()
            },
        )
        .expect("user");
    let archive = export_archive(&h, &realm, &token).await;
    h.identity()
        .delete_user(&realm, lost.id())
        .expect("delete user");

    let mut file = tempfile::tempfile().expect("tempfile");
    file.write_all(&archive).expect("write archive");
    file.rewind().expect("rewind");
    let admin = hearth::core::UserId::generate();
    let backup = hearth::backup::OnlineBackup::from(h.identity_arc());
    let mut restore = Box::pin(backup.restore(hearth::backup::RestoreJob {
        audit: h.audit_arc(),
        rbac: h.rbac_arc(),
        webhooks: h.webhooks_arc(),
        archive: file,
        mode: "merge".to_string(),
        realm_filter: None,
        dry_run: false,
        verify_key: Some(test_verify_key()),
        allow_unsigned: false,
        allowed_realm: Some(realm.clone()),
        obey_operator_limits: false,
        requested_by: hearth::audit::AuditContext {
            actor: hearth::audit::Actor::User(admin.clone()),
            metadata: None,
        },
        requested_in: realm.clone(),
        data_dir: None,
    }));
    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(restore.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "the restore must still be running");
    drop(restore);

    let restored = AuditQuery {
        action: Some(AuditAction::BackupRestored),
        ..AuditQuery::for_realm(realm.clone())
    };
    let event = hearth_test_support::poll::eventually(std::time::Duration::from_secs(20), || {
        let found = h.audit().query(&restored).expect("audit query").pop();
        std::future::ready(found.ok_or("the finished restore must be recorded"))
    })
    .await;
    assert_eq!(event.actor, admin.as_uuid().to_string());
    let details = event.metadata.expect("details");
    assert_eq!(details["outcome"], "completed");
    assert_eq!(details["mode"], "merge");

    let back = h
        .identity()
        .get_user(&realm, lost.id())
        .expect("read user")
        .expect("the user is back");
    let of_user: Vec<_> = h
        .audit()
        .query(&AuditQuery::for_realm(realm))
        .expect("audit query")
        .into_iter()
        .filter(|e| e.resource_id == back.id().as_uuid().to_string())
        .filter(|e| e.actor == admin.as_uuid().to_string())
        .collect();
    assert!(
        !of_user.is_empty(),
        "what the restore changed must name the admin who ran it"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_restore_without_room_for_the_upload_or_the_records_answers_507() {
    set_master_key();
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = make_admin_token(&h, &realm);
    let archive = export_archive(&h, &realm, &token).await;
    let restore = |data_dir: Option<std::path::PathBuf>, announced: Option<u64>| {
        let app = router(Arc::new(
            AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
                .with_webhook(h.webhooks_arc())
                .with_backup_verify_key(Some(test_verify_key()))
                .with_backup_marker_dir(data_dir),
        ));
        let (content_type, body) = multipart_body(&archive);
        let mut request = Request::builder()
            .method("POST")
            .uri("/admin/backup/restore")
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .header("content-type", content_type);
        if let Some(announced) = announced {
            request = request.header("content-length", announced);
        }
        let request = request.body(Body::from(body)).expect("req");
        async move {
            let response = app.oneshot(request).await.expect("response");
            (
                response.status(),
                resp_json(response).await["error"].to_string(),
            )
        }
    };

    let volume_without_room = Some(std::path::PathBuf::from("/proc"));
    let (status, error) = restore(volume_without_room, None).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{error}");
    assert!(
        error.contains("the volume of the data directory"),
        "{error}"
    );

    let (status, error) = restore(None, Some(u64::MAX)).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{error}");
    assert!(
        error.contains("the volume of the temporary directory"),
        "{error}"
    );

    let (status, error) = restore(Some(std::env::temp_dir()), None).await;
    assert_eq!(status, StatusCode::OK, "{error}");
}
