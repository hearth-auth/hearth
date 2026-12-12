mod common;

#[cfg(feature = "dev-endpoints")]
use hearth::audit::AuditAction;
use hearth::core::{Clock, SystemClock};
use hearth::protocol::admin_auth::{
    ExportRateLimitOutcome, ExportRateLimiter, EXPORT_RATE_LIMIT, EXPORT_RATE_WINDOW_MICROS,
};

#[cfg(feature = "dev-endpoints")]
async fn bootstrap(base: &str) -> (String, String) {
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/admin/bootstrap"))
        .send()
        .await
        .expect("bootstrap request");
    assert!(resp.status().is_success(), "bootstrap must succeed");
    let body: serde_json::Value = resp.json().await.expect("bootstrap JSON");
    let token = body["access_token"]
        .as_str()
        .expect("access_token in bootstrap response")
        .to_string();
    let realm_id = body["realm_id"]
        .as_str()
        .expect("realm_id in bootstrap response")
        .to_string();
    (token, realm_id)
}

#[cfg(feature = "dev-endpoints")]
async fn call_backup(base: &str, realm_id: &str, token: &str) -> u16 {
    let client = reqwest::Client::new();
    client
        .post(format!("{base}/admin/backup"))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Realm-ID", realm_id)
        .send()
        .await
        .expect("backup request")
        .status()
        .as_u16()
}

#[test]
fn a30_export_rate_limiter_allows_under_limit() {
    let limiter = ExportRateLimiter::new();
    let u = hearth::core::UserId::new(uuid::Uuid::new_v4());
    for i in 0..EXPORT_RATE_LIMIT {
        assert_eq!(
            limiter.check(&u, i64::from(i)),
            ExportRateLimitOutcome::Allowed,
            "call {i} must be allowed"
        );
    }
}

#[test]
fn a30_export_rate_limiter_rejects_at_limit() {
    let limiter = ExportRateLimiter::new();
    let u = hearth::core::UserId::new(uuid::Uuid::new_v4());
    for _ in 0..EXPORT_RATE_LIMIT {
        let _ = limiter.check(&u, 0);
    }
    assert_eq!(
        limiter.check(&u, 0),
        ExportRateLimitOutcome::Exceeded,
        "one call over the limit must be rejected"
    );
}

#[test]
fn a30_export_rate_limiter_resets_after_window() {
    let limiter = ExportRateLimiter::new();
    let u = hearth::core::UserId::new(uuid::Uuid::new_v4());
    for _ in 0..EXPORT_RATE_LIMIT {
        let _ = limiter.check(&u, 0);
    }
    let after = EXPORT_RATE_WINDOW_MICROS + 1;
    assert_eq!(
        limiter.check(&u, after),
        ExportRateLimitOutcome::Allowed,
        "first call in fresh window must be allowed"
    );
}

#[test]
fn a30_export_rate_limiter_users_are_independent() {
    let limiter = ExportRateLimiter::new();
    let a = hearth::core::UserId::new(uuid::Uuid::new_v4());
    let b = hearth::core::UserId::new(uuid::Uuid::new_v4());
    for _ in 0..EXPORT_RATE_LIMIT {
        let _ = limiter.check(&a, 0);
    }
    assert_eq!(
        limiter.check(&a, 0),
        ExportRateLimitOutcome::Exceeded,
        "user A must be exhausted"
    );
    assert_eq!(
        limiter.check(&b, 0),
        ExportRateLimitOutcome::Allowed,
        "user B quota must be unaffected by user A"
    );
}

#[test]
fn a30_canonical_bytes_excludes_signature_field() {
    let mut manifest = hearth::backup::BackupManifest::new(vec![], SystemClock.now());
    manifest.detached_signature_b64 = Some("aGVsbG8=".to_string());
    let bytes = manifest.canonical_bytes().expect("canonical_bytes");
    let v: serde_json::Value = serde_json::from_slice(&bytes).expect("parse");
    assert!(
        v.get("detached_signature_b64").is_none(),
        "canonical bytes must not contain detached_signature_b64"
    );
}

#[test]
fn a30_canonical_bytes_is_stable_across_signature_values() {
    let mut m1 = hearth::backup::BackupManifest::new(vec![], SystemClock.now());
    m1.detached_signature_b64 = Some("sig_v1".to_string());
    let mut m2 = m1.clone();
    m2.detached_signature_b64 = Some("sig_v2".to_string());

    assert_eq!(
        m1.canonical_bytes().expect("m1"),
        m2.canonical_bytes().expect("m2"),
        "canonical bytes must be the same regardless of the stored signature value"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a30_backup_endpoint_allows_admin_with_export_capability() {
    #[allow(unused_unsafe)]
    unsafe {
        std::env::set_var(
            "HEARTH_MASTER_KEY",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        );
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    }
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let (token, realm_id) = bootstrap(base).await;

    let status = call_backup(base, &realm_id, &token).await;
    assert_eq!(
        status, 200,
        "bootstrap admin with hearth.export must get 200 from backup endpoint"
    );
}

#[test]
fn a30_permission_set_without_hearth_export_fails_capability_check() {
    use hearth::protocol::http::has_export_capability;

    let perms_no_export = ["hearth.admin".to_string()];
    assert!(
        !has_export_capability(&perms_no_export),
        "token with only hearth.admin must fail the hearth.export capability check"
    );

    let perms_with_export = ["hearth.admin".to_string(), "hearth.export".to_string()];
    assert!(
        has_export_capability(&perms_with_export),
        "token with hearth.export must pass the capability check"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a30_backup_endpoint_rate_limits_after_quota() {
    #[allow(unused_unsafe)]
    unsafe {
        std::env::set_var(
            "HEARTH_MASTER_KEY",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        );
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    }
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let (token, realm_id) = bootstrap(base).await;

    for i in 0..EXPORT_RATE_LIMIT {
        let s = call_backup(base, &realm_id, &token).await;
        assert_eq!(s, 200, "call {i} must succeed before quota is exhausted");
    }

    let s = call_backup(base, &realm_id, &token).await;
    assert_eq!(
        s, 429,
        "call after quota exhaustion must return 429 Too Many Requests"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a30_backup_endpoint_emits_watermark_audit_event() {
    #[allow(unused_unsafe)]
    unsafe {
        std::env::set_var(
            "HEARTH_MASTER_KEY",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        );
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    }
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let (token, realm_id) = bootstrap(base).await;

    let _status = call_backup(base, &realm_id, &token).await;

    let realm_uuid: uuid::Uuid = realm_id.parse().expect("parse realm UUID");
    let realm = hearth::core::RealmId::new(realm_uuid);
    let events = h
        .audit()
        .query(&hearth::audit::AuditQuery {
            realm_id: realm.clone(),
            action: Some(AuditAction::RealmExportWatermarked),
            start_time: None,
            end_time: None,
            actor: None,
            limit: Some(10),
            agent_id: None,
            tool: None,
        })
        .expect("audit query");

    assert!(
        !events.is_empty(),
        "at least one RealmExportWatermarked event must be emitted"
    );
    let ev = &events[0];
    assert_eq!(ev.resource_type, "export", "resource_type must be 'export'");
    let meta = ev.metadata.as_ref().expect("metadata must be present");
    assert!(
        meta.get("export_id").is_some(),
        "metadata must carry export_id"
    );
    assert_eq!(
        meta.get("export_type").and_then(|v| v.as_str()),
        Some("backup"),
        "metadata must carry export_type=backup"
    );
}

#[test]
fn a30_adversarial_admin_only_token_blocked_at_capability_gate() {
    use hearth::protocol::http::has_export_capability;

    let permissions = ["hearth.admin".to_string()];
    let blocked: Vec<_> = (0..50)
        .filter(|_| has_export_capability(&permissions))
        .collect();
    assert_eq!(
        blocked.len(),
        0,
        "a token without hearth.export must be blocked on ALL 50 simulated calls"
    );
}

#[test]
fn a30_adversarial_rate_limiter_caps_export_blast() {
    let limiter = ExportRateLimiter::new();
    let attacker = hearth::core::UserId::new(uuid::Uuid::new_v4());

    let mut allowed = 0u32;
    let mut rejected = 0u32;
    for i in 0..(EXPORT_RATE_LIMIT * 10) {
        match limiter.check(&attacker, i64::from(i)) {
            ExportRateLimitOutcome::Allowed => allowed += 1,
            ExportRateLimitOutcome::Exceeded => rejected += 1,
        }
    }

    assert_eq!(
        allowed, EXPORT_RATE_LIMIT,
        "attacker must be allowed exactly EXPORT_RATE_LIMIT times"
    );
    assert_eq!(
        rejected,
        EXPORT_RATE_LIMIT * 9,
        "remaining calls must be rejected"
    );
}
