use hearth_test_support::common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::{
    ClientTrustLevel, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
    RegisterClientRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::storage::{
    EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageEngine, StorageError,
};
use tower::ServiceExt as _;

struct PartialFaultEngine {
    inner: Arc<EmbeddedStorageEngine>,
    block_reads: Arc<AtomicBool>,
    write_fenced: Arc<AtomicBool>,
}

impl StorageEngine for PartialFaultEngine {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn is_write_fenced(&self) -> bool {
        self.write_fenced.load(Ordering::Relaxed) || self.inner.is_write_fenced()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        if self.block_reads.load(Ordering::Relaxed) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected storage fault",
            )));
        }
        self.inner.get(realm_id, key)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm_id, key, value)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(realm_id, start, end)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

fn build_app(harness: &common::TestHarness) -> axum::Router {
    let state = Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    router(state)
}

async fn body_to_string(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body bytes");
    String::from_utf8(bytes.to_vec()).expect("UTF-8 body")
}

#[tokio::test]
async fn healthz_returns_200_always() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let app = build_app(&h);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_to_string(resp).await;
    assert!(
        body.contains("\"ok\""),
        "healthz body should contain ok; got: {body}"
    );
}

#[tokio::test]
async fn readyz_returns_200_when_storage_healthy() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let app = build_app(&h);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_to_string(resp).await;
    assert!(
        body.contains("ready"),
        "body should indicate ready state; got: {body}"
    );
}

#[tokio::test]
async fn readyz_returns_503_when_storage_unhealthy() {
    let h = common::TestHarness::in_process().await.expect("harness");

    let fault_dir = tempfile::tempdir().expect("tempdir for fault storage");
    let real_storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(fault_dir.path().to_path_buf()))
            .expect("open fault storage"),
    );
    let block_reads = Arc::new(AtomicBool::new(false));
    let fault_storage: Arc<dyn StorageEngine> = Arc::new(PartialFaultEngine {
        inner: Arc::clone(&real_storage),
        block_reads: Arc::clone(&block_reads),
        write_fenced: Arc::new(AtomicBool::new(false)),
    });

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };

    let identity = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&fault_storage),
        Arc::clone(&clock),
        config,
        h.rbac_arc(),
        h.audit_arc(),
    )
    .expect("identity engine creation");
    let identity: Arc<dyn IdentityEngine> = Arc::new(identity);

    block_reads.store(true, Ordering::Relaxed);

    let state = Arc::new(AppState::new(
        identity,
        h.rbac_arc(),
        h.audit_arc(),
        Arc::clone(&clock),
    ));
    let app = router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_to_string(resp).await;
    assert!(
        body.contains("unavailable"),
        "body should indicate storage unavailable; got: {body}"
    );
}

async fn tokens_issued(app: &axum::Router, realm: &RealmId, grant_type: &str) -> f64 {
    let request = Request::builder()
        .uri("/metrics")
        .body(Body::empty())
        .expect("build request");
    let page = body_to_string(app.clone().oneshot(request).await.expect("response")).await;
    page.lines()
        .filter(|line| line.starts_with("hearth_tokens_issued_total{"))
        .filter(|line| line.contains(&realm.as_uuid().to_string()) && line.contains(grant_type))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .sum()
}

#[tokio::test]
async fn metrics_count_each_token_that_the_token_endpoint_issues() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let client = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "metrics".to_string(),
                client_secret: Some("metrics-secret".to_string()),
                grant_types: vec!["client_credentials".to_string()],
                trust_level: ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register client");
    let app = build_app(&h);
    let ask = |secret: &str| {
        let body = serde_json::json!({
            "grant_type": "client_credentials",
            "client_id": client.client_id().as_uuid().to_string(),
            "client_secret": secret,
        });
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("build request"),
        )
    };

    let refused = ask("wrong-secret").await.expect("response");
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(tokens_issued(&app, &realm, "client_credentials").await, 0.0);

    for issued in [1.0, 2.0] {
        let response = ask("metrics-secret").await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            tokens_issued(&app, &realm, "client_credentials").await,
            issued
        );
    }
}

#[tokio::test]
async fn metrics_expose_memtable_and_hot_tier_size_gauges() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let app = build_app(&h);

    let body = body_to_string(
        app.oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("response"),
    )
    .await;

    for series in [
        "# TYPE hearth_storage_memtable_entries gauge",
        "# TYPE hearth_storage_memtable_bytes gauge",
        "# TYPE hearth_storage_hot_tier_entries gauge",
        "hearth_storage_memtable_entries{state=\"active\"}",
        "hearth_storage_memtable_entries{state=\"flushing\"}",
        "hearth_storage_memtable_bytes{state=\"active\"}",
        "hearth_storage_memtable_bytes{state=\"flushing\"}",
        "\nhearth_storage_hot_tier_entries ",
    ] {
        assert!(
            body.contains(series),
            "/metrics must expose {series:?}; got:\n{body}"
        );
    }
}

#[tokio::test]
async fn metrics_audit_integrity_failure_increments() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();

    let failures_before = hearth::metrics::metrics()
        .audit_integrity_failures_total
        .get();

    h.audit()
        .append(&CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "test_actor".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "obs-test-user".to_string(),
            metadata: None,
        })
        .expect("append audit event");

    let entries = h
        .storage()
        .scan(&realm, b"audit:evt:", b"audit:evt;")
        .expect("scan audit event keys");
    assert!(
        !entries.is_empty(),
        "should have at least one stored audit event"
    );

    let mut event =
        EmbeddedAuditEngine::decode_for_test(&entries[0].value).expect("deserialize stored event");
    event.integrity_hash =
        "0000000000000000000000000000000000000000000000000000000000000000".to_string();
    let tampered =
        EmbeddedAuditEngine::encode_for_test(&event).expect("reserialize tampered event");

    h.storage()
        .put(&realm, &entries[0].key, &tampered)
        .expect("write tampered event back to storage");

    let ok = h
        .audit()
        .verify_integrity(&realm, None, None)
        .expect("verify_integrity should not I/O-error on tampered data");
    assert!(
        !ok,
        "verify_integrity should return false for tampered chain"
    );

    let failures_after = hearth::metrics::metrics()
        .audit_integrity_failures_total
        .get();
    assert!(
        failures_after > failures_before,
        "audit integrity failure counter should increment: before={failures_before}, after={failures_after}"
    );

    let app = build_app(&h);
    let metrics_body = body_to_string(
        app.oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("response"),
    )
    .await;
    assert!(
        metrics_body.contains("hearth_audit_integrity_failures_total"),
        "/metrics should expose the audit integrity failures counter"
    );
}

#[tokio::test]
async fn readyz_returns_503_when_wal_write_fenced() {
    let h = common::TestHarness::in_process().await.expect("harness");

    let fault_dir = tempfile::tempdir().expect("tempdir for fault storage");
    let real_storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(fault_dir.path().to_path_buf()))
            .expect("open fault storage"),
    );
    let write_fenced = Arc::new(AtomicBool::new(false));
    let fault_storage: Arc<dyn StorageEngine> = Arc::new(PartialFaultEngine {
        inner: Arc::clone(&real_storage),
        block_reads: Arc::new(AtomicBool::new(false)),
        write_fenced: Arc::clone(&write_fenced),
    });

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let identity: Arc<dyn IdentityEngine> = Arc::new(
        EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&fault_storage),
            Arc::clone(&clock),
            config,
            h.rbac_arc(),
            h.audit_arc(),
        )
        .expect("identity engine creation"),
    );

    let state = Arc::new(AppState::new(
        identity,
        h.rbac_arc(),
        h.audit_arc(),
        Arc::clone(&clock),
    ));

    let resp = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a node with working reads and no fence must be ready"
    );

    write_fenced.store(true, Ordering::Relaxed);

    let resp = router(state)
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "a write-fenced node must not report ready"
    );
    let body = body_to_string(resp).await;
    assert!(
        body.contains("write_fenced"),
        "the body must name the fence so an operator knows why; got: {body}"
    );
}
