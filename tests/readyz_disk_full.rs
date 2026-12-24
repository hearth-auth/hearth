use hearth_test_support::common;
use hearth_test_support::small_disk::SmallDisk;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::core::{Clock, FakeClock, Timestamp};
use hearth::identity::{CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine};
use hearth::protocol::http::{router, AppState};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt as _;

#[tokio::test]
async fn a_node_with_an_almost_full_disk_stays_ready_and_says_so() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let dir = tempfile::tempdir().expect("tempdir");
    let free_space = Arc::new(AtomicU64::new(u64::MAX));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    let disk = Arc::new(SmallDisk(Arc::clone(&free_space)));
    let storage = EmbeddedStorageEngine::open_with_fs(config, disk).expect("open");
    let identity: Arc<dyn IdentityEngine> = Arc::new(
        EmbeddedIdentityEngine::with_rbac(
            Arc::new(storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            h.rbac_arc(),
            h.audit_arc(),
        )
        .expect("identity engine"),
    );
    let app = router(Arc::new(AppState::new(
        identity,
        h.rbac_arc(),
        h.audit_arc(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )));

    for (free, named) in [(u64::MAX, "ok"), (0, "disk_full"), (u64::MAX, "ok")] {
        free_space.store(free, Ordering::SeqCst);
        clock.advance(1_000_000);
        let request = Request::builder().uri("/readyz").body(Body::empty());
        let answer = app
            .clone()
            .oneshot(request.expect("request"))
            .await
            .expect("answer");
        assert_eq!(answer.status(), StatusCode::OK, "{free} bytes free");
        let body = axum::body::to_bytes(answer.into_body(), 4096).await;
        let body: serde_json::Value = serde_json::from_slice(&body.expect("body")).expect("JSON");
        assert_eq!(body["status"], "ready", "{free} bytes free");
        assert_eq!(body["storage"], named, "{free} bytes free");
    }
}
