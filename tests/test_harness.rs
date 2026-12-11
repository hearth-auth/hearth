mod common;

use common::{HarnessMode, TestHarness};
use hearth::core::RealmId;

#[tokio::test]
async fn in_process_mode_starts_and_stops_cleanly() {
    let harness = TestHarness::in_process()
        .await
        .expect("in-process harness should start");

    assert_eq!(harness.mode(), HarnessMode::InProcess);
    assert!(
        harness.base_url().is_none(),
        "in-process mode has no base URL"
    );

    let realm = RealmId::generate();
    harness
        .storage()
        .put(&realm, b"harness-key", b"harness-value")
        .expect("put should succeed");
    let val = harness
        .storage()
        .get(&realm, b"harness-key")
        .expect("get should succeed");
    assert_eq!(val, Some(b"harness-value".to_vec()));

    drop(harness);
}

#[tokio::test]
async fn dual_mode_in_process() {
    run_dual_mode_assertions(
        TestHarness::in_process()
            .await
            .expect("in-process harness should start"),
    )
    .await;
}

#[allow(clippy::unused_async)]
async fn run_dual_mode_assertions(harness: TestHarness) {
    let realm = RealmId::generate();

    harness
        .storage()
        .put(&realm, b"dual-key", b"dual-value")
        .expect("put should succeed in any mode");

    let val = harness
        .storage()
        .get(&realm, b"dual-key")
        .expect("get should succeed in any mode");
    assert_eq!(val, Some(b"dual-value".to_vec()));

    harness
        .storage()
        .delete(&realm, b"dual-key")
        .expect("delete should succeed in any mode");

    let val = harness
        .storage()
        .get(&realm, b"dual-key")
        .expect("get after delete should succeed");
    assert_eq!(val, None, "deleted key should return None");
}

#[tokio::test]
async fn server_mode_starts_and_exposes_base_url() {
    let harness = TestHarness::server()
        .await
        .expect("server harness should start");

    assert_eq!(harness.mode(), HarnessMode::Server);
    let base_url = harness
        .base_url()
        .expect("server mode must have a base_url");

    run_dual_mode_assertions(
        TestHarness::in_process()
            .await
            .expect("in-process harness should start"),
    )
    .await;

    let url = format!("{base_url}/health");
    let resp = reqwest::get(&url).await.expect("GET /health");
    assert_eq!(resp.status().as_u16(), 200, "GET /health must return 200");
}
