use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::abuse::shaper::{RequestShaper, ShaperConfig};
use hearth::core::RealmId;
use hearth::identity::{CreateRealmRequest, CreateUserRequest};
use hearth::protocol::http::{router, AppState};
use tower::ServiceExt as _;

async fn build_app(harness: &common::TestHarness) -> axum::Router {
    let state = Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    router(state)
}

fn create_realm(harness: &common::TestHarness) -> RealmId {
    harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("admin-sec-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn admin_user_lookup_does_not_leak_existence_unauthenticated() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&harness);

    let existing = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("victim-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Victim".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
        .id()
        .clone();
    let existing_path = format!("/admin/users/{}", existing.as_uuid());
    let missing_path = format!("/admin/users/{}", uuid::Uuid::new_v4());

    let hit = build_app(&harness)
        .await
        .oneshot(
            Request::builder()
                .uri(&existing_path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let miss = build_app(&harness)
        .await
        .oneshot(
            Request::builder()
                .uri(&missing_path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let hit_status = hit.status();
    let miss_status = miss.status();
    assert_eq!(
        hit_status, miss_status,
        "existing and nonexistent user ids must return the same status to an \
         unauthenticated caller (enumeration oracle)"
    );
    assert!(
        hit_status.is_client_error()
            && hit_status != StatusCode::NOT_FOUND
            && hit_status != StatusCode::OK,
        "unauthenticated admin lookup must be rejected before existence check \
         (not a 200/404 that reveals existence), got {hit_status}"
    );
    let hit_body = body_string(hit).await;
    let miss_body = body_string(miss).await;
    assert_eq!(
        hit_body, miss_body,
        "response body must not reveal whether the user id exists"
    );

    let median_hit = median_latency(&harness, &existing_path).await;
    let median_miss = median_latency(&harness, &missing_path).await;
    let (lo, hi) = if median_hit <= median_miss {
        (median_hit, median_miss)
    } else {
        (median_miss, median_hit)
    };
    if lo > Duration::from_micros(1) {
        let ratio = hi.as_secs_f64() / lo.as_secs_f64();
        assert!(
            ratio < 20.0,
            "hit/miss admin-lookup latency differs by {ratio:.1}× (hit={median_hit:?}, \
             miss={median_miss:?}) — possible enumeration timing oracle"
        );
    }
}

async fn median_latency(harness: &common::TestHarness, path: &str) -> Duration {
    const ITERS: usize = 41;
    let mut samples = Vec::with_capacity(ITERS);
    for _ in 0..ITERS {
        let app = build_app(harness).await;
        let start = Instant::now();
        let _ = app
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    samples[samples.len() / 2]
}

#[tokio::test]
async fn admin_route_enforces_rate_limit_429() {
    let harness = common::TestHarness::in_process().await.expect("harness");

    let shaper = Arc::new(RequestShaper::with_config(ShaperConfig {
        ip_rps: Some(1),
        realm_rps: None,
    }));
    let state = Arc::new(
        AppState::new(
            harness.identity_arc(),
            harness.rbac_arc(),
            harness.audit_arc(),
            harness.clock_arc(),
        )
        .with_request_shaper(Arc::clone(&shaper)),
    );

    let first = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .uri("/admin/users")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(
        first.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "first admin request must pass the rate limiter"
    );

    let second = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .uri("/admin/users")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        second.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "admin route must be rate-limited with HTTP 429 once the per-IP limit is exceeded"
    );
    assert_eq!(
        second
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok()),
        Some("1"),
        "429 on admin route must carry Retry-After: 1"
    );
}
