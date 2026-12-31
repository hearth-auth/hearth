use hearth_test_support::abuse_rig;

use std::time::Duration;

use abuse_rig::{a16, password, wrong_password, Rig, SOLVED, WIDGET};
use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::identity::{gate, init_gate, KdfClass, KdfGateConfig};
use tower::ServiceExt as _;

const PROVIDER: &str = "captcha: { provider: turnstile }";

fn one_permit() {
    assert!(init_gate(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(40),
        trusted_max_queue_wait: Duration::from_secs(60),
        pressure_window: Duration::from_secs(600),
        ..KdfGateConfig::default()
    }));
}

async fn flood() {
    let permit = gate().admit().await.expect("the only permit");
    let sign_in = gate().admitted_to_sign_in(KdfClass::Untrusted, async {});
    sign_in.await.expect_err("shed");
    drop(permit);
    assert!(gate().under_pressure());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_untrusted_attempt_is_challenged_under_pressure() {
    one_permit();
    let rig = Rig::new(PROVIDER, true).await;
    let email = rig.create_user();
    flood().await;

    let _busy = gate().admit().await.expect("the only permit");
    let mut pages = Vec::new();
    for address in [email.as_str(), "nobody@example.com"] {
        let (status, page) = rig.ui_login(address, &password(), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let slot = page.find("<!-- captcha-widget-slot -->").expect("slot");
        assert!(page.find(WIDGET).is_some_and(|widget| slot < widget));
        pages.push(page.replace(address, ""));
    }
    assert_eq!(pages[0], pages[1], "the same page for an unknown address");

    let events = rig.abuse_events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["guard"], "a54");
    assert_eq!(events[0]["surface"], "ui");
    assert_eq!(events[0]["username"], email.as_str());
    assert!(events[0]["ip"].is_string());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_many_challenges_write_one_audit_event_in_a_window() {
    one_permit();
    let rig = Rig::new(PROVIDER, true).await;
    flood().await;

    for i in 0..20u8 {
        let peer = std::net::SocketAddr::from(([198, 51, 100, i], 443));
        let address = format!("nobody{i}@example.com");
        let (status, _, _) = rig
            .ui_login_at(peer, "", &address, &wrong_password(), None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(rig.abuse_events().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_only_a_shed_sign_in_starts_the_challenge() {
    one_permit();
    let rig = Rig::new(PROVIDER, true).await;
    let email = rig.create_user();

    let busy = gate().admit().await.expect("the only permit");
    gate()
        .admitted(async {})
        .await
        .expect_err("another request that hashes is shed");
    drop(busy);
    let (status, page) = rig.ui_login(&email, &password(), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");

    let busy = gate().admit().await.expect("the only permit");
    let (status, _) = rig.ui_login(&email, &password(), None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    drop(busy);
    let (_, page) = rig.ui_login(&email, &password(), None).await;
    assert!(page.contains(WIDGET));
    assert!(page.contains("<noscript>"), "the widget needs JavaScript");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_solved_challenge_lets_one_attempt_continue() {
    one_permit();
    let rig = Rig::new(PROVIDER, true).await;
    let email = rig.create_user();
    flood().await;

    let (status, page) = rig.ui_login(&email, &password(), Some(SOLVED)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(gate().under_pressure(), "a token does not end the pressure");
    let (status, page) = rig.ui_login(&email, &password(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(page.contains(WIDGET), "the next attempt is challenged");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_solved_challenge_still_waits_at_the_gate() {
    one_permit();
    let rig = Rig::new(PROVIDER, true).await;
    flood().await;

    let _busy = gate().admit().await.expect("the only permit");
    let (status, _) = rig
        .ui_login("nobody@example.com", &password(), Some(SOLVED))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_trusted_attempt_is_not_challenged() {
    one_permit();
    let rig = Rig::new(PROVIDER, true).await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;
    flood().await;

    let (status, _, page) = rig.ui_login_from(&browser, &email, &password(), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(rig.abuse_events(), [] as [serde_json::Value; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_no_pressure_means_no_challenge() {
    one_permit();
    let rig = Rig::new(PROVIDER, true).await;

    let (status, page) = rig
        .ui_login("nobody@example.com", &wrong_password(), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!page.contains(WIDGET));
    assert_eq!(rig.abuse_events(), [] as [serde_json::Value; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_no_provider_means_no_challenge() {
    one_permit();
    let rig = Rig::new("{}", false).await;
    let email = rig.create_user();
    flood().await;

    let (status, page) = rig.ui_login(&email, &password(), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let _busy = gate().admit().await.expect("the only permit");
    let (status, _) = rig.ui_login(&email, &password(), None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "shed as before");
    assert_eq!(rig.abuse_events(), [] as [serde_json::Value; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_turned_off_does_not_challenge() {
    one_permit();
    let rig = Rig::new(
        "captcha: { provider: turnstile, kdf_pressure: false }",
        true,
    )
    .await;
    let email = rig.create_user();
    flood().await;

    let (status, page) = rig.ui_login(&email, &password(), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_challenge_leaves_no_a16_state_behind() {
    one_permit();
    let rig = Rig::new(&a16(1, false), true).await;
    flood().await;

    let (_, page) = rig.ui_login("a@example.com", &wrong_password(), None).await;
    assert!(page.contains(WIDGET));
    let (_, _, page) = rig.ui_login_page().await;
    assert!(!page.contains(WIDGET), "no token is no failure");

    let (_, page) = rig
        .ui_login("a@example.com", &wrong_password(), Some("not-the-token"))
        .await;
    assert!(page.contains(WIDGET));
    let (_, _, page) = rig.ui_login_page().await;
    assert!(page.contains(WIDGET), "a refused token is a failure");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_admin_login_is_not_challenged() {
    one_permit();
    let rig = Rig::new(PROVIDER, true).await;
    flood().await;

    let response = rig
        .web
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("email=nobody%40example.com&password=wrong-one"))
                .expect("build POST"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let page = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    assert!(!String::from_utf8_lossy(&page).contains(WIDGET));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a54_json_sign_in_is_not_challenged() {
    one_permit();
    let rig = Rig::new(PROVIDER, true).await;
    let email = rig.create_user();
    flood().await;

    let (status, _, body) = rig.magic_link(&email, None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (status, _, body) = rig.api_passkey_complete(None).await;
    assert_ne!(body["error_code"], "HEARTH_ABUSE_CHALLENGE_REQUIRED");
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(rig.abuse_events(), [] as [serde_json::Value; 0]);
}
