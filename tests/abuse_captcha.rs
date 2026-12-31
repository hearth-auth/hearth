use hearth_test_support::abuse_rig;
use hearth_test_support::browser::{body_text, Browser};

use std::net::{IpAddr, Ipv4Addr};

use abuse_rig::{a16, wrong_password, Rig, SOLVED, WIDGET};
use axum::http::StatusCode;
use hearth::abuse::captcha::{TurnstileCaptchaProvider, TurnstileConfig};
use hearth::abuse::challenge::{CaptchaProvider, NoopCaptchaProvider};

fn ip(b: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, b))
}

fn test_config() -> TurnstileConfig {
    TurnstileConfig {
        site_key: "test-site-key-abc123".to_string(),
        secret_key: "test-secret-key-xyz789".to_string(),
        verify_url: "http://127.0.0.1:0/siteverify".to_string(),
    }
}

#[test]
fn noop_provider_widget_html_is_empty() {
    assert_eq!(
        NoopCaptchaProvider.widget_html(),
        "",
        "noop provider must return empty string for widget_html"
    );
}

#[test]
fn noop_provider_verify_always_true() {
    assert!(
        NoopCaptchaProvider.verify("any-token", ip(1)),
        "noop provider must always return true"
    );
    assert!(
        NoopCaptchaProvider.verify("", ip(1)),
        "noop provider must return true even for empty token"
    );
    assert!(
        NoopCaptchaProvider.verify("garbage-token", ip(255)),
        "noop provider must return true for any token/IP combination"
    );
}

#[test]
fn turnstile_widget_html_contains_site_key() {
    let provider = TurnstileCaptchaProvider::new(test_config());
    let html = provider.widget_html();
    assert!(
        html.contains("test-site-key-abc123"),
        "widget_html must embed the site key; got: {html}"
    );
}

#[test]
fn turnstile_widget_html_does_not_contain_secret_key() {
    let provider = TurnstileCaptchaProvider::new(test_config());
    let html = provider.widget_html();
    assert!(
        !html.contains("test-secret-key-xyz789"),
        "widget_html MUST NOT expose the secret key; got: {html}"
    );
}

#[test]
fn turnstile_widget_html_contains_cdn_script() {
    let provider = TurnstileCaptchaProvider::new(test_config());
    let html = provider.widget_html();
    assert!(
        html.contains("challenges.cloudflare.com/turnstile"),
        "widget_html must include the Cloudflare Turnstile CDN script; got: {html}"
    );
}

#[test]
fn turnstile_widget_html_contains_input_name() {
    let provider = TurnstileCaptchaProvider::new(test_config());
    let html = provider.widget_html();
    assert!(
        html.contains("cf-turnstile") || html.contains("data-sitekey"),
        "widget_html must include the Turnstile widget div; got: {html}"
    );
}

#[test]
fn turnstile_verify_empty_token_returns_false() {
    let provider = TurnstileCaptchaProvider::new(test_config());
    assert!(
        !provider.verify("", ip(1)),
        "verify(\"\") must return false (fail-closed for empty token)"
    );
}

#[test]
fn turnstile_verify_unreachable_url_fails_open() {
    let cfg = TurnstileConfig {
        site_key: "site-key".to_string(),
        secret_key: "secret-key".to_string(),
        verify_url: "http://127.0.0.1:1/siteverify".to_string(),
    };
    let provider = TurnstileCaptchaProvider::new(cfg);
    assert!(
        provider.verify("some-token", ip(1)),
        "verify() must fail-open (return true) when the siteverify URL is unreachable"
    );
}

#[test]
fn turnstile_widget_html_site_key_is_attribute_safe() {
    let cfg = TurnstileConfig {
        site_key: "safe-key-0x4AAAAAAA".to_string(),
        secret_key: "sec".to_string(),
        verify_url: "http://127.0.0.1:1/siteverify".to_string(),
    };
    let provider = TurnstileCaptchaProvider::new(cfg);
    let html = provider.widget_html();
    assert!(
        html.contains("safe-key-0x4AAAAAAA"),
        "site key must appear in widget HTML"
    );
}

#[test]
fn turnstile_widget_html_site_key_special_chars_escaped() {
    let cfg = TurnstileConfig {
        site_key: r#"key"<script>alert(1)</script>&"#.to_string(),
        secret_key: "sec".to_string(),
        verify_url: "http://127.0.0.1:1/siteverify".to_string(),
    };
    let provider = TurnstileCaptchaProvider::new(cfg);
    let html = provider.widget_html();
    assert!(
        !html.contains("<script>"),
        "raw <script> tag must be escaped (WEB-005)"
    );
    assert!(html.contains("&lt;"), "< must be escaped to &lt; (WEB-005)");
    assert!(
        html.contains("&amp;"),
        "& must be escaped to &amp; (WEB-005)"
    );
    assert!(
        html.contains("&quot;"),
        "\" must be escaped to &quot; (WEB-005)"
    );
}

#[test]
fn turnstile_empty_secret_key_accepted_at_construction() {
    let cfg = TurnstileConfig {
        site_key: "sk".to_string(),
        secret_key: String::new(),
        verify_url: "http://127.0.0.1:1/siteverify".to_string(),
    };
    let provider = TurnstileCaptchaProvider::new(cfg);
    assert!(
        provider.widget_html().contains("sk"),
        "site key must appear in widget HTML"
    );
}

async fn fail_logins(rig: &Rig, email: &str, n: usize) {
    for i in 0..n {
        let (status, _) = rig.ui_login(email, &wrong_password(), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "failed login {i}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a16_challenged_caller_is_told_to_solve_a_challenge() {
    let rig = Rig::new(&a16(2, false), true).await;
    let user = rig.create_user();

    let (_, _, page) = rig.ui_login_page().await;
    assert!(!page.contains(WIDGET), "no widget before any failure");

    fail_logins(&rig, &user, 2).await;

    let (status, _, body) = rig.magic_link(&user, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["error_code"], "HEARTH_ABUSE_CHALLENGE_REQUIRED");

    let (status, _, page) = rig.ui_login_page().await;
    assert_eq!(status, StatusCode::OK);
    let slot = page
        .find("<!-- captcha-widget-slot -->")
        .expect("the login form carries the widget slot");
    let widget = page
        .find(WIDGET)
        .expect("the login page shows the widget to a challenged caller");
    assert!(slot < widget, "the widget sits at the slot");

    let events = rig.abuse_events();
    assert!(
        events
            .iter()
            .any(|m| m["guard"] == "a16" && m["surface"] == "api"),
        "the API challenge is audited: {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a16_hot_ip_login_attempt_is_shown_the_widget() {
    let rig = Rig::new(&a16(2, false), true).await;
    let user = rig.create_user();
    fail_logins(&rig, &user, 2).await;

    let (status, page) = rig.ui_login(&user, &abuse_rig::password(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        page.contains(WIDGET),
        "the challenged attempt shows the widget"
    );
    let events = rig.abuse_events();
    assert!(
        events
            .iter()
            .any(|m| m["guard"] == "a16" && m["surface"] == "ui" && m["username"] == user.as_str()),
        "the UI challenge is audited with the username: {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a16_solved_captcha_lets_the_login_continue() {
    let rig = Rig::new(&a16(1, false), true).await;
    let user = rig.create_user();
    fail_logins(&rig, &user, 1).await;

    let (status, page) = rig
        .ui_login(&user, &abuse_rig::password(), Some(SOLVED))
        .await;
    assert_ne!(
        status,
        StatusCode::UNAUTHORIZED,
        "a solved CAPTCHA and the right password must sign in: {page}"
    );
    assert!(!page.contains(WIDGET));

    let (_, _, page) = rig.ui_login_page().await;
    assert!(!page.contains(WIDGET), "the challenge state is cleared");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a16_a_sign_in_to_an_own_account_does_not_set_the_count_back() {
    let rig = Rig::new(&a16(2, false), true).await;
    let (own, other) = (rig.create_user(), rig.create_user());
    fail_logins(&rig, &other, 1).await;
    let (status, page) = rig.ui_login(&own, &abuse_rig::password(), None).await;
    assert_ne!(status, StatusCode::UNAUTHORIZED, "{page}");
    fail_logins(&rig, &other, 1).await;

    let (_, _, page) = rig.ui_login_page().await;
    assert!(page.contains(WIDGET), "two failures reach the threshold");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a16_solved_captcha_lets_the_json_sign_in_continue() {
    let rig = Rig::new(&a16(1, false), true).await;
    let user = rig.create_user();
    fail_logins(&rig, &user, 1).await;

    let (status, _, body) = rig.magic_link(&user, Some(SOLVED)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "body: {body}");
    let (status, _, _) = rig.magic_link(&user, None).await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "the solved CAPTCHA cleared the challenge state"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a16_wrong_captcha_token_counts_as_a_failure() {
    let rig = Rig::new(&a16(1, true), true).await;
    let (status, _, _) = rig.magic_link("first@example.com", None).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, _, page) = rig.ui_login_page().await;
    assert!(
        !page.contains(WIDGET),
        "a magic-link request is not a failure"
    );

    let (status, _, body) = rig
        .magic_link("second@example.com", Some("not-the-token"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["error_code"], "HEARTH_ABUSE_CHALLENGE_REQUIRED");

    let (_, _, page) = rig.ui_login_page().await;
    assert!(
        page.contains(WIDGET),
        "the rejected token must count as the failure that crosses the threshold"
    );

    let (status, page) = rig
        .ui_login(
            "third@example.com",
            &wrong_password(),
            Some("not-the-token"),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        page.contains(WIDGET),
        "a rejected token is challenged again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a16_failed_passkey_sign_ins_count() {
    let rig = Rig::new(&a16(2, false), true).await;
    for i in 0..2 {
        let (status, _, body) = rig.api_passkey_complete(None).await;
        assert!(
            status.is_client_error() && status != StatusCode::FORBIDDEN,
            "failed assertion {i} is a plain failure: {status} {body}"
        );
    }

    let (status, _, body) = rig.api_passkey_complete(None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["error_code"], "HEARTH_ABUSE_CHALLENGE_REQUIRED");

    let (status, _, body) = rig.ui_passkey_complete().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert!(
        body.contains("HEARTH_ABUSE_CHALLENGE_REQUIRED"),
        "body: {body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a16_a_challenged_request_for_a_mail_link_needs_the_captcha() {
    let rig = Rig::new(&a16(1, false), true).await;
    let user = rig.create_user();
    fail_logins(&rig, &user, 1).await;

    let page = format!("/ui/realms/{}/login/magic-link", rig.realm_name);
    let mut browser = Browser::new(rig.web.clone());
    let mut fields = vec![("email".to_string(), user.clone())];
    let refused = browser.post_form(&page, &fields).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(body_text(refused).await.contains(WIDGET));

    fields.push(("captcha_token".to_string(), SOLVED.to_string()));
    let taken = browser.post_form(&page, &fields).await;
    assert_eq!(taken.status(), StatusCode::OK);
    assert!(body_text(taken).await.contains("a link is on its way"));
}
