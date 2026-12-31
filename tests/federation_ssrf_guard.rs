use hearth::core::Timestamp;
use hearth::identity::federation::{
    FedHttpRequest, FederationHttpTransport, UreqFederationTransport,
};
use hearth::webhook::{off_thread, OutboundPolicy, WebhookError};

fn get(url: &str) -> FedHttpRequest {
    FedHttpRequest {
        method: "GET",
        url: url.to_string(),
        headers: vec![],
        body: vec![],
        content_type: None,
    }
}

fn assert_refused(url: &str, request: &FedHttpRequest) {
    let err = UreqFederationTransport::to_providers()
        .send(request)
        .expect_err("the SSRF guard must refuse this upstream");
    let msg = err.to_string();
    assert!(
        msg.contains("SSRF guard"),
        "expected the SSRF guard to refuse {url}, got: {msg}"
    );
}

#[test]
fn federation_fetch_refuses_a_loopback_upstream() {
    let url = "https://127.0.0.1:1/jwks";
    assert_refused(url, &get(url));
}

#[test]
fn federation_fetch_refuses_link_local_and_private_upstreams() {
    for url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/token",
        "https://192.168.1.1/userinfo",
    ] {
        assert_refused(url, &get(url));
    }
}

#[test]
fn federation_token_post_refuses_a_link_local_upstream() {
    let url = "https://169.254.169.254/token";
    assert_refused(
        url,
        &FedHttpRequest {
            method: "POST",
            url: url.to_string(),
            headers: vec![],
            body: b"grant_type=authorization_code".to_vec(),
            content_type: Some("application/x-www-form-urlencoded".to_string()),
        },
    );
}

#[test]
fn federation_fetch_refuses_a_non_https_upstream() {
    let url = "http://idp.example/jwks";
    assert_refused(url, &get(url));
}

#[tokio::test]
async fn a_network_named_for_login_providers_stays_closed_to_webhooks() {
    OutboundPolicy::new(&["10.0.0.0/8".to_string()], None)
        .expect("a private network")
        .install();
    let url = "https://10.0.0.1/hook";
    OutboundPolicy::of_login_providers()
        .check_url(url)
        .expect("open to login providers");

    let refused = off_thread::check_url(url.to_string()).await;
    assert!(
        matches!(refused, Err(WebhookError::BlockedDestination { .. })),
        "{refused:?}"
    );
    let now = Timestamp::from_micros(1);
    let (sent, said) = off_thread::send_test_ping(url.to_string(), None, now).await;
    assert!(!sent && said.starts_with("Blocked: "), "{said}");
}
