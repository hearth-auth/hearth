use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::abuse::challenge::{CaptchaProvider, NoopCaptchaProvider};

fn ip(b: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, b))
}

fn unreachable_config() -> TurnstileConfig {
    TurnstileConfig {
        site_key: "0xSITEKEY".to_string(),
        secret_key: "0xSECRET".to_string(),
        verify_url: "http://127.0.0.1:1/siteverify".to_string(),
    }
}

#[test]
fn noop_widget_empty() {
    assert_eq!(NoopCaptchaProvider.widget_html(), "");
}

#[test]
fn noop_verify_always_true() {
    assert!(NoopCaptchaProvider.verify("", ip(1)));
    assert!(NoopCaptchaProvider.verify("token", ip(1)));
}

#[test]
fn widget_contains_site_key() {
    let p = TurnstileCaptchaProvider::new(unreachable_config());
    assert!(p.widget_html().contains("0xSITEKEY"));
}

#[test]
fn widget_does_not_contain_secret_key() {
    let p = TurnstileCaptchaProvider::new(unreachable_config());
    assert!(!p.widget_html().contains("0xSECRET"));
}

#[test]
fn widget_contains_turnstile_cdn() {
    let p = TurnstileCaptchaProvider::new(unreachable_config());
    assert!(p
        .widget_html()
        .contains("challenges.cloudflare.com/turnstile"));
}

#[test]
fn widget_contains_response_field_name() {
    let p = TurnstileCaptchaProvider::new(unreachable_config());
    assert!(p.widget_html().contains("captcha_token"));
}

#[test]
fn verify_empty_token_fails_closed() {
    let p = TurnstileCaptchaProvider::new(unreachable_config());
    assert!(
        !p.verify("", ip(1)),
        "empty token must be rejected (fail-closed)"
    );
}

#[test]
fn verify_transport_error_fails_open() {
    let p = TurnstileCaptchaProvider::new(unreachable_config());
    assert!(
        p.verify("valid-looking-token", ip(1)),
        "transport failure must fail-open"
    );
}

#[test]
fn debug_does_not_expose_secret_key() {
    let p = TurnstileCaptchaProvider::new(unreachable_config());
    let debug_str = format!("{p:?}");
    assert!(
        !debug_str.contains("0xSECRET"),
        "Debug impl must not expose the secret key"
    );
}
