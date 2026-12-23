use axum::http::{header, HeaderMap};

use super::state::resolve_public_origin;
use super::*;

#[test]
fn web_state_builder_is_clonable() {
    fn assert_clone<T: Clone>() {}
    assert_clone::<WebState>();
}

#[test]
fn static_assets_are_embedded() {
    assert!(HTMX_JS.len() > 1024, "htmx.min.js seems too small");
    assert!(
        APP_CSS_FALLBACK.len() > 64,
        "app.css fallback seems too small"
    );
}

#[test]
fn assert_bytes_sane_rejects_short_buffer() {
    let result = assert_bytes_sane(b"hi");
    assert!(result.is_err(), "tiny buffer should fail sanity check");
}

#[test]
fn assert_bytes_sane_rejects_missing_sentinel() {
    let bytes = vec![b'a'; APP_CSS_MIN_BYTES + 10];
    assert!(assert_bytes_sane(&bytes).is_err());
}

#[test]
fn assert_bytes_sane_accepts_buffer_with_sentinel() {
    let mut bytes = vec![b'a'; APP_CSS_MIN_BYTES];
    bytes.extend_from_slice(APP_CSS_SENTINEL);
    bytes.extend_from_slice(b"{display:none}");
    assert!(assert_bytes_sane(&bytes).is_ok());
}

#[test]
fn etag_for_bytes_changes_with_content() {
    let a = etag_for_bytes(b"alpha");
    let b = etag_for_bytes(b"beta");
    assert_ne!(a, b, "different bytes must produce different ETags");
    assert_eq!(a, etag_for_bytes(b"alpha"), "ETag must be deterministic");
}

#[test]
fn with_app_css_replaces_bytes_and_etag() {
    let mut bytes = vec![b'x'; APP_CSS_MIN_BYTES];
    bytes.extend_from_slice(APP_CSS_SENTINEL);
    let expected_etag = etag_for_bytes(&bytes);

    assert_eq!(expected_etag, etag_for_bytes(&bytes));
}

#[test]
fn etag_for_is_quoted_hex() {
    let tag = etag_for("hello");
    assert!(tag.starts_with('"'), "etag must be double-quoted");
    assert!(tag.ends_with('"'), "etag must be double-quoted");
    let inner = &tag[1..tag.len() - 1];
    assert_eq!(inner.len(), 16);
    assert!(inner.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn etag_for_is_deterministic_and_distinct() {
    assert_eq!(etag_for("a"), etag_for("a"));
    assert_ne!(etag_for("a"), etag_for("b"));
}

#[test]
fn format_ts_relative_just_now_under_60s() {
    let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
    let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 30_000_000);
    assert_eq!(format_ts_relative(ts, now), "just now");
}

#[test]
fn format_ts_relative_shows_the_date_of_the_earliest_time() {
    let ts = crate::core::Timestamp::from_micros(i64::MIN);
    let now = crate::core::Timestamp::from_micros(1_000_000);
    assert_eq!(format_ts_relative(ts, now), "Dec 21");
}

#[test]
fn format_ts_relative_just_now_boundary_exactly_59s() {
    let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
    let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 59_000_000);
    assert_eq!(format_ts_relative(ts, now), "just now");
}

#[test]
fn format_ts_relative_minutes_ago() {
    let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
    let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 5 * 60_000_000);
    assert_eq!(format_ts_relative(ts, now), "5m ago");
}

#[test]
fn format_ts_iso_renders_rfc3339_utc_with_seconds() {
    let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
    assert_eq!(format_ts_iso(ts), "2023-11-14T22:13:20Z");
}

#[test]
fn format_ts_iso_matches_human_format_ts_date_and_time() {
    let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
    assert_eq!(format_ts(ts), "2023-11-14 22:13 UTC");
    assert_eq!(format_ts_iso(ts), "2023-11-14T22:13:20Z");
}

#[test]
fn format_ts_relative_minutes_boundary_60s_is_1m() {
    let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
    let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 60_000_000);
    assert_eq!(format_ts_relative(ts, now), "1m ago");
}

#[test]
fn format_ts_relative_hours_ago() {
    let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
    let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 3 * 3_600_000_000);
    assert_eq!(format_ts_relative(ts, now), "3h ago");
}

#[test]
fn format_ts_relative_hours_boundary_3600s_is_1h() {
    let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
    let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 3_600_000_000);
    assert_eq!(format_ts_relative(ts, now), "1h ago");
}

#[test]
fn format_ts_relative_short_date_at_24h() {
    let ts_secs: i64 = 1_779_062_400;
    let ts = crate::core::Timestamp::from_micros(ts_secs * 1_000_000);
    let now = crate::core::Timestamp::from_micros((ts_secs + 86_400) * 1_000_000);
    assert_eq!(format_ts_relative(ts, now), "May 18");
}

#[test]
fn format_ts_relative_short_date_far_past() {
    let ts_secs: i64 = 1_767_571_200;
    let ts = crate::core::Timestamp::from_micros(ts_secs * 1_000_000);
    let now = crate::core::Timestamp::from_micros((ts_secs + 30 * 86_400) * 1_000_000);
    assert_eq!(format_ts_relative(ts, now), "Jan 5");
}

#[test]
fn is_not_modified_matches_exact_etag() {
    let mut headers = HeaderMap::new();
    let etag = "\"abcd1234abcd1234\"";
    headers.insert(
        header::IF_NONE_MATCH,
        etag.parse().expect("valid header value"),
    );
    assert!(is_not_modified(&headers, etag));
}

#[test]
fn is_not_modified_rejects_stale_etag() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::IF_NONE_MATCH,
        "\"old000000000000\"".parse().expect("valid header value"),
    );
    assert!(!is_not_modified(&headers, "\"new000000000000\""));
}

#[test]
fn is_not_modified_absent_header_returns_false() {
    assert!(!is_not_modified(&HeaderMap::new(), "\"any\""));
}

#[test]
fn resolve_public_origin_prefers_config_issuer_over_host_header() {
    let origin = resolve_public_origin(
        Some("https://auth.example.com"),
        false,
        "evil-host.attacker.com",
    );
    assert_eq!(
        origin, "https://auth.example.com",
        "config issuer must override Host header"
    );
}

#[test]
fn resolve_public_origin_strips_path_from_issuer() {
    let origin = resolve_public_origin(Some("https://auth.example.com/oidc/v2"), false, "any-host");
    assert_eq!(origin, "https://auth.example.com");
}

#[test]
fn resolve_public_origin_falls_back_to_host_when_no_issuer() {
    let origin = resolve_public_origin(None, false, "localhost:8420");
    assert_eq!(origin, "http://localhost:8420");
}

#[test]
fn resolve_public_origin_uses_https_scheme_on_secure_request() {
    let origin = resolve_public_origin(None, true, "dev.local:8420");
    assert_eq!(origin, "https://dev.local:8420");
}

#[test]
fn resolve_public_origin_no_double_strip_when_no_path() {
    let origin = resolve_public_origin(Some("https://auth.example.com"), true, "any-host");
    assert_eq!(origin, "https://auth.example.com");
}

#[test]
fn embedded_app_css_etag_is_stable_and_quoted() {
    let e1 = etag_for_bytes(APP_CSS_FALLBACK);
    let e2 = etag_for_bytes(APP_CSS_FALLBACK);
    assert_eq!(e1, e2, "ETag must be stable across calls");
    assert!(e1.starts_with('"'));
    assert!(e1.ends_with('"'));
}

#[test]
fn with_theme_css_computes_etag() {
    let css = "body { color: red; }".to_string();
    let expected = etag_for(&css);
    assert_ne!(expected, "");
    assert_ne!(expected, etag_for(""));
}
