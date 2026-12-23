use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};

use axum::extract::ConnectInfo;
use axum::http::HeaderMap;

use crate::core::TrustedProxies;

pub(crate) use crate::core::rate_limit_key;
use crate::identity::SessionContext;

pub const FALLBACK_PEER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

pub struct PeerAddr(pub SocketAddr);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for PeerAddr {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Infallible> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(FALLBACK_PEER, |ci| ci.0);
        Ok(PeerAddr(peer))
    }
}

pub fn extract_client_ip(
    headers: &HeaderMap,
    peer: SocketAddr,
    trusted_proxies: &TrustedProxies,
) -> String {
    readable_client_ip(headers, peer, trusted_proxies)
        .unwrap_or_else(|| peer.ip().to_canonical().to_string())
}

#[must_use]
pub fn readable_client_ip(
    headers: &HeaderMap,
    peer: SocketAddr,
    trusted_proxies: &TrustedProxies,
) -> Option<String> {
    if !trusted_proxies.contains(peer.ip()) {
        return Some(peer.ip().to_canonical().to_string());
    }

    let mut xff = String::new();
    for value in headers.get_all("x-forwarded-for") {
        let part = value.to_str().ok()?;
        if !xff.is_empty() {
            xff.push(',');
        }
        xff.push_str(part);
    }

    for ip_str in xff.rsplit(',').map(str::trim).filter(|s| !s.is_empty()) {
        let ip = parse_forwarded_hop(ip_str)?;
        if !trusted_proxies.contains(ip) {
            return Some(ip.to_canonical().to_string());
        }
    }

    None
}

fn parse_forwarded_hop(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim();
    if hop.is_empty() {
        return None;
    }

    if let Some(rest) = hop.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        return inner.parse::<IpAddr>().ok();
    }

    if let Ok(ip) = hop.parse::<IpAddr>() {
        return Some(ip);
    }

    let (host, port) = hop.rsplit_once(':')?;
    if host.contains(':') || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    host.parse::<std::net::Ipv4Addr>().ok().map(IpAddr::V4)
}

pub fn parse_device_label(ua: Option<&str>) -> Option<String> {
    let ua_str = ua?;
    if ua_str.is_empty() {
        return None;
    }

    let parser = woothee::parser::Parser::new();
    let result = parser.parse(ua_str)?;

    let browser = if result.name == "UNKNOWN" {
        return None;
    } else {
        result.name
    };

    let os = if result.os == "UNKNOWN" {
        "Unknown OS"
    } else {
        result.os
    };

    Some(format!("{browser}, {os}"))
}

pub fn build_session_context(
    headers: &HeaderMap,
    peer: SocketAddr,
    trusted_proxies: &TrustedProxies,
) -> SessionContext {
    let ip_address = readable_client_ip(headers, peer, trusted_proxies);

    let ua_raw = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let device_label = parse_device_label(ua_raw.as_deref());

    SessionContext {
        limit_address: Some(extract_client_ip(headers, peer, trusted_proxies)),
        ip_address,
        user_agent_raw: ua_raw,
        device_label,
        mfa_proof: crate::identity::MfaProof::None,
        sign_in: crate::identity::SignInMethod::Unknown,
        replaces: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::FromRequestParts;
    use axum::http::HeaderValue;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn proxies(entries: &[&str]) -> TrustedProxies {
        TrustedProxies::parse(entries).expect("valid trusted_proxies")
    }

    fn peer_addr() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 100), 12345))
    }

    fn peer_a() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 1024))
    }

    fn peer_b() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 2), 2048))
    }

    #[tokio::test]
    async fn peer_addr_reads_connect_info_when_present() {
        let mut parts = axum::http::Request::new(()).into_parts().0;
        parts.extensions.insert(ConnectInfo::<SocketAddr>(peer_a()));
        let PeerAddr(got) = PeerAddr::from_request_parts(&mut parts, &())
            .await
            .expect("infallible");
        assert_eq!(got, peer_a(), "extractor must return the real socket peer");
    }

    #[tokio::test]
    async fn peer_addr_falls_back_when_connect_info_absent() {
        let mut parts = axum::http::Request::new(()).into_parts().0;
        let PeerAddr(got) = PeerAddr::from_request_parts(&mut parts, &())
            .await
            .expect("infallible");
        assert_eq!(
            got, FALLBACK_PEER,
            "extractor must fall back to FALLBACK_PEER in test environments"
        );
    }

    #[tokio::test]
    async fn two_distinct_peers_produce_distinct_rate_limit_keys() {
        let headers = HeaderMap::new();
        let ip_a = extract_client_ip(&headers, peer_a(), &TrustedProxies::default());
        let ip_b = extract_client_ip(&headers, peer_b(), &TrustedProxies::default());
        assert_ne!(
            ip_a, ip_b,
            "distinct peers must produce distinct rate-limit keys"
        );
        assert_eq!(ip_a, "203.0.113.1");
        assert_eq!(ip_b, "203.0.113.2");
    }

    #[test]
    fn no_trusted_proxies_returns_peer_ip() {
        let headers = HeaderMap::new();
        let result = extract_client_ip(&headers, peer_addr(), &TrustedProxies::default());
        assert_eq!(result, "192.168.1.100");
    }

    #[test]
    fn xff_ignored_when_no_trusted_proxies() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 172.16.0.1"),
        );
        let result = extract_client_ip(&headers, peer_addr(), &TrustedProxies::default());
        assert_eq!(result, "192.168.1.100");
    }

    #[test]
    fn xff_right_to_left_with_trusted_proxy() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.50, 10.0.0.1"),
        );
        let trusted = proxies(&["10.0.0.1"]);
        let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 4433));
        let result = extract_client_ip(&headers, peer, &trusted);
        assert_eq!(result, "203.0.113.50");
    }

    #[test]
    fn all_trusted_fallback_to_peer() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 10.0.0.2"),
        );
        let trusted = proxies(&["10.0.0.1", "10.0.0.2"]);
        let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 4433));
        let result = extract_client_ip(&headers, peer, &trusted);
        assert_eq!(result, "10.0.0.2");
    }

    fn trusted_peer() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 4433))
    }

    #[test]
    fn xff_from_untrusted_peer_is_ignored() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.50"));
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, peer_addr(), &trusted);
        assert_eq!(
            result, "192.168.1.100",
            "XFF from an untrusted peer must be ignored (per-request IP spoofing)"
        );
    }

    #[test]
    fn xff_from_trusted_peer_is_honored() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.50"));
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(result, "203.0.113.50");
    }

    #[test]
    fn walk_returns_first_untrusted_hop_not_leftmost() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 203.0.113.50, 10.0.0.2"),
        );
        let trusted = proxies(&["10.0.0.1", "10.0.0.2"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(result, "203.0.113.50");
    }

    #[test]
    fn multiple_xff_field_lines_are_all_parsed() {
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("6.6.6.6"));
        headers.append("x-forwarded-for", HeaderValue::from_static("203.0.113.50"));
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(
            result, "203.0.113.50",
            "the proxy-appended field line (rightmost non-trusted) must win over a \
             client-supplied earlier line"
        );
    }

    #[test]
    fn unparseable_hop_stops_walk_fail_closed() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, not-an-ip, 10.0.0.2"),
        );
        let trusted = proxies(&["10.0.0.1", "10.0.0.2"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(
            result, "10.0.0.1",
            "unparseable hop must fail closed to the peer, not trust 6.6.6.6"
        );
    }

    #[test]
    fn v4_mapped_v6_peer_matches_v4_trusted_entry() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.50"));
        let trusted = proxies(&["10.0.0.1"]);
        let peer: SocketAddr = "[::ffff:10.0.0.1]:4433".parse().expect("valid addr");
        let result = extract_client_ip(&headers, peer, &trusted);
        assert_eq!(result, "203.0.113.50");
    }

    #[test]
    fn v4_mapped_xff_entry_is_canonicalized() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("::ffff:203.0.113.50"),
        );
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(result, "203.0.113.50");
    }

    #[test]
    fn chrome_macos_ua() {
        let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        let label = parse_device_label(Some(ua));
        assert!(label.is_some());
        let label = label.expect("should parse");
        assert!(label.contains("Chrome"), "expected Chrome in '{label}'");
        assert!(
            label.contains("Mac") || label.contains("OS X"),
            "expected Mac in '{label}'"
        );
    }

    #[test]
    fn firefox_windows_ua() {
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0";
        let label = parse_device_label(Some(ua));
        assert!(label.is_some());
        let label = label.expect("should parse");
        assert!(label.contains("Firefox"), "expected Firefox in '{label}'");
        assert!(label.contains("Windows"), "expected Windows in '{label}'");
    }

    #[test]
    fn empty_ua_returns_none() {
        assert_eq!(parse_device_label(Some("")), None);
    }

    #[test]
    fn none_ua_returns_none() {
        assert_eq!(parse_device_label(None), None);
    }

    #[test]
    fn garbage_ua_returns_none() {
        assert_eq!(parse_device_label(Some("not-a-real-user-agent")), None);
    }

    #[test]
    fn xff_ipv4_hop_with_port_yields_the_client_ip() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.50:44321"),
        );
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(
            result, "203.0.113.50",
            "an `ip:port` hop must resolve to the client IP, not collapse to the proxy"
        );
    }

    #[test]
    fn xff_bracketed_ipv6_hop_with_port_yields_the_client_ip() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("[2001:db8::1]:443"),
        );
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(result, "2001:db8::1");
    }

    #[test]
    fn xff_bracketed_ipv6_hop_without_port_yields_the_client_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("[2001:db8::2]"));
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(result, "2001:db8::2");
    }

    #[test]
    fn trusted_hop_written_with_a_port_is_still_recognised_as_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.50, 10.0.0.2:8080"),
        );
        let trusted = proxies(&["10.0.0.1", "10.0.0.2"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(
            result, "203.0.113.50",
            "a trusted hop spelled `ip:port` must still be recognised as trusted"
        );
    }

    #[test]
    fn xff_v4_mapped_v6_hop_with_port_canonicalises() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("[::ffff:203.0.113.9]:1234"),
        );
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(
            result, "203.0.113.9",
            "a v4-mapped hop must canonicalise so one client cannot hold two buckets"
        );
    }

    #[test]
    fn xff_hop_with_non_numeric_port_still_fails_closed() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.50:notaport"),
        );
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(result, "10.0.0.1", "a malformed hop must fail closed");
    }

    #[test]
    fn xff_unclosed_bracket_hop_still_fails_closed() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("[2001:db8::1"));
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(result, "10.0.0.1", "an unclosed bracket must fail closed");
    }

    #[test]
    fn xff_obfuscated_hop_still_fails_closed() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.50, unknown"),
        );
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(
            result, "10.0.0.1",
            "an obfuscated hop is unverifiable — everything left of it must be discarded"
        );
    }

    #[test]
    fn xff_bare_ipv6_hop_without_brackets_is_unchanged() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("2001:db8::7"));
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, trusted_peer(), &trusted);
        assert_eq!(result, "2001:db8::7");
    }

    #[test]
    fn xff_port_form_from_an_untrusted_peer_is_still_ignored() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.50:44321"),
        );
        let trusted = proxies(&["10.0.0.1"]);
        let result = extract_client_ip(&headers, peer_addr(), &trusted);
        assert_eq!(
            result, "192.168.1.100",
            "XFF from an untrusted peer must be ignored regardless of hop syntax"
        );
    }

    fn v4_peer(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), 443))
    }

    #[test]
    fn a_peer_inside_a_trusted_cidr_has_its_xff_honoured() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.50"));
        let trusted = proxies(&["10.42.0.0/16"]);
        assert_eq!(
            extract_client_ip(&headers, v4_peer(10, 42, 7, 19), &trusted),
            "203.0.113.50",
            "a peer inside the trusted range is a proxy; its XFF names the client"
        );
    }

    #[test]
    fn a_peer_outside_a_trusted_cidr_has_its_xff_ignored() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.50"));
        let trusted = proxies(&["10.42.0.0/16"]);
        assert_eq!(
            extract_client_ip(&headers, v4_peer(10, 43, 0, 1), &trusted),
            "10.43.0.1",
            "one address past the range is not a proxy; its XFF is attacker-controlled"
        );
    }

    #[test]
    fn the_walk_skips_cidr_trusted_hops_and_stops_at_the_first_untrusted_one() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 198.51.100.7, 10.42.3.4, 10.42.9.9"),
        );
        let trusted = proxies(&["10.42.0.0/16"]);
        assert_eq!(
            extract_client_ip(&headers, v4_peer(10, 42, 0, 5), &trusted),
            "198.51.100.7",
            "hops inside the range are skipped; the first hop outside it is the client, \
             and nothing to its left is believed"
        );
    }

    #[test]
    fn a_hop_just_outside_the_cidr_ends_the_walk() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.50, 10.43.0.1, 10.42.3.4"),
        );
        let trusted = proxies(&["10.42.0.0/16"]);
        assert_eq!(
            extract_client_ip(&headers, v4_peer(10, 42, 0, 5), &trusted),
            "10.43.0.1"
        );
    }

    #[test]
    fn an_ipv6_cidr_is_honoured_for_peer_and_hops() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("2001:db8:ffff::1, [2001:db8:42::9]:443"),
        );
        let trusted = proxies(&["2001:db8:42::/48"]);
        let peer: SocketAddr = "[2001:db8:42::1]:443".parse().expect("peer");
        assert_eq!(
            extract_client_ip(&headers, peer, &trusted),
            "2001:db8:ffff::1"
        );
        let outside: SocketAddr = "[2001:db8:43::1]:443".parse().expect("peer");
        assert_eq!(
            extract_client_ip(&headers, outside, &trusted),
            "2001:db8:43::1",
            "a v6 peer outside the /48 is not a proxy"
        );
    }

    #[test]
    fn a_v4_mapped_peer_inside_a_trusted_cidr_is_a_proxy() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.50"));
        let trusted = proxies(&["10.42.0.0/16"]);
        let peer: SocketAddr = "[::ffff:10.42.1.1]:443".parse().expect("peer");
        assert_eq!(extract_client_ip(&headers, peer, &trusted), "203.0.113.50");
    }
}
