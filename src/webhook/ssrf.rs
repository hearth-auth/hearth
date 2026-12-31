use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::OnceLock;

use ureq::config::Config as UreqConfig;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

use crate::core::IpRange;

use super::error::WebhookError;
use super::outbound_policy::OutboundPolicy;

const BLOCKED_CIDR_STRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "198.18.0.0/15",
    "192.88.99.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "::/96",
    "::ffff:0:0:0/96",
    "64:ff9b:1::/48",
    "2001::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];

fn blocked_cidrs() -> &'static [IpRange] {
    static CIDRS: OnceLock<Vec<IpRange>> = OnceLock::new();
    CIDRS.get_or_init(|| {
        BLOCKED_CIDR_STRS
            .iter()
            .map(|s| s.parse::<IpRange>().expect("built-in CIDR is valid"))
            .collect()
    })
}

const NEVER_NAMED: &[&str] = &["100.100.100.200/32", "fd00:ec2::/32", "fd20:ce::254/128"];

pub(super) fn is_named(ip: IpAddr, networks: &[IpRange]) -> bool {
    let ip = effective(ip);
    let metadata_service = NEVER_NAMED
        .iter()
        .filter_map(|address| address.parse::<IpRange>().ok())
        .any(|address| address.contains(ip));
    !metadata_service && networks.iter().any(|network| network.contains(ip))
}

fn nat64_target(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let [0x64, 0xff9b, 0, 0, 0, 0, high, low] = ip.segments() else {
        return None;
    };
    Some(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)))
}

fn effective(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .or_else(|| nat64_target(v6))
            .map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

pub fn is_ssrf_blocked(ip: IpAddr) -> bool {
    let ip = effective(ip);
    blocked_cidrs().iter().any(|c| c.contains(ip))
}

fn refused_host() -> WebhookError {
    WebhookError::BlockedDestination {
        reason: "the host cannot be used: it could not be found, or its address is not public"
            .to_string(),
    }
}

fn check_host(host: &str, port: u16, policy: &OutboundPolicy) -> Result<(), WebhookError> {
    let addrs: Vec<SocketAddr> = match format!("{host}:{port}").to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(e) => {
            tracing::warn!(host, error = %e, "outgoing call refused: the host was not found");
            return Err(refused_host());
        }
    };
    if let Some(refused) = addrs.iter().find(|addr| !policy.allows(addr.ip())) {
        warn_refused(host, refused);
        return Err(refused_host());
    }
    if addrs.is_empty() {
        return Err(refused_host());
    }
    Ok(())
}

fn warn_refused(host: &str, addr: &SocketAddr) {
    tracing::warn!(
        host,
        address = %addr.ip(),
        "outgoing call refused: the address is private or reserved; only a login provider can be \
         at a private address, in a network named under `security.login_providers.allowed_networks`"
    );
}

pub(crate) const MAX_WEBHOOK_REDIRECTS: u32 = 0;

pub(super) fn check_url(url: &str, policy: &OutboundPolicy) -> Result<(), WebhookError> {
    if !url.starts_with("https://") {
        return Err(WebhookError::InvalidUrl {
            reason: "the address must start with https://".to_string(),
        });
    }

    let (host, port) = extract_host_port(url)?;
    check_host(&host, port, policy)
}

#[derive(Debug)]
struct SsrfResolver<R> {
    inner: R,
    policy: &'static OutboundPolicy,
}

impl<R: Resolver> Resolver for SsrfResolver<R> {
    fn resolve(
        &self,
        uri: &Uri,
        config: &UreqConfig,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let resolved = self.inner.resolve(uri, config, timeout)?;
        if let Some(refused) = resolved.iter().find(|addr| !self.policy.allows(addr.ip())) {
            warn_refused(uri.host().unwrap_or_default(), refused);
            return Err(ureq::Error::Other(Box::new(refused_host())));
        }
        Ok(resolved)
    }
}

pub(super) fn agent(config: UreqConfig, policy: &'static OutboundPolicy) -> ureq::Agent {
    let inner = DefaultResolver::default();
    super::outbound::agent_with_resolver(config, SsrfResolver { inner, policy })
}

fn extract_host_port(url: &str) -> Result<(String, u16), WebhookError> {
    let authority_and_path =
        url.strip_prefix("https://")
            .ok_or_else(|| WebhookError::InvalidUrl {
                reason: "expected https:// prefix".to_string(),
            })?;

    let authority = authority_and_path
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(authority_and_path);

    if authority.is_empty() {
        return Err(WebhookError::InvalidUrl {
            reason: "URL has no host".to_string(),
        });
    }

    let authority = if let Some(at) = authority.rfind('@') {
        &authority[at + 1..]
    } else {
        authority
    };

    if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| WebhookError::InvalidUrl {
                reason: "unclosed '[' in IPv6 literal".to_string(),
            })?;
        let host = authority[1..close].to_string();
        let port = if authority.len() > close + 1 && authority.as_bytes()[close + 1] == b':' {
            authority[close + 2..]
                .parse::<u16>()
                .map_err(|_| WebhookError::InvalidUrl {
                    reason: "invalid port in URL".to_string(),
                })?
        } else {
            443
        };
        return Ok((host, port));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| WebhookError::InvalidUrl {
                reason: "invalid port in URL".to_string(),
            })?;
        Ok((host.to_string(), port))
    } else {
        Ok((authority.to_string(), 443))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strict_url(url: &str) -> Result<(), WebhookError> {
        check_url(url, OutboundPolicy::public_only())
    }

    fn strict_host(host: &str, port: u16) -> Result<(), WebhookError> {
        check_host(host, port, OutboundPolicy::public_only())
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().expect("valid test IPv6"))
    }

    #[test]
    fn loopback_ipv4_is_blocked() {
        assert!(
            is_ssrf_blocked(v4(127, 0, 0, 1)),
            "127.0.0.1 must be blocked"
        );
    }

    #[test]
    fn loopback_ipv4_full_range_is_blocked() {
        assert!(is_ssrf_blocked(v4(127, 255, 255, 255)));
    }

    #[test]
    fn rfc1918_10_slash8_is_blocked() {
        assert!(is_ssrf_blocked(v4(10, 0, 0, 1)));
        assert!(is_ssrf_blocked(v4(10, 255, 255, 255)));
    }

    #[test]
    fn rfc1918_172_16_slash12_is_blocked() {
        assert!(is_ssrf_blocked(v4(172, 16, 0, 1)));
        assert!(is_ssrf_blocked(v4(172, 31, 255, 255)));
    }

    #[test]
    fn rfc1918_192_168_slash16_is_blocked() {
        assert!(is_ssrf_blocked(v4(192, 168, 0, 1)));
        assert!(is_ssrf_blocked(v4(192, 168, 255, 255)));
    }

    #[test]
    fn link_local_ipv4_is_blocked() {
        assert!(is_ssrf_blocked(v4(169, 254, 0, 1)));
        assert!(
            is_ssrf_blocked(v4(169, 254, 169, 254)),
            "cloud metadata IP must be blocked"
        );
    }

    #[test]
    fn metadata_ip_169_254_169_254_is_blocked() {
        assert!(
            is_ssrf_blocked(v4(169, 254, 169, 254)),
            "169.254.169.254 (AWS/GCP/Azure metadata) must be rejected"
        );
    }

    #[test]
    fn loopback_ipv6_is_blocked() {
        assert!(is_ssrf_blocked(v6("::1")));
    }

    #[test]
    fn ula_ipv6_is_blocked() {
        assert!(is_ssrf_blocked(v6("fc00::1")));
        assert!(is_ssrf_blocked(v6("fd00::1")));
    }

    #[test]
    fn link_local_ipv6_is_blocked() {
        assert!(is_ssrf_blocked(v6("fe80::1")));
    }

    #[test]
    fn multicast_and_addresses_that_carry_an_ipv4_address_are_blocked() {
        for ip in [
            "224.0.0.1",
            "239.255.255.250",
            "192.88.99.1",
            "ff02::1",
            "fec0::1",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a00:1",
            "2002:7f00:1::",
            "2001::7f00:1",
            "::ffff:0:7f00:1",
        ] {
            assert!(is_ssrf_blocked(ip.parse().expect("address")), "{ip}");
        }
        assert!(
            !is_ssrf_blocked(v6("64:ff9b::808:808")),
            "a public host through NAT64"
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_loopback_is_blocked() {
        let mapped: IpAddr = IpAddr::V6("::ffff:127.0.0.1".parse().expect("valid"));
        assert!(
            is_ssrf_blocked(mapped),
            "IPv4-mapped IPv6 loopback must be blocked"
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_private_is_blocked() {
        let mapped: IpAddr = IpAddr::V6("::ffff:192.168.1.1".parse().expect("valid"));
        assert!(is_ssrf_blocked(mapped));
    }

    #[test]
    fn public_ipv4_is_allowed() {
        assert!(
            !is_ssrf_blocked(v4(8, 8, 8, 8)),
            "8.8.8.8 must not be blocked"
        );
        assert!(!is_ssrf_blocked(v4(1, 1, 1, 1)));
        assert!(!is_ssrf_blocked(v4(93, 184, 216, 34)));
    }

    #[test]
    fn public_ipv6_is_allowed() {
        assert!(!is_ssrf_blocked(v6("2001:4860:4860::8888")));
    }

    #[test]
    fn extract_host_port_simple() {
        let (h, p) = extract_host_port("https://example.com/hook").expect("parse");
        assert_eq!(h, "example.com");
        assert_eq!(p, 443);
    }

    #[test]
    fn extract_host_port_with_explicit_port() {
        let (h, p) = extract_host_port("https://example.com:8443/hook").expect("parse");
        assert_eq!(h, "example.com");
        assert_eq!(p, 8443);
    }

    #[test]
    fn extract_host_port_ipv6_literal() {
        let (h, p) = extract_host_port("https://[::1]/hook").expect("parse");
        assert_eq!(h, "::1");
        assert_eq!(p, 443);
    }

    #[test]
    fn extract_host_port_ipv6_literal_with_port() {
        let (h, p) = extract_host_port("https://[::1]:9000/hook").expect("parse");
        assert_eq!(h, "::1");
        assert_eq!(p, 9000);
    }

    #[test]
    fn extract_host_port_no_path() {
        let (h, p) = extract_host_port("https://example.com").expect("parse");
        assert_eq!(h, "example.com");
        assert_eq!(p, 443);
    }

    #[test]
    fn extract_host_port_query_string() {
        let (h, p) = extract_host_port("https://example.com/hook?foo=bar").expect("parse");
        assert_eq!(h, "example.com");
        assert_eq!(p, 443);
    }

    #[test]
    fn http_scheme_rejected() {
        let err = strict_url("http://example.com/hook").expect_err("http:// must be rejected");
        assert!(
            matches!(err, WebhookError::InvalidUrl { .. }),
            "expected InvalidUrl, got {err}"
        );
    }

    #[test]
    fn ftp_scheme_rejected() {
        let err = strict_url("ftp://example.com/hook").expect_err("ftp:// must be rejected");
        assert!(matches!(err, WebhookError::InvalidUrl { .. }));
    }

    #[test]
    fn check_host_loopback_rejected() {
        let err = strict_host("127.0.0.1", 443).expect_err("loopback must be blocked");
        assert!(
            matches!(err, WebhookError::BlockedDestination { .. }),
            "{err}"
        );
    }

    #[test]
    fn check_host_private_10x_rejected() {
        let err = strict_host("10.0.0.1", 443).expect_err("10.x must be blocked");
        assert!(
            matches!(err, WebhookError::BlockedDestination { .. }),
            "{err}"
        );
    }

    #[test]
    fn check_host_metadata_ip_rejected() {
        let err =
            strict_host("169.254.169.254", 80).expect_err("cloud metadata IP must be blocked");
        assert!(
            matches!(err, WebhookError::BlockedDestination { .. }),
            "{err}"
        );
    }

    #[test]
    fn check_host_ipv6_loopback_rejected() {
        let err = strict_host("::1", 443).expect_err("IPv6 loopback must be blocked");
        assert!(
            matches!(err, WebhookError::BlockedDestination { .. }),
            "{err}"
        );
    }

    #[test]
    fn check_host_private_192_168_rejected() {
        let err = strict_host("192.168.1.1", 443).expect_err("192.168.x must be blocked");
        assert!(
            matches!(err, WebhookError::BlockedDestination { .. }),
            "{err}"
        );
    }

    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ureq::config::Config as UreqConfig;
    use ureq::http::Uri;
    use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
    use ureq::unversioned::transport::time::Duration as UreqDuration;
    use ureq::unversioned::transport::NextTimeout;
    use ureq::Timeout;

    fn sa(ip: IpAddr, port: u16) -> SocketAddr {
        SocketAddr::new(ip, port)
    }

    fn timeout() -> NextTimeout {
        NextTimeout {
            after: UreqDuration::NotHappening,
            reason: Timeout::Resolve,
            ..NextTimeout::default()
        }
    }

    fn test_uri() -> Uri {
        "https://webhook.example.com:443"
            .parse()
            .expect("valid test URI")
    }

    #[derive(Debug)]
    struct StubResolver {
        addrs: Vec<SocketAddr>,
    }

    impl Resolver for StubResolver {
        fn resolve(
            &self,
            _uri: &Uri,
            _config: &UreqConfig,
            _timeout: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, ureq::Error> {
            let mut out = self.empty();
            for a in &self.addrs {
                out.push(*a);
            }
            Ok(out)
        }
    }

    #[derive(Debug)]
    struct RebindingResolver {
        calls: AtomicUsize,
        public: SocketAddr,
        private: SocketAddr,
    }

    impl Resolver for RebindingResolver {
        fn resolve(
            &self,
            _uri: &Uri,
            _config: &UreqConfig,
            _timeout: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, ureq::Error> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            let mut out = self.empty();
            out.push(if n == 0 { self.public } else { self.private });
            Ok(out)
        }
    }

    fn resolve_through_guard(
        inner_addrs: Vec<SocketAddr>,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let resolver = SsrfResolver {
            inner: StubResolver { addrs: inner_addrs },
            policy: OutboundPolicy::public_only(),
        };
        let config = UreqConfig::builder().build();
        resolver.resolve(&test_uri(), &config, timeout())
    }

    #[test]
    fn ssrf_resolver_blocks_metadata_ip_at_connect_time() {
        let err = resolve_through_guard(vec![sa(v4(169, 254, 169, 254), 443)])
            .expect_err("metadata IP must be refused at connect-time resolution");
        assert!(
            err.to_string().contains("its address is not public"),
            "expected blocked-destination error, got: {err}"
        );
    }

    #[test]
    fn ssrf_resolver_blocks_rfc1918_at_connect_time() {
        let err = resolve_through_guard(vec![sa(v4(10, 0, 0, 5), 443)])
            .expect_err("RFC 1918 IP must be refused");
        assert!(
            err.to_string().contains("its address is not public"),
            "{err}"
        );
    }

    #[test]
    fn ssrf_resolver_allows_public_ip() {
        let ok = resolve_through_guard(vec![sa(v4(93, 184, 216, 34), 443)])
            .expect("public IP must pass the connect-time guard");
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].ip(), v4(93, 184, 216, 34));
    }

    #[test]
    fn ssrf_resolver_fails_closed_on_mixed_addresses() {
        let err = resolve_through_guard(vec![
            sa(v4(93, 184, 216, 34), 443),
            sa(v4(10, 0, 0, 5), 443),
        ])
        .expect_err("a set containing any private addr must be refused");
        assert!(
            err.to_string().contains("its address is not public"),
            "{err}"
        );
    }

    #[test]
    fn dns_rebind_between_guard_and_connect_is_refused() {
        let guard = SsrfResolver {
            inner: RebindingResolver {
                calls: AtomicUsize::new(0),
                public: sa(v4(93, 184, 216, 34), 443),
                private: sa(v4(169, 254, 169, 254), 443),
            },
            policy: OutboundPolicy::public_only(),
        };
        let config = UreqConfig::builder().build();

        let first = guard
            .resolve(&test_uri(), &config, timeout())
            .expect("guard lookup sees the public IP");
        assert_eq!(first[0].ip(), v4(93, 184, 216, 34));

        let err = guard
            .resolve(&test_uri(), &config, timeout())
            .expect_err("connect-time rebind to a private IP must be refused");
        assert!(
            err.to_string().contains("its address is not public"),
            "expected blocked-destination error, got: {err}"
        );
    }

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use crate::webhook::outbound;

    fn spawn_redirect_to_internal() -> (String, mpsc::Receiver<()>) {
        let target = TcpListener::bind("127.0.0.1:0").expect("bind target");
        let target_addr = target.local_addr().expect("target addr");
        let (hit_tx, hit_rx) = mpsc::channel::<()>();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = target.accept() {
                let _ = hit_tx.send(());
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });

        let redirector = TcpListener::bind("127.0.0.1:0").expect("bind redirector");
        let redirector_addr = redirector.local_addr().expect("redirector addr");
        let location = format!("http://127.0.0.1:{}/steal", target_addr.port());
        thread::spawn(move || {
            if let Ok((mut stream, _)) = redirector.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        (format!("http://{redirector_addr}/hook"), hit_rx)
    }

    fn assert_redirect_refused(egress_path: &str) {
        let limit = std::time::Duration::from_secs(5);
        let agent = crate::webhook::outbound::agent_for_one_call(
            crate::webhook::outbound::config(limit, limit).build(),
        );
        let (redirect_url, hit_rx) = spawn_redirect_to_internal();

        let _ = agent.post(&redirect_url).send(b"{}");

        assert!(
            hit_rx
                .recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "{egress_path}: redirect to internal (loopback) address was followed"
        );
    }

    #[test]
    fn dispatcher_egress_refuses_redirect_to_internal() {
        assert_redirect_refused("webhook::dispatcher");
    }

    #[test]
    fn admin_test_ping_egress_refuses_redirect_to_internal() {
        assert_redirect_refused("web::admin::webhooks::fire_test_ping");
    }

    #[test]
    fn a_compressed_answer_is_not_unpacked() {
        const UNPACKED: usize = 4 * 1024 * 1024;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gzip.write_all(&vec![b' '; UNPACKED]).expect("compress");
        let packed = gzip.finish().expect("compress");

        let server = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}/", server.local_addr().expect("address"));
        let body = packed.clone();
        let requests = thread::spawn(move || {
            [(); 2].map(|()| {
                let (mut stream, _) = server.accept().expect("accept");
                let mut request = [0u8; 4096];
                let read = stream.read(&mut request).expect("read the request");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).expect("write the head");
                stream.write_all(&body).expect("write the body");
                String::from_utf8_lossy(&request[..read]).to_ascii_lowercase()
            })
        });
        let limit = Duration::from_secs(5);
        let config = outbound::config(limit, limit).proxy(None).build();
        let agent = outbound::agent_for_one_call(config);
        let answer = || agent.get(&url).call().expect("answer");

        let mut bytes = Vec::new();
        let mut reader = answer().into_body().into_reader();
        reader
            .read_to_end(&mut bytes)
            .expect("the body as it was sent");
        let text = outbound::text(answer());

        assert_eq!(bytes.len(), packed.len());
        let err = text.expect_err("packed bytes are no text");
        assert!(err.to_string().contains("UTF-8"), "{err}");
        for request in requests.join().expect("server") {
            assert!(!request.contains("accept-encoding"), "{request}");
        }
    }
}
