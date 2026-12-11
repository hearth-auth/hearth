use std::net::IpAddr;

use crate::core::{IpRange, IpRangeError};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("'{entry}' {reason}")]
pub struct CidrEntryError {
    pub entry: String,
    pub reason: IpRangeError,
}

pub fn parse_entry(entry: &str) -> Result<IpRange, CidrEntryError> {
    entry.parse().map_err(|reason| CidrEntryError {
        entry: entry.to_string(),
        reason,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrOutcome {
    Allow,
    Deny,
}

#[derive(Debug, Clone)]
pub struct CidrFilter {
    allow: Vec<IpRange>,
    deny: Vec<IpRange>,
}

impl CidrFilter {
    #[must_use]
    pub fn new(allow: Vec<IpRange>, deny: Vec<IpRange>) -> Self {
        Self { allow, deny }
    }

    #[must_use]
    pub fn empty() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }

    pub fn from_strs<A, D>(allow: A, deny: D) -> Result<Self, CidrEntryError>
    where
        A: IntoIterator,
        A::Item: AsRef<str>,
        D: IntoIterator,
        D::Item: AsRef<str>,
    {
        let allow = allow
            .into_iter()
            .map(|s| parse_entry(s.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        let deny = deny
            .into_iter()
            .map(|s| parse_entry(s.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { allow, deny })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    #[must_use]
    pub fn check(&self, ip: IpAddr) -> CidrOutcome {
        if self.deny.iter().any(|c| c.contains(ip)) {
            return CidrOutcome::Deny;
        }

        if !self.allow.is_empty() && !self.allow.iter().any(|c| c.contains(ip)) {
            return CidrOutcome::Deny;
        }

        CidrOutcome::Allow
    }
}

impl Default for CidrFilter {
    fn default() -> Self {
        Self::empty()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6_loopback() -> IpAddr {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    }

    #[test]
    fn parse_ipv4_cidr() {
        let c = parse_entry("192.168.1.0/24").expect("valid test CIDR");
        assert_eq!(c.prefix_len(), 24);
        assert_eq!(c.network(), v4(192, 168, 1, 0));
    }

    #[test]
    fn parse_ipv4_host_bits_refused() {
        let err = parse_entry("192.168.1.5/24").expect_err("host bits");
        assert_eq!(err.entry, "192.168.1.5/24");
        assert_eq!(
            err.reason,
            IpRangeError::HostBitsSet {
                network: v4(192, 168, 1, 0),
                prefix: 24
            }
        );
    }

    #[test]
    fn parse_ipv4_slash32_is_host_route() {
        let c = parse_entry("10.0.0.1/32").expect("valid test CIDR");
        assert!(c.contains(v4(10, 0, 0, 1)));
        assert!(!c.contains(v4(10, 0, 0, 2)));
    }

    #[test]
    fn parse_ipv4_slash0_matches_all() {
        let c = parse_entry("0.0.0.0/0").expect("valid test CIDR");
        assert!(c.contains(v4(1, 2, 3, 4)));
        assert!(c.contains(v4(255, 255, 255, 255)));
    }

    #[test]
    fn parse_ipv6_cidr() {
        let c = parse_entry("2001:db8::/32").expect("valid test CIDR");
        assert_eq!(c.prefix_len(), 32);
    }

    #[test]
    fn parse_bare_address_is_a_host_route() {
        let c = parse_entry("192.168.0.9").expect("bare address");
        assert_eq!(c.prefix_len(), 32);
        assert!(c.contains(v4(192, 168, 0, 9)));
        assert!(!c.contains(v4(192, 168, 0, 10)));
    }

    #[test]
    fn parse_error_bad_address() {
        let err = parse_entry("999.0.0.0/24").expect_err("bad address");
        assert_eq!(err.reason, IpRangeError::Malformed);
        assert!(err.to_string().starts_with("'999.0.0.0/24' "), "{err}");
    }

    #[test]
    fn parse_error_signed_or_padded_prefix() {
        for bad in ["10.0.0.0/+8", "10.0.0.0/08"] {
            assert_eq!(
                parse_entry(bad).expect_err(bad).reason,
                IpRangeError::Malformed
            );
        }
    }

    #[test]
    fn parse_error_prefix_too_long() {
        assert_eq!(
            parse_entry("192.168.0.0/33").expect_err("/33").reason,
            IpRangeError::PrefixOutOfRange { max: 32 }
        );
    }

    #[test]
    fn empty_filter_allows_all() {
        let f = CidrFilter::empty();
        assert_eq!(f.check(v4(1, 2, 3, 4)), CidrOutcome::Allow);
        assert_eq!(f.check(v6_loopback()), CidrOutcome::Allow);
    }

    #[test]
    fn deny_list_blocks_matching_ip() {
        let f = CidrFilter::from_strs([] as [&str; 0], ["10.0.0.0/8"]).expect("valid test CIDR");
        assert_eq!(f.check(v4(10, 1, 2, 3)), CidrOutcome::Deny);
    }

    #[test]
    fn deny_list_allows_non_matching_ip() {
        let f = CidrFilter::from_strs([] as [&str; 0], ["10.0.0.0/8"]).expect("valid test CIDR");
        assert_eq!(f.check(v4(192, 168, 0, 1)), CidrOutcome::Allow);
    }

    #[test]
    fn deny_list_matches_a_v4_mapped_client() {
        let f = CidrFilter::from_strs([] as [&str; 0], ["10.0.0.0/8"]).expect("valid test CIDR");
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().expect("ip");
        assert_eq!(f.check(mapped), CidrOutcome::Deny);
    }

    #[test]
    fn allow_list_permits_matching_ip() {
        let f =
            CidrFilter::from_strs(["192.168.1.0/24"], [] as [&str; 0]).expect("valid test CIDR");
        assert_eq!(f.check(v4(192, 168, 1, 42)), CidrOutcome::Allow);
    }

    #[test]
    fn allow_list_blocks_non_matching_ip() {
        let f =
            CidrFilter::from_strs(["192.168.1.0/24"], [] as [&str; 0]).expect("valid test CIDR");
        assert_eq!(f.check(v4(10, 0, 0, 1)), CidrOutcome::Deny);
    }

    #[test]
    fn deny_list_wins_over_allow_list() {
        let f = CidrFilter::from_strs(["10.0.0.0/8"], ["10.0.0.0/8"]).expect("valid test CIDR");
        assert_eq!(
            f.check(v4(10, 1, 2, 3)),
            CidrOutcome::Deny,
            "a deny match refuses outright, even inside the allow list"
        );
    }

    #[test]
    fn boundary_just_inside_network() {
        let f = CidrFilter::from_strs([] as [&str; 0], ["172.16.0.0/12"]).expect("valid test CIDR");
        assert_eq!(f.check(v4(172, 16, 0, 1)), CidrOutcome::Deny);
    }

    #[test]
    fn boundary_just_outside_network() {
        let f = CidrFilter::from_strs([] as [&str; 0], ["172.16.0.0/12"]).expect("valid test CIDR");
        assert_eq!(f.check(v4(172, 32, 0, 0)), CidrOutcome::Allow);
    }

    #[test]
    fn ipv4_address_does_not_match_ipv6_cidr() {
        let f = CidrFilter::from_strs([] as [&str; 0], ["::1/128"]).expect("valid test CIDR");
        assert_eq!(f.check(v4(127, 0, 0, 1)), CidrOutcome::Allow);
    }

    #[test]
    fn multiple_deny_cidrs_any_match_blocks() {
        let f = CidrFilter::from_strs(
            [] as [&str; 0],
            ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"],
        )
        .expect("valid test CIDR");
        assert_eq!(f.check(v4(192, 168, 5, 5)), CidrOutcome::Deny);
        assert_eq!(f.check(v4(1, 2, 3, 4)), CidrOutcome::Allow);
    }
}
