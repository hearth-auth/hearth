use std::net::{IpAddr, Ipv4Addr};

use hearth::abuse::shaper::{RealmKey, RequestShaper, ShaperConfig, ShaperOutcome};

fn ip(b: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, b))
}

fn realm(name: &str) -> RealmKey {
    RealmKey::from_path_name(name).expect("well-formed realm name")
}

#[test]
fn a2_ip_rate_limit_enforced() {
    let shaper = RequestShaper::with_config(ShaperConfig {
        ip_rps: Some(5),
        realm_rps: None,
    });
    for i in 0..5 {
        assert_eq!(
            shaper.check(ip(1), None),
            ShaperOutcome::Allow,
            "request {i} must be allowed"
        );
    }
    assert_eq!(
        shaper.check(ip(1), None),
        ShaperOutcome::IpLimited,
        "6th request from same IP must be rate-limited"
    );
}

#[test]
fn a2_realm_rate_limit_enforced() {
    let shaper = RequestShaper::with_config(ShaperConfig {
        ip_rps: None,
        realm_rps: Some(3),
    });
    for _ in 0..3 {
        assert_eq!(
            shaper.check(ip(1), Some(realm("my-realm"))),
            ShaperOutcome::Allow
        );
    }
    assert_eq!(
        shaper.check(ip(2), Some(realm("my-realm"))),
        ShaperOutcome::RealmLimited,
        "4th request to same realm from different IP must still be realm-limited"
    );
}

#[test]
fn a2_different_ips_independent() {
    let shaper = RequestShaper::with_config(ShaperConfig {
        ip_rps: Some(2),
        realm_rps: None,
    });
    for _ in 0..2 {
        assert_eq!(shaper.check(ip(1), None), ShaperOutcome::Allow);
    }
    assert_eq!(shaper.check(ip(1), None), ShaperOutcome::IpLimited);
    assert_eq!(
        shaper.check(ip(2), None),
        ShaperOutcome::Allow,
        "different IP must not share rate-limit counter"
    );
}

#[test]
fn a2_disabled_shaper_allows_all() {
    let shaper = RequestShaper::disabled();
    for _ in 0..100_000 {
        assert_eq!(
            shaper.check(ip(1), Some(realm("any-realm"))),
            ShaperOutcome::Allow
        );
    }
}

#[test]
fn a2_different_realms_independent() {
    let shaper = RequestShaper::with_config(ShaperConfig {
        ip_rps: None,
        realm_rps: Some(1),
    });
    assert_eq!(
        shaper.check(ip(1), Some(realm("realm-a"))),
        ShaperOutcome::Allow
    );
    assert_eq!(
        shaper.check(ip(1), Some(realm("realm-a"))),
        ShaperOutcome::RealmLimited
    );
    assert_eq!(
        shaper.check(ip(1), Some(realm("realm-b"))),
        ShaperOutcome::Allow,
        "realm-b must be independent of realm-a"
    );
}
