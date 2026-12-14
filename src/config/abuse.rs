use std::time::Duration;

use crate::abuse::backoff::BackoffConfig;
use crate::abuse::challenge::ChallengeConfig;
use crate::abuse::detector::{CrossRealmAggCapConfig, DetectorConfig, VolumeShieldConfig};
use crate::abuse::device_approval::{DeviceApprovalConfig, DeviceApprovalGuard};
use crate::abuse::runtime::{AbuseGuards, AbuseGuardsConfig};
use crate::config::{parse_duration_to_micros, SecurityYaml};

#[must_use]
pub fn build_abuse_guards(security: &SecurityYaml) -> AbuseGuards {
    AbuseGuards::new(AbuseGuardsConfig {
        challenge: challenge_config(security),
        detector: detector_config(security),
        volume_shield: volume_shield_config(security),
        agg_cap: agg_cap_config(security),
    })
}

fn challenge_config(security: &SecurityYaml) -> Option<ChallengeConfig> {
    let captcha = security.captcha.as_ref()?;
    let threshold = captcha.challenge_threshold?;
    Some(ChallengeConfig {
        threshold: Some(threshold),
        window_secs: captcha.window_secs,
        challenge_ttl_secs: captcha.challenge_ttl_secs,
    })
}

fn detector_config(security: &SecurityYaml) -> Option<DetectorConfig> {
    let yaml = &security.distributed_attack_detector;
    yaml.enabled.then(|| DetectorConfig {
        window: parse_window(&yaml.window, Duration::from_secs(300)),
        username_per_ip_threshold: yaml.username_per_ip_threshold,
        ip_per_username_threshold: yaml.ip_per_username_threshold,
    })
}

#[must_use]
pub fn build_device_approval_guard(security: &SecurityYaml) -> DeviceApprovalGuard {
    let yaml = &security.adaptive_backoff;
    let compiled = BackoffConfig::default();
    let parsed: Option<Vec<Duration>> = yaml
        .durations
        .iter()
        .map(|text| {
            parse_duration_to_micros(text)
                .ok()
                .and_then(|micros| u64::try_from(micros).ok())
                .filter(|micros| *micros > 0)
                .map(Duration::from_micros)
        })
        .collect();
    let durations = match parsed {
        Some(d) if d.is_empty() => compiled.durations.iter().take(1).copied().collect(),
        Some(d) => d,
        None => {
            tracing::warn!(
                "security.adaptive_backoff.durations has an entry that is not a positive \
                 duration; using the compiled schedule"
            );
            compiled.durations.clone()
        }
    };
    DeviceApprovalGuard::with_config(DeviceApprovalConfig {
        backoff: BackoffConfig {
            durations,
            offense_cooldown: parse_window(&yaml.offense_cooldown, compiled.offense_cooldown),
        },
        ..DeviceApprovalConfig::default()
    })
}

fn volume_shield_config(security: &SecurityYaml) -> Option<VolumeShieldConfig> {
    let yaml = &security.outbound_volume_shield;
    yaml.enabled.then(|| VolumeShieldConfig {
        window: parse_window(&yaml.window, Duration::from_secs(3_600)),
        email_soft_cap: yaml.email_soft_cap,
        email_hard_cap: yaml.email_hard_cap,
    })
}

fn agg_cap_config(security: &SecurityYaml) -> Option<CrossRealmAggCapConfig> {
    let yaml = &security.cross_realm_aggregation_cap;
    yaml.enabled.then(|| CrossRealmAggCapConfig {
        window: parse_window(&yaml.window, Duration::from_secs(3_600)),
        alert_threshold: yaml.alert_threshold,
        email_realm_soft_cap: yaml.email_realm_soft_cap,
        email_realm_hard_cap: yaml.email_realm_hard_cap,
    })
}

fn parse_window(text: &str, default: Duration) -> Duration {
    parse_duration_to_micros(text)
        .ok()
        .and_then(|micros| u64::try_from(micros).ok())
        .map_or(default, Duration::from_micros)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::abuse::runtime::{ChallengeGuard, OutboundVerdict, PreAuthVerdict};

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn security_yaml(body: &str) -> SecurityYaml {
        serde_norway::from_str(body).expect("security block must parse")
    }

    #[test]
    fn every_documented_abuse_security_block_parses() {
        for (name, body) in [
            (
                "distributed_attack_detector",
                "distributed_attack_detector:\n  window: 300s\n  \
                 username_per_ip_threshold: 20\n  ip_per_username_threshold: 20\n",
            ),
            (
                "outbound_volume_shield",
                "outbound_volume_shield:\n  window: 3600s\n  email_soft_cap: 1000\n  \
                 email_hard_cap: 5000\n",
            ),
            (
                "cross_realm_aggregation_cap",
                "cross_realm_aggregation_cap:\n  window: 3600s\n  alert_threshold: 3\n  \
                 email_realm_soft_cap: 5\n  email_realm_hard_cap: 10\n",
            ),
            (
                "adaptive_backoff",
                "adaptive_backoff:\n  durations: [\"1m\", \"5m\", \"30m\", \"24h\"]\n  \
                 offense_cooldown: \"7d\"\n",
            ),
            (
                "captcha A-16 knobs",
                "captcha:\n  provider: turnstile\n  challenge_threshold: 30\n  \
                 window_secs: 60\n  challenge_ttl_secs: 1800\n",
            ),
        ] {
            let parsed = serde_norway::from_str::<SecurityYaml>(body);
            assert!(
                parsed.is_ok(),
                "documented security.{name} block must parse, got: {:?}",
                parsed.err()
            );
        }
    }

    #[test]
    fn distributed_attack_detector_is_constructed_from_config() {
        let guards = build_abuse_guards(&security_yaml(
            "distributed_attack_detector:\n  enabled: true\n  window: 300s\n  \
             username_per_ip_threshold: 3\n  ip_per_username_threshold: 100\n",
        ));
        let src = ip(198, 51, 100, 9);
        for i in 0..3 {
            let _ = guards.pre_auth_login(Some(src), &format!("u{i}@example.com"), None);
        }
        assert!(
            matches!(
                guards.pre_auth_login(Some(src), "u9@example.com", None),
                PreAuthVerdict::Challenge { .. }
            ),
            "a spray across the configured username threshold must be challenged"
        );
    }

    #[test]
    fn distributed_attack_detector_is_off_by_default() {
        let guards = build_abuse_guards(&SecurityYaml::default());
        let src = ip(198, 51, 100, 10);
        for i in 0..50 {
            assert_eq!(
                guards.pre_auth_login(Some(src), &format!("u{i}@example.com"), None),
                PreAuthVerdict::Allow,
                "guards must be fail-open until an operator enables them"
            );
        }
    }

    #[test]
    fn outbound_volume_shield_is_constructed_from_config() {
        let guards = build_abuse_guards(&security_yaml(
            "outbound_volume_shield:\n  enabled: true\n  window: 3600s\n  \
             email_soft_cap: 1\n  email_hard_cap: 2\n",
        ));
        assert_eq!(
            guards.check_outbound_email("realm-a", "one@example.com"),
            OutboundVerdict::Allow
        );
        assert!(matches!(
            guards.check_outbound_email("realm-a", "two@example.com"),
            OutboundVerdict::Warn { .. }
        ));
        assert!(matches!(
            guards.check_outbound_email("realm-a", "three@example.com"),
            OutboundVerdict::Deny { .. }
        ));
    }

    #[test]
    fn cross_realm_aggregation_cap_is_constructed_from_config() {
        let guards = build_abuse_guards(&security_yaml(
            "cross_realm_aggregation_cap:\n  enabled: true\n  window: 3600s\n  \
             alert_threshold: 100\n  email_realm_soft_cap: 100\n  email_realm_hard_cap: 2\n",
        ));
        assert_eq!(
            guards.check_outbound_email("realm-a", "victim@example.com"),
            OutboundVerdict::Allow
        );
        assert_eq!(
            guards.check_outbound_email("realm-b", "victim@example.com"),
            OutboundVerdict::Allow,
            "the cap is `count > threshold`, so two realms is still inside a cap of 2"
        );
        assert!(
            matches!(
                guards.check_outbound_email("realm-c", "victim@example.com"),
                OutboundVerdict::Deny { .. }
            ),
            "a third realm targeting the same recipient must trip the configured hard cap \
             even though no single realm exceeded its own A-4 budget"
        );
    }

    #[test]
    fn outbound_guards_are_off_by_default() {
        let guards = build_abuse_guards(&SecurityYaml::default());
        for i in 0..200 {
            assert_eq!(
                guards.check_outbound_email("realm-a", &format!("u{i}@example.com")),
                OutboundVerdict::Allow
            );
        }
    }

    #[test]
    fn captcha_challenge_store_is_constructed_from_config() {
        let guards = build_abuse_guards(&security_yaml(
            "captcha:\n  provider: turnstile\n  turnstile:\n    site_key: \"k\"\n  \
             challenge_threshold: 2\n  window_secs: 60\n  challenge_ttl_secs: 1800\n",
        ));
        let src = ip(203, 0, 113, 21);
        guards.record_login_failure(Some(src));
        guards.record_login_failure(Some(src));
        assert!(
            matches!(
                guards.pre_auth_login(Some(src), "a@example.com", None),
                PreAuthVerdict::Challenge { .. }
            ),
            "the A-16 threshold must demand a challenge once reached"
        );
    }

    #[test]
    fn parse_window_falls_back_on_garbage() {
        assert_eq!(
            parse_window("not-a-duration", Duration::from_secs(300)),
            Duration::from_secs(300)
        );
        assert_eq!(
            parse_window("300s", Duration::from_secs(1)),
            Duration::from_secs(300)
        );
    }

    #[test]
    fn distributed_attack_detector_window_is_read_from_config() {
        let guards = build_abuse_guards(&security_yaml(
            "distributed_attack_detector:\n  enabled: true\n  window: 120s\n  \
             username_per_ip_threshold: 1\n  ip_per_username_threshold: 100\n",
        ));
        let src = ip(198, 51, 100, 40);
        let _ = guards.pre_auth_login(Some(src), "a@example.com", None);
        let PreAuthVerdict::Challenge(challenge) =
            guards.pre_auth_login(Some(src), "b@example.com", None)
        else {
            panic!("the second distinct username must be challenged");
        };
        assert_eq!(challenge.guard, ChallengeGuard::A3);
        assert!(
            challenge.retry_after > Duration::from_secs(110)
                && challenge.retry_after <= Duration::from_secs(120),
            "retry_after must be the time left in the configured 120 s window, got {:?}",
            challenge.retry_after
        );
    }
}
