use crate::core::LockUnpoisoned;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::abuse::challenge::{
    CaptchaProvider, ChallengeConfig, ChallengeOutcome, IpChallengeStore,
};
use crate::abuse::cidr::{CidrFilter, CidrOutcome};
use crate::abuse::detector::{
    CrossRealmAggCapConfig, CrossRealmAggregationCap, CrossRealmOutcome, DetectorConfig,
    DetectorOutcome, DistributedAttackDetector, OutboundVolumeShield, VolumeShieldConfig,
    VolumeShieldOutcome,
};
use crate::core::{rate_limit_key, CidrPolicy, ExpiringMap, LimiterClock, RealmId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreAuthVerdict {
    Allow,
    Deny { reason: &'static str },
    Challenge(Challenge),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengeGuard {
    A3,
    A16,
    A54,
}

impl ChallengeGuard {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A3 => "a3",
            Self::A16 => "a16",
            Self::A54 => "a54",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub guard: ChallengeGuard,
    pub reason: &'static str,
    pub retry_after: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundVerdict {
    Allow,
    Warn { reason: &'static str },
    Deny { reason: &'static str },
}

#[derive(Debug, Clone, Default)]
pub struct AbuseGuardsConfig {
    pub challenge: Option<ChallengeConfig>,
    pub detector: Option<DetectorConfig>,
    pub volume_shield: Option<VolumeShieldConfig>,
    pub agg_cap: Option<CrossRealmAggCapConfig>,
    pub kdf_pressure: bool,
}

pub struct AbuseGuards {
    challenge: IpChallengeStore,
    detector: DistributedAttackDetector,
    volume_shield: OutboundVolumeShield,
    agg_cap: CrossRealmAggregationCap,
    kdf_pressure: bool,
    captcha: Option<Arc<dyn CaptchaProvider>>,
    audit_limiter: Mutex<ExpiringMap<u64, Instant>>,
}

impl std::fmt::Debug for AbuseGuards {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbuseGuards").finish_non_exhaustive()
    }
}

impl Default for AbuseGuards {
    fn default() -> Self {
        Self::disabled()
    }
}

impl AbuseGuards {
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(AbuseGuardsConfig::default())
    }

    #[must_use]
    pub fn new(config: AbuseGuardsConfig) -> Self {
        Self {
            challenge: config
                .challenge
                .map_or_else(IpChallengeStore::disabled, IpChallengeStore::with_config),
            detector: config.detector.map_or_else(
                DistributedAttackDetector::disabled,
                DistributedAttackDetector::new,
            ),
            volume_shield: config
                .volume_shield
                .map_or_else(OutboundVolumeShield::disabled, OutboundVolumeShield::new),
            agg_cap: config.agg_cap.map_or_else(
                CrossRealmAggregationCap::disabled,
                CrossRealmAggregationCap::new,
            ),
            kdf_pressure: config.kdf_pressure,
            captcha: None,
            audit_limiter: audit_limiter(),
        }
    }

    #[must_use]
    pub fn with_captcha_provider(mut self, provider: Arc<dyn CaptchaProvider>) -> Self {
        self.captcha = Some(provider);
        self
    }

    #[must_use]
    pub fn captcha_provider(&self) -> Option<&Arc<dyn CaptchaProvider>> {
        self.captcha.as_ref()
    }

    #[must_use]
    pub fn challenge_pending(&self, ip: Option<IpAddr>) -> bool {
        ip.is_some_and(|ip| self.challenge.check(ip) == ChallengeOutcome::ChallengeRequired)
    }

    #[must_use]
    pub fn pre_auth_passkey(&self, ip: Option<IpAddr>) -> PreAuthVerdict {
        ip.map_or(PreAuthVerdict::Allow, |ip| self.a16_challenge(ip))
    }

    pub async fn verify_captcha_off_thread(
        self: &Arc<Self>,
        ip: Option<IpAddr>,
        token: String,
    ) -> Option<bool> {
        let guards = Arc::clone(self);
        tokio::task::spawn_blocking(move || guards.verify_captcha(ip, &token))
            .await
            .ok()
    }

    #[must_use]
    pub fn verify_captcha(&self, ip: Option<IpAddr>, token: &str) -> bool {
        let Some(provider) = self.captcha.as_ref() else {
            return false;
        };
        if token.is_empty() {
            return false;
        }
        let peer = ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        if provider.verify(token, peer) {
            self.record_login_success(ip);
            true
        } else {
            self.record_login_failure(ip);
            false
        }
    }

    #[must_use]
    pub fn should_audit_challenge(
        &self,
        challenge: &Challenge,
        realm_id: &RealmId,
        ip: IpAddr,
        username: Option<&str>,
    ) -> bool {
        self.should_audit_challenge_at(challenge, realm_id, ip, username, Instant::now())
    }

    fn should_audit_challenge_at(
        &self,
        challenge: &Challenge,
        realm_id: &RealmId,
        ip: IpAddr,
        username: Option<&str>,
        now: Instant,
    ) -> bool {
        let window = match challenge.guard {
            ChallengeGuard::A3 => self.detector.window(),
            ChallengeGuard::A16 => self.challenge.window(),
            ChallengeGuard::A54 => challenge.retry_after,
        }
        .max(Duration::from_secs(1));
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        challenge.guard.hash(&mut hasher);
        if challenge.guard == ChallengeGuard::A54 {
            realm_id.hash(&mut hasher);
        } else {
            rate_limit_key(ip).hash(&mut hasher);
            username.hash(&mut hasher);
        }
        self.limit_audit(hasher.finish(), window, now)
    }

    #[must_use]
    pub fn should_audit_outbound(&self, realm_id: &str, guard: &'static str) -> bool {
        self.should_audit_outbound_at(realm_id, guard, Instant::now())
    }

    fn should_audit_outbound_at(&self, realm_id: &str, guard: &'static str, now: Instant) -> bool {
        let window = if guard.starts_with("a4_") {
            self.volume_shield.window()
        } else {
            self.agg_cap.window()
        }
        .max(Duration::from_secs(1));
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        "outbound".hash(&mut hasher);
        guard.hash(&mut hasher);
        realm_id.hash(&mut hasher);
        self.limit_audit(hasher.finish(), window, now)
    }

    fn limit_audit(&self, key: u64, window: Duration, now: Instant) -> bool {
        self.audit_limiter.lock_unpoisoned().upsert(
            key,
            now,
            || now,
            |next_write| {
                let write = now >= *next_write;
                if write {
                    *next_write = now.plus(window);
                }
                (write, *next_write)
            },
        )
    }

    #[must_use]
    pub fn pre_auth_login(
        &self,
        ip: Option<IpAddr>,
        username: &str,
        realm_cidr: Option<&CidrPolicy>,
    ) -> PreAuthVerdict {
        if realm_cidr.is_some_and(|policy| cidr_policy_denies(policy, ip)) {
            return PreAuthVerdict::Deny {
                reason: "a9_cidr_policy",
            };
        }

        let Some(ip) = ip else {
            return PreAuthVerdict::Allow;
        };

        let a3 = match self.detector.check(ip, username) {
            DetectorOutcome::Challenge {
                reason,
                retry_after,
            } => Some(Challenge {
                guard: ChallengeGuard::A3,
                reason,
                retry_after,
            }),
            DetectorOutcome::Allow => None,
        };

        match self.a16_challenge(ip) {
            PreAuthVerdict::Allow => a3.map_or(PreAuthVerdict::Allow, PreAuthVerdict::Challenge),
            verdict => verdict,
        }
    }

    fn a16_challenge(&self, ip: IpAddr) -> PreAuthVerdict {
        match self.challenge.challenge_remaining(ip) {
            Some(retry_after) => PreAuthVerdict::Challenge(Challenge {
                guard: ChallengeGuard::A16,
                reason: "a16_challenge",
                retry_after,
            }),
            None => PreAuthVerdict::Allow,
        }
    }

    #[must_use]
    pub fn kdf_pressure_challenge(&self, window: Duration) -> Option<Challenge> {
        (self.kdf_pressure && self.captcha.is_some()).then_some(Challenge {
            guard: ChallengeGuard::A54,
            reason: "a54_kdf_pressure",
            retry_after: window,
        })
    }

    pub fn record_login_failure(&self, ip: Option<IpAddr>) {
        if let Some(ip) = ip {
            let _ = self.challenge.record_failure(ip);
        }
    }

    pub fn record_login_success(&self, ip: Option<IpAddr>) {
        if let Some(ip) = ip {
            self.challenge.clear(ip);
        }
    }

    #[must_use]
    pub fn check_outbound_email(&self, realm_id: &str, recipient: &str) -> OutboundVerdict {
        let shield = match self.volume_shield.check_email(realm_id, recipient) {
            VolumeShieldOutcome::HardCap => {
                return OutboundVerdict::Deny {
                    reason: "a4_email_hard_cap",
                }
            }
            VolumeShieldOutcome::SoftCap => Some("a4_email_soft_cap"),
            VolumeShieldOutcome::Allow => None,
        };
        match self.agg_cap.check_email(realm_id, recipient) {
            CrossRealmOutcome::HardCap { .. } => OutboundVerdict::Deny {
                reason: "a50_email_hard_cap",
            },
            CrossRealmOutcome::SoftCap { .. } => OutboundVerdict::Warn {
                reason: "a50_email_soft_cap",
            },
            CrossRealmOutcome::MultiRealmAlert { .. } => OutboundVerdict::Warn {
                reason: "a50_multi_realm_alert",
            },
            CrossRealmOutcome::Allow => match shield {
                Some(reason) => OutboundVerdict::Warn { reason },
                None => OutboundVerdict::Allow,
            },
        }
    }
}

const AUDIT_LIMITER_CAPACITY: usize = 65_536;

fn audit_limiter() -> Mutex<ExpiringMap<u64, Instant>> {
    Mutex::new(ExpiringMap::new(
        AUDIT_LIMITER_CAPACITY,
        Duration::from_secs(60),
    ))
}

#[must_use]
pub fn cidr_policy_denies(policy: &CidrPolicy, ip: Option<IpAddr>) -> bool {
    !policy.is_empty() && ip.is_none_or(|ip| compile_filter(policy).check(ip) == CidrOutcome::Deny)
}

fn compile_filter(policy: &CidrPolicy) -> CidrFilter {
    let parse = |v: &Vec<String>| {
        v.iter()
            .filter_map(|s| match crate::abuse::cidr::parse_entry(s) {
                Ok(range) => Some(range),
                Err(e) => {
                    tracing::warn!(error = %e, "ignoring invalid cidr_policy entry");
                    None
                }
            })
            .collect::<Vec<_>>()
    };
    CidrFilter::new(parse(&policy.allow), parse(&policy.deny))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn tenant_cidr_deny_list_refuses_the_login() {
        let guards = AbuseGuards::disabled();
        let policy = CidrPolicy {
            allow: Vec::new(),
            deny: vec!["198.51.100.0/24".to_string()],
        };
        assert_eq!(
            guards.pre_auth_login(Some(ip(198, 51, 100, 5)), "a@example.com", Some(&policy)),
            PreAuthVerdict::Deny {
                reason: "a9_cidr_policy"
            }
        );
        assert_eq!(
            guards.pre_auth_login(Some(ip(203, 0, 113, 5)), "a@example.com", Some(&policy)),
            PreAuthVerdict::Allow
        );
    }

    #[test]
    fn tenant_cidr_allow_list_refuses_sources_outside_it() {
        let guards = AbuseGuards::disabled();
        let policy = CidrPolicy {
            allow: vec!["10.0.0.0/8".to_string()],
            deny: Vec::new(),
        };
        assert_eq!(
            guards.pre_auth_login(Some(ip(10, 1, 2, 3)), "a@example.com", Some(&policy)),
            PreAuthVerdict::Allow
        );
        assert_eq!(
            guards.pre_auth_login(Some(ip(203, 0, 113, 5)), "a@example.com", Some(&policy)),
            PreAuthVerdict::Deny {
                reason: "a9_cidr_policy"
            }
        );
    }

    #[test]
    fn tenant_cidr_deny_exception_inside_the_allow_list_refuses_the_login() {
        let guards = AbuseGuards::disabled();
        let policy = CidrPolicy {
            allow: vec!["10.0.0.0/8".to_string()],
            deny: vec!["10.1.2.3/32".to_string()],
        };
        assert_eq!(
            guards.pre_auth_login(Some(ip(10, 1, 2, 3)), "a@example.com", Some(&policy)),
            PreAuthVerdict::Deny {
                reason: "a9_cidr_policy"
            }
        );
        assert_eq!(
            guards.pre_auth_login(Some(ip(10, 1, 2, 4)), "a@example.com", Some(&policy)),
            PreAuthVerdict::Allow
        );
        assert!(cidr_policy_denies(&policy, Some(ip(10, 1, 2, 3))));
        assert!(!cidr_policy_denies(&policy, Some(ip(10, 1, 2, 4))));
    }

    struct FakeCaptcha;

    impl CaptchaProvider for FakeCaptcha {
        fn widget_html(&self) -> &'static str {
            "<div class=\"fake-captcha\"></div>"
        }

        fn verify(&self, token: &str, _ip: IpAddr) -> bool {
            token == "solved"
        }
    }

    fn a16_guards(threshold: u32) -> AbuseGuards {
        AbuseGuards::new(AbuseGuardsConfig {
            challenge: Some(ChallengeConfig {
                threshold: Some(threshold),
                window_secs: 60,
                challenge_ttl_secs: 1_800,
            }),
            ..AbuseGuardsConfig::default()
        })
        .with_captcha_provider(Arc::new(FakeCaptcha))
    }

    fn a3_guards() -> AbuseGuards {
        AbuseGuards::new(AbuseGuardsConfig {
            detector: Some(DetectorConfig {
                window: Duration::from_secs(300),
                username_per_ip_threshold: 1,
                ip_per_username_threshold: 100,
            }),
            ..AbuseGuardsConfig::default()
        })
    }

    #[test]
    fn a3_challenge_carries_the_time_left_in_its_window() {
        let guards = a3_guards();
        let src = ip(198, 51, 100, 30);
        let _ = guards.pre_auth_login(Some(src), "a@example.com", None);
        let PreAuthVerdict::Challenge(challenge) =
            guards.pre_auth_login(Some(src), "b@example.com", None)
        else {
            panic!("the second distinct username must be challenged");
        };
        assert_eq!(challenge.guard, ChallengeGuard::A3);
        assert!(
            challenge.retry_after > Duration::from_secs(290)
                && challenge.retry_after <= Duration::from_secs(300),
            "retry_after must be the time left in the 300 s window, got {:?}",
            challenge.retry_after
        );
    }

    #[test]
    fn a16_challenge_names_its_guard() {
        let guards = a16_guards(1);
        let src = ip(203, 0, 113, 31);
        guards.record_login_failure(Some(src));
        let PreAuthVerdict::Challenge(challenge) =
            guards.pre_auth_login(Some(src), "a@example.com", None)
        else {
            panic!("an IP at the threshold must be challenged");
        };
        assert_eq!(challenge.guard, ChallengeGuard::A16);
        assert!(challenge.retry_after > Duration::from_secs(1_700));
    }

    #[test]
    fn pre_auth_passkey_applies_the_a16_state_only() {
        let guards = a16_guards(2);
        let src = ip(203, 0, 113, 32);
        assert_eq!(guards.pre_auth_passkey(Some(src)), PreAuthVerdict::Allow);
        guards.record_login_failure(Some(src));
        guards.record_login_failure(Some(src));
        assert!(
            matches!(
                guards.pre_auth_passkey(Some(src)),
                PreAuthVerdict::Challenge(Challenge {
                    guard: ChallengeGuard::A16,
                    ..
                })
            ),
            "an IP in the challenge state must be challenged on passkey sign-in"
        );
        assert!(guards.challenge_pending(Some(src)));
        assert!(!guards.challenge_pending(Some(ip(203, 0, 113, 33))));
    }

    #[test]
    fn a_solved_captcha_clears_the_challenge_state() {
        let guards = a16_guards(1);
        let src = ip(203, 0, 113, 34);
        guards.record_login_failure(Some(src));
        assert!(guards.challenge_pending(Some(src)));
        assert!(guards.verify_captcha(Some(src), "solved"));
        assert!(
            !guards.challenge_pending(Some(src)),
            "a solved CAPTCHA must return the IP to Allow"
        );
    }

    #[test]
    fn a_rejected_captcha_token_counts_as_a_failure() {
        let guards = a16_guards(2);
        let src = ip(203, 0, 113, 35);
        guards.record_login_failure(Some(src));
        assert!(!guards.verify_captcha(Some(src), ""));
        assert!(
            !guards.challenge_pending(Some(src)),
            "an empty token is not an attempt"
        );
        assert!(!guards.verify_captcha(Some(src), "wrong"));
        assert!(
            guards.challenge_pending(Some(src)),
            "a rejected token must count as the second failure"
        );
    }

    #[test]
    fn no_provider_means_no_token_is_accepted() {
        let guards = AbuseGuards::disabled();
        assert!(!guards.verify_captcha(Some(ip(203, 0, 113, 36)), "solved"));
    }

    #[test]
    fn challenge_audit_is_written_once_per_key_per_window() {
        let guards = a3_guards();
        let (src, realm) = (ip(198, 51, 100, 37), RealmId::generate());
        let challenge = Challenge {
            guard: ChallengeGuard::A3,
            reason: "test",
            retry_after: Duration::from_secs(1),
        };
        let t0 = Instant::now();
        assert!(guards.should_audit_challenge_at(
            &challenge,
            &realm,
            src,
            Some("a@example.com"),
            t0
        ));
        assert!(
            !guards.should_audit_challenge_at(
                &challenge,
                &realm,
                src,
                Some("a@example.com"),
                t0 + Duration::from_secs(1)
            ),
            "a repeat inside the window must not write a second event"
        );
        assert!(
            guards.should_audit_challenge_at(
                &challenge,
                &realm,
                src,
                Some("b@example.com"),
                t0 + Duration::from_secs(1)
            ),
            "another username is another key"
        );
        let a16 = Challenge {
            guard: ChallengeGuard::A16,
            ..challenge.clone()
        };
        assert!(
            guards.should_audit_challenge_at(&a16, &realm, src, Some("a@example.com"), t0),
            "another guard is another key"
        );
        assert!(
            guards.should_audit_challenge_at(
                &challenge,
                &realm,
                src,
                Some("a@example.com"),
                t0 + Duration::from_secs(300)
            ),
            "the next window writes again"
        );
    }

    #[test]
    fn a_pressure_challenge_is_audited_once_per_realm_per_window() {
        let guards = a3_guards();
        let realm = RealmId::generate();
        let challenge = Challenge {
            guard: ChallengeGuard::A54,
            reason: "test",
            retry_after: Duration::from_secs(10),
        };
        let t0 = Instant::now();
        let audits = |realm: &RealmId, last: u8, name: &str, secs: u64| {
            let at = t0 + Duration::from_secs(secs);
            let from = ip(198, 51, 100, last);
            guards.should_audit_challenge_at(&challenge, realm, from, Some(name), at)
        };
        assert!(audits(&realm, 1, "a@example.com", 0));
        assert!(!audits(&realm, 2, "b@example.com", 9));
        assert!(audits(&RealmId::generate(), 1, "a@example.com", 9));
        assert!(audits(&realm, 2, "b@example.com", 10));
    }

    #[test]
    fn outbound_audit_is_written_once_per_guard_and_realm_per_window() {
        let guards = AbuseGuards::new(AbuseGuardsConfig {
            volume_shield: Some(VolumeShieldConfig {
                window: Duration::from_secs(60),
                email_soft_cap: 1_000,
                email_hard_cap: 5_000,
            }),
            agg_cap: Some(CrossRealmAggCapConfig {
                window: Duration::from_secs(600),
                alert_threshold: 3,
                email_realm_soft_cap: 5,
                email_realm_hard_cap: 10,
            }),
            ..AbuseGuardsConfig::default()
        });
        let t0 = Instant::now();
        assert!(guards.should_audit_outbound_at("realm-a", "a4_email_hard_cap", t0));
        assert!(
            !guards.should_audit_outbound_at(
                "realm-a",
                "a4_email_hard_cap",
                t0 + Duration::from_secs(59)
            ),
            "a repeat inside the window must not write a second event"
        );
        assert!(
            guards.should_audit_outbound_at("realm-b", "a4_email_hard_cap", t0),
            "another realm is another key"
        );
        assert!(
            guards.should_audit_outbound_at("realm-a", "a4_email_soft_cap", t0),
            "another guard is another key"
        );
        assert!(
            guards.should_audit_outbound_at(
                "realm-a",
                "a4_email_hard_cap",
                t0 + Duration::from_secs(60)
            ),
            "the next A-4 window writes again"
        );
        assert!(guards.should_audit_outbound_at("realm-a", "a50_email_hard_cap", t0));
        assert!(
            !guards.should_audit_outbound_at(
                "realm-a",
                "a50_email_hard_cap",
                t0 + Duration::from_secs(60)
            ),
            "an A-50 guard uses the A-50 window"
        );
    }
}
