use clap::Args;

#[derive(Clone, Args)]
pub struct SeedParams {
    #[arg(
        long,
        env = "HEARTH_LOADTEST_TARGET_HOST",
        default_value = "http://127.0.0.1:8420"
    )]
    pub target_host: String,

    #[arg(long, env = "HEARTH_LOADTEST_REALMS", default_value_t = 5)]
    pub realms: u32,

    #[arg(long, env = "HEARTH_LOADTEST_USERS_PER_REALM", default_value_t = 200)]
    pub users_per_realm: u32,

    #[arg(long, env = "HEARTH_LOADTEST_SESSIONS_FRAC", default_value_t = 0.5)]
    pub sessions_frac: f64,

    #[arg(long, env = "HEARTH_LOADTEST_SESSIONS_COUNT")]
    pub sessions_count: Option<u32>,

    #[arg(long, env = "HEARTH_LOADTEST_REVOKED_FRAC", default_value_t = 0.1)]
    pub revoked_frac: f64,

    #[arg(long, env = "HEARTH_LOADTEST_SEED", default_value_t = 1)]
    pub seed: u64,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_SEED_OUT",
        default_value = "loadtest/reports/seed-handle.json"
    )]
    pub seed_out: String,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_ALLOW_REMOTE_TARGET",
        default_value_t = false
    )]
    pub allow_remote_target: bool,

    #[arg(long, env = "HEARTH_LOADTEST_ADMIN_TOKEN")]
    pub admin_token: Option<String>,

    #[arg(long, env = "HEARTH_LOADTEST_LOGIN_PASSWORD")]
    pub login_password: Option<String>,
}

impl std::fmt::Debug for SeedParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedParams")
            .field("target_host", &self.target_host)
            .field("realms", &self.realms)
            .field("users_per_realm", &self.users_per_realm)
            .field("sessions_frac", &self.sessions_frac)
            .field("sessions_count", &self.sessions_count)
            .field("revoked_frac", &self.revoked_frac)
            .field("seed", &self.seed)
            .field("seed_out", &self.seed_out)
            .field("allow_remote_target", &self.allow_remote_target)
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "login_password",
                &self.login_password.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParamError {
    FractionOutOfRange(&'static str),
    NoUsers,
    NoRealms,
    InvalidTargetHost(String),
    NonLoopbackTarget(String),
}

impl std::fmt::Display for ParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FractionOutOfRange(field) => {
                write!(f, "{field} must be between 0.0 and 1.0 inclusive")
            }
            Self::NoUsers => write!(f, "users-per-realm must be at least 1"),
            Self::NoRealms => write!(f, "realms must be at least 1"),
            Self::InvalidTargetHost(host) => {
                write!(f, "target-host is not a valid http(s) URL: {host}")
            }
            Self::NonLoopbackTarget(host) => write!(
                f,
                "target-host {host} is not loopback; seeding mints live tokens and \
                 drives admin endpoints, so remote targets require the explicit \
                 --allow-remote-target opt-in (isolated lab instances only)"
            ),
        }
    }
}

impl std::error::Error for ParamError {}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HostClass {
    Loopback,
    Remote(String),
}

pub(crate) fn host_is_loopback(target: &str) -> Result<HostClass, ()> {
    let parsed = url::Url::parse(target).map_err(|_| ())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(());
    }
    let host = parsed.host().ok_or(())?;
    let loopback = match host {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
    };
    if loopback {
        Ok(HostClass::Loopback)
    } else {
        Ok(HostClass::Remote(host.to_string()))
    }
}

impl SeedParams {
    pub fn validate(&self) -> Result<(), ParamError> {
        if self.realms == 0 {
            return Err(ParamError::NoRealms);
        }
        if self.users_per_realm == 0 {
            return Err(ParamError::NoUsers);
        }
        if !(0.0..=1.0).contains(&self.sessions_frac) {
            return Err(ParamError::FractionOutOfRange("sessions-frac"));
        }
        if !(0.0..=1.0).contains(&self.revoked_frac) {
            return Err(ParamError::FractionOutOfRange("revoked-frac"));
        }
        self.validate_target_host()
    }

    fn validate_target_host(&self) -> Result<(), ParamError> {
        match host_is_loopback(&self.target_host) {
            Ok(HostClass::Loopback) => Ok(()),
            Ok(HostClass::Remote(_)) if self.allow_remote_target => Ok(()),
            Ok(HostClass::Remote(host)) => Err(ParamError::NonLoopbackTarget(host)),
            Err(()) => Err(ParamError::InvalidTargetHost(self.target_host.clone())),
        }
    }

    #[must_use]
    pub fn sessions_per_realm(&self) -> u32 {
        if let Some(n) = self.sessions_count {
            n.min(self.users_per_realm)
        } else {
            frac_of(self.users_per_realm, self.sessions_frac)
        }
    }

    #[must_use]
    pub fn revoked_per_realm(&self) -> u32 {
        frac_of(self.sessions_per_realm(), self.revoked_frac)
    }

    #[must_use]
    pub fn user_email(&self, realm_index: u32, user_index: u32) -> String {
        format!(
            "loaduser-{}-r{realm_index}-u{user_index}@loadtest.test",
            self.seed
        )
    }

    #[must_use]
    #[allow(dead_code)]
    pub fn user_password(&self, realm_index: u32, user_index: u32) -> String {
        let key = self
            .seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(u64::from(realm_index) << 32)
            .wrapping_add(u64::from(user_index));
        let hi = splitmix64(key);
        let lo = splitmix64(key ^ 0xD1B5_4A32_D192_ED03);
        format!("Ld!{hi:016x}{lo:016x}")
    }

    #[must_use]
    pub fn dataset_shape_summary(&self) -> String {
        let sessions_source = if let Some(n) = self.sessions_count {
            format!("sessions_count={n}")
        } else {
            format!("sessions_frac={}", self.sessions_frac)
        };
        format!(
            "realms={} users/realm={} sessions/realm={} revoked/realm={} \
             ({sessions_source} revoked_frac={} seed={})",
            self.realms,
            self.users_per_realm,
            self.sessions_per_realm(),
            self.revoked_per_realm(),
            self.revoked_frac,
            self.seed,
        )
    }
}

fn frac_of(count: u32, frac: f64) -> u32 {
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let n = (f64::from(count) * frac).round() as i64;
    n.clamp(0, i64::from(count)) as u32
}

#[allow(dead_code)]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        params: SeedParams,
    }

    fn parse(args: &[&str]) -> SeedParams {
        let mut argv = vec!["hearth-loadtest"];
        argv.extend_from_slice(args);
        TestCli::parse_from(argv).params
    }

    #[test]
    fn defaults_match_the_plan() {
        let p = parse(&[]);
        assert_eq!(p.realms, 5);
        assert_eq!(p.users_per_realm, 200);
        assert!((p.sessions_frac - 0.5).abs() < f64::EPSILON);
        assert!((p.revoked_frac - 0.1).abs() < f64::EPSILON);
        assert_eq!(p.target_host, "http://127.0.0.1:8420");
        p.validate().expect("defaults are valid");
    }

    #[test]
    fn flags_parse_and_override_defaults() {
        let p = parse(&[
            "--realms",
            "3",
            "--users-per-realm",
            "10",
            "--sessions-frac",
            "0.25",
            "--revoked-frac",
            "0.5",
            "--target-host",
            "http://127.0.0.1:9999",
            "--seed",
            "42",
        ]);
        assert_eq!(p.realms, 3);
        assert_eq!(p.users_per_realm, 10);
        assert!((p.sessions_frac - 0.25).abs() < f64::EPSILON);
        assert_eq!(p.seed, 42);
        assert_eq!(p.target_host, "http://127.0.0.1:9999");
    }

    #[test]
    fn validate_rejects_out_of_range_fractions() {
        let mut p = parse(&[]);
        p.sessions_frac = 1.5;
        assert_eq!(
            p.validate(),
            Err(ParamError::FractionOutOfRange("sessions-frac"))
        );
        p.sessions_frac = 0.5;
        p.revoked_frac = -0.1;
        assert_eq!(
            p.validate(),
            Err(ParamError::FractionOutOfRange("revoked-frac"))
        );
    }

    #[test]
    fn validate_rejects_empty_corpus() {
        let mut p = parse(&[]);
        p.realms = 0;
        assert_eq!(p.validate(), Err(ParamError::NoRealms));
        p.realms = 1;
        p.users_per_realm = 0;
        assert_eq!(p.validate(), Err(ParamError::NoUsers));
    }

    #[test]
    fn session_and_revoke_counts_round_and_clamp() {
        let p = parse(&[
            "--users-per-realm",
            "200",
            "--sessions-frac",
            "0.5",
            "--revoked-frac",
            "0.1",
        ]);
        assert_eq!(p.sessions_per_realm(), 100);
        assert_eq!(p.revoked_per_realm(), 10);

        let none = parse(&["--users-per-realm", "10", "--sessions-frac", "0.0"]);
        assert_eq!(none.sessions_per_realm(), 0);
        assert_eq!(none.revoked_per_realm(), 0);
        let all = parse(&[
            "--users-per-realm",
            "10",
            "--sessions-frac",
            "1.0",
            "--revoked-frac",
            "1.0",
        ]);
        assert_eq!(all.sessions_per_realm(), 10);
        assert_eq!(all.revoked_per_realm(), 10);
    }

    #[test]
    fn loopback_targets_pass_the_guard() {
        for host in [
            "http://127.0.0.1:8420",
            "http://127.0.0.53:8420",
            "http://localhost:8420",
            "http://LOCALHOST:8420",
            "http://[::1]:8420",
            "https://127.0.0.1",
        ] {
            let p = parse(&["--target-host", host]);
            p.validate()
                .unwrap_or_else(|e| panic!("loopback target {host} must pass the guard: {e}"));
        }
    }

    #[test]
    fn non_loopback_targets_are_rejected_without_opt_in() {
        for host in [
            "http://10.0.0.5:8420",
            "http://192.168.1.10:8420",
            "https://hearth.example.com",
            "http://[2001:db8::1]:8420",
            "http://127.0.0.1@evil.example:8420",
        ] {
            let p = parse(&["--target-host", host]);
            assert!(
                matches!(p.validate(), Err(ParamError::NonLoopbackTarget(_))),
                "non-loopback target {host} must be rejected"
            );
        }
    }

    #[test]
    fn allow_remote_target_is_an_explicit_opt_in() {
        let p = parse(&[
            "--target-host",
            "http://10.0.0.5:8420",
            "--allow-remote-target",
        ]);
        p.validate().expect("explicit opt-in must pass the guard");
    }

    #[test]
    fn malformed_or_non_http_targets_are_rejected() {
        for host in ["not a url", "ftp://127.0.0.1", "file:///etc/passwd", ""] {
            let p = parse(&["--target-host", host]);
            assert!(
                matches!(p.validate(), Err(ParamError::InvalidTargetHost(_))),
                "target {host:?} must be rejected as invalid"
            );
        }
    }

    #[test]
    fn admin_token_flag_parses_and_defaults_to_none() {
        let p = parse(&[]);
        assert_eq!(p.admin_token, None);
        let p = parse(&["--admin-token", "secret-bearer"]);
        assert_eq!(p.admin_token.as_deref(), Some("secret-bearer"));
    }

    #[test]
    fn debug_of_params_redacts_admin_token() {
        let p = parse(&["--admin-token", "secret-bearer-value"]);
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("secret-bearer-value"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn derivations_are_deterministic_for_a_fixed_seed() {
        let a = parse(&["--seed", "7"]);
        let b = parse(&["--seed", "7"]);
        assert_eq!(a.user_email(1, 2), b.user_email(1, 2));
        assert_eq!(a.user_password(1, 2), b.user_password(1, 2));
    }

    #[test]
    fn derivations_differ_by_seed_and_by_index() {
        let s7 = parse(&["--seed", "7"]);
        let s8 = parse(&["--seed", "8"]);
        assert_ne!(s7.user_password(0, 0), s8.user_password(0, 0));
        assert_ne!(s7.user_password(0, 0), s7.user_password(0, 1));
        assert_ne!(s7.user_password(0, 0), s7.user_password(1, 0));
        assert_ne!(s7.user_email(0, 0), s7.user_email(0, 1));
    }

    #[test]
    fn derived_password_shape_satisfies_policy_classes() {
        let p = parse(&["--seed", "123"]);
        let pw = p.user_password(4, 9);
        assert!(pw.len() >= 12, "password too short: {}", pw.len());
        assert!(pw.chars().any(char::is_uppercase), "needs upper-case");
        assert!(pw.chars().any(char::is_numeric), "needs a digit");
        assert!(pw.contains('!'), "needs a symbol");
    }

    #[test]
    fn dataset_summary_mentions_shape_and_no_secrets() {
        let p = parse(&["--seed", "77"]);
        let s = p.dataset_shape_summary();
        assert!(s.contains("realms=5"));
        assert!(s.contains("users/realm=200"));
        assert!(!s.contains(&p.user_password(0, 0)));
    }

    #[test]
    fn sessions_count_overrides_frac() {
        let p = parse(&["--users-per-realm", "200", "--sessions-count", "50"]);
        assert_eq!(p.sessions_per_realm(), 50);

        let p2 = parse(&["--users-per-realm", "100", "--sessions-count", "1000"]);
        assert_eq!(p2.sessions_per_realm(), 100);

        let p3 = parse(&[
            "--users-per-realm",
            "200",
            "--sessions-frac",
            "0.1",
            "--sessions-count",
            "80",
        ]);
        assert_eq!(p3.sessions_per_realm(), 80);
    }

    #[test]
    fn sessions_count_absent_falls_back_to_frac() {
        let p = parse(&["--users-per-realm", "200", "--sessions-frac", "0.25"]);
        assert!(p.sessions_count.is_none());
        assert_eq!(p.sessions_per_realm(), 50);
    }

    #[test]
    fn login_password_parses_and_is_redacted_in_debug() {
        let p = parse(&["--login-password", "L0adT3st!KnownPassword"]);
        assert_eq!(
            p.login_password.as_deref(),
            Some("L0adT3st!KnownPassword"),
            "the flag value must be captured for the seed flow"
        );
        let dbg = format!("{p:?}");
        assert!(
            !dbg.contains("L0adT3st!KnownPassword"),
            "Debug must not spill the login password: {dbg}"
        );
        assert!(
            dbg.contains("login_password"),
            "field should be present: {dbg}"
        );
    }

    #[test]
    fn login_password_defaults_to_none() {
        let p = parse(&["--seed", "1"]);
        assert!(
            p.login_password.is_none(),
            "without the flag, no credential is seeded and the login plane stays off"
        );
    }

    #[test]
    fn dataset_summary_shows_count_source_when_explicit() {
        let p = parse(&["--sessions-count", "500"]);
        let s = p.dataset_shape_summary();
        assert!(s.contains("sessions_count=500"), "got: {s}");
        assert!(
            !s.contains("sessions_frac"),
            "frac must not appear when count is set: {s}"
        );

        let p2 = parse(&[]);
        let s2 = p2.dataset_shape_summary();
        assert!(
            s2.contains("sessions_frac="),
            "frac must appear when count is absent: {s2}"
        );
    }
}
