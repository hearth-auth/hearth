use crate::identity::{
    IdentityError, PasskeyPrompt, RealmConfig, ARGON2_MAX_MEMORY_KIB, ARGON2_MAX_TIME_COST,
};

pub(crate) const MAX_DAYS: u32 = 36_500;
const MAX_SECS: u32 = MAX_DAYS * 86_400;
const MAX_MICROS: i64 = MAX_SECS as i64 * 1_000_000;
const MAX_WAIT_MS: u64 = 60_000;
const MAX_DISK_BYTES: u64 = 1 << 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceededRealmLimit {
    pub setting: &'static str,
    pub reason: String,
}

impl RealmConfig {
    pub fn check_limits(&self) -> Result<(), IdentityError> {
        self.exceeded_limits().first().map_or(Ok(()), |limit| {
            Err(IdentityError::InvalidInput {
                reason: format!("{} {}", limit.setting, limit.reason),
            })
        })
    }

    #[must_use]
    pub fn exceeded_limits(&self) -> Vec<ExceededRealmLimit> {
        let policy = self.password_policy.as_ref();
        let quotas = self.quotas.as_ref();
        [
            micros("session_ttl", self.session_ttl_micros),
            micros("auth.token.access_token_ttl", self.access_token_ttl_micros),
            micros(
                "auth.token.refresh_token_ttl",
                self.refresh_token_ttl_micros,
            ),
            micros(
                "auth.token.password_reset_token_ttl",
                self.password_reset_token_ttl_micros,
            ),
            micros("auth.token.magic_link_ttl", self.magic_link_ttl_micros),
            micros(
                "auth.token.set_password_token_ttl",
                self.set_password_token_ttl_micros,
            ),
            micros(
                "auth.rate_limit.lockout_duration",
                self.lockout_duration_micros,
            ),
            over(
                "auth.token.device_code_ttl",
                self.device_code_ttl_secs,
                MAX_SECS.into(),
                " seconds",
            ),
            over(
                "auth.email_code.ttl",
                self.email_otp_expiry_seconds,
                MAX_SECS.into(),
                " seconds",
            ),
            over(
                "session_idle_timeout_secs",
                self.idle_timeout_secs,
                MAX_SECS,
                "",
            ),
            over(
                "session_absolute_timeout_secs",
                self.absolute_timeout_secs,
                MAX_SECS,
                "",
            ),
            over(
                "audit.retention_days",
                self.audit_retention_days,
                MAX_DAYS,
                "; 0 keeps audit events for ever",
            ),
            over(
                "auth.password_policy.max_age_days",
                policy.and_then(|p| p.max_age_days),
                MAX_DAYS,
                "; leave the key out if passwords never expire",
            ),
            over(
                "auth.passkey_prompt_interval_days",
                match self.passkey_prompt {
                    Some(PasskeyPrompt::Interval { days }) => Some(days),
                    _ => None,
                },
                MAX_DAYS,
                "",
            ),
            over(
                "password_memory_cost",
                self.password_memory_cost,
                ARGON2_MAX_MEMORY_KIB,
                " KiB",
            ),
            over(
                "password_time_cost",
                self.password_time_cost,
                ARGON2_MAX_TIME_COST,
                "",
            ),
            over(
                "quotas.max_disk_bytes",
                quotas.and_then(|q| q.max_disk_bytes),
                MAX_DISK_BYTES,
                "; leave the key out for no limit",
            ),
            over(
                "breach_check.timeout_ms",
                Some(self.breach_check.timeout_ms),
                MAX_WAIT_MS,
                "",
            ),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

fn micros(setting: &'static str, value: Option<i64>) -> Option<ExceededRealmLimit> {
    over(setting, value, MAX_MICROS, " microseconds (100 years)")
}

fn over<T: PartialOrd + std::fmt::Display + Copy>(
    setting: &'static str,
    value: Option<T>,
    max: T,
    after: &str,
) -> Option<ExceededRealmLimit> {
    value.filter(|value| *value > max).map(|value| {
        let reason = format!("must be at most {max}, got {value}{after}");
        ExceededRealmLimit { setting, reason }
    })
}
