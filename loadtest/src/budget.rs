pub const SPEC_P99_ENGINE_TOKEN_VALIDATION_US: u64 = 500;

pub const SPEC_P99_ENGINE_SESSION_LOOKUP_US: u64 = 100;

#[allow(dead_code)]
pub const SPEC_P99_ENGINE_PERMISSION_CHECK_US: u64 = 200;

pub const SPEC_P99_ENGINE_USER_LOOKUP_US: u64 = 200;

pub const SPEC_COLD_ENGINE_USER_LOOKUP_US: u64 = 5_000;

pub const SPEC_P99_ENGINE_TOKEN_ISSUANCE_US: u64 = 5_000;

pub const LOOPBACK_ENVELOPE_P99_US: u64 = 1_000;

pub const HTTP_BUDGET_P99_VALIDATE_US: u64 =
    SPEC_P99_ENGINE_TOKEN_VALIDATION_US + LOOPBACK_ENVELOPE_P99_US;

pub const HTTP_BUDGET_P99_SESSION_US: u64 =
    SPEC_P99_ENGINE_SESSION_LOOKUP_US + LOOPBACK_ENVELOPE_P99_US;

pub const HTTP_BUDGET_P99_USER_US: u64 = SPEC_P99_ENGINE_USER_LOOKUP_US + LOOPBACK_ENVELOPE_P99_US;

pub const HTTP_BUDGET_COLD_USER_US: u64 =
    SPEC_COLD_ENGINE_USER_LOOKUP_US + LOOPBACK_ENVELOPE_P99_US;

pub const HTTP_BUDGET_P99_ISSUANCE_US: u64 =
    SPEC_P99_ENGINE_TOKEN_ISSUANCE_US + LOOPBACK_ENVELOPE_P99_US;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub spec_engine_p99_us: u64,
    pub http_p99_us: u64,
}

#[must_use]
pub fn budget_for(journey_name: &str) -> Option<Budget> {
    let (engine, http) = match journey_name {
        "validate" => (
            SPEC_P99_ENGINE_TOKEN_VALIDATION_US,
            HTTP_BUDGET_P99_VALIDATE_US,
        ),
        "session_lookup" => (
            SPEC_P99_ENGINE_SESSION_LOOKUP_US,
            HTTP_BUDGET_P99_SESSION_US,
        ),
        "user_lookup" | "lookup_hot" => (SPEC_P99_ENGINE_USER_LOOKUP_US, HTTP_BUDGET_P99_USER_US),
        "lookup_cold" => (SPEC_COLD_ENGINE_USER_LOOKUP_US, HTTP_BUDGET_COLD_USER_US),
        "issuance" => (
            SPEC_P99_ENGINE_TOKEN_ISSUANCE_US,
            HTTP_BUDGET_P99_ISSUANCE_US,
        ),
        _ => return None,
    };
    Some(Budget {
        spec_engine_p99_us: engine,
        http_p99_us: http,
    })
}

pub const MAX_FAILURE_RATE: f64 = 0.05;

#[must_use]
pub fn within_budget(observed_p99_ms: usize, budget: Budget) -> bool {
    (observed_p99_ms as u64) * 1_000 <= budget.http_p99_us
}

#[must_use]
pub fn passes(observed_p99_ms: usize, failures: usize, requests: usize, budget: Budget) -> bool {
    within_budget(observed_p99_ms, budget) && failure_rate(failures, requests) <= MAX_FAILURE_RATE
}

#[must_use]
pub fn failure_rate(failures: usize, requests: usize) -> f64 {
    if requests == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        {
            failures as f64 / requests as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_constants_match_performance_budgets() {
        assert_eq!(SPEC_P99_ENGINE_TOKEN_VALIDATION_US, 500);
        assert_eq!(SPEC_P99_ENGINE_SESSION_LOOKUP_US, 100);
        assert_eq!(SPEC_P99_ENGINE_PERMISSION_CHECK_US, 200);
        assert_eq!(SPEC_P99_ENGINE_USER_LOOKUP_US, 200);
        assert_eq!(SPEC_P99_ENGINE_TOKEN_ISSUANCE_US, 5_000);
        assert_eq!(SPEC_COLD_ENGINE_USER_LOOKUP_US, 5_000);
    }

    #[test]
    fn http_budget_is_engine_plus_documented_envelope() {
        assert_eq!(
            HTTP_BUDGET_P99_VALIDATE_US,
            SPEC_P99_ENGINE_TOKEN_VALIDATION_US + LOOPBACK_ENVELOPE_P99_US
        );
        assert_eq!(HTTP_BUDGET_P99_VALIDATE_US, 1_500);
        assert_eq!(HTTP_BUDGET_P99_SESSION_US, 1_100);
        assert_eq!(HTTP_BUDGET_P99_USER_US, 1_200);
        assert_eq!(HTTP_BUDGET_P99_ISSUANCE_US, 6_000);
        assert_eq!(HTTP_BUDGET_COLD_USER_US, 6_000);
    }

    #[test]
    fn budget_lookup_maps_each_journey() {
        assert_eq!(
            budget_for("validate").unwrap().http_p99_us,
            HTTP_BUDGET_P99_VALIDATE_US
        );
        assert_eq!(
            budget_for("session_lookup").unwrap().spec_engine_p99_us,
            SPEC_P99_ENGINE_SESSION_LOOKUP_US
        );
        assert!(budget_for("user_lookup").is_some());
        assert!(budget_for("issuance").is_some());
    }

    #[test]
    fn tier_miss_lookups_carry_the_user_lookup_budget() {
        let hot = budget_for("lookup_hot").expect("lookup_hot must have a budget");
        assert_eq!(hot.spec_engine_p99_us, 200, "hot: {hot:?}");
        assert_eq!(hot.http_p99_us, 1_200, "hot: {hot:?}");

        let cold = budget_for("lookup_cold").expect("lookup_cold must have a budget");
        assert_eq!(cold.spec_engine_p99_us, 5_000, "cold: {cold:?}");
        assert_eq!(cold.http_p99_us, 6_000, "cold: {cold:?}");
    }

    #[test]
    fn compound_revoke_journey_has_no_atomic_budget() {
        assert!(budget_for("revoke").is_none());
        assert!(budget_for("revoke_mint").is_none());
        assert!(budget_for("revoke_revalidate").is_none());
        assert!(budget_for("something_unknown").is_none());
    }

    #[test]
    fn within_budget_passes_under_and_at_the_line() {
        let b = budget_for("validate").unwrap();
        assert!(within_budget(0, b));
        assert!(within_budget(1, b));
        assert!(!within_budget(2, b));
    }

    #[test]
    fn passes_requires_both_latency_and_low_failure_rate() {
        let b = budget_for("validate").unwrap();
        assert!(passes(1, 0, 1000, b));
        assert!(!passes(1, 1000, 1000, b));
        assert!(passes(1, 40, 1000, b));
        assert!(!passes(1, 60, 1000, b));
        assert!(!passes(5, 0, 1000, b));
    }

    #[test]
    fn failure_rate_handles_zero_requests() {
        assert_eq!(failure_rate(0, 0), 0.0);
        assert_eq!(failure_rate(5, 10), 0.5);
        assert_eq!(failure_rate(0, 10), 0.0);
    }

    #[test]
    fn within_budget_at_exact_line_passes() {
        let b = budget_for("session_lookup").unwrap();
        assert!(within_budget(1, b));
        assert!(!within_budget(2, b));
        let iss = budget_for("issuance").unwrap();
        assert!(within_budget(6, iss));
        assert!(!within_budget(7, iss));
    }
}
