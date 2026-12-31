use crate::core::Timestamp;
use crate::identity::{PasskeyPrompt, RealmConfig, SecondFactors, SignInMethod, SignedIn};

const DAY_MICROS: i64 = 86_400 * 1_000_000;

pub(crate) fn prompt_due(
    config: &RealmConfig,
    factors: SecondFactors,
    has_password: bool,
    signed_in: SignedIn,
    dismissed: Option<Timestamp>,
    now: Timestamp,
) -> bool {
    let can_enrol = config.allows_auth_method("passkey") && factors.passkey_offered();
    let proved_all_it_holds = if factors.holds_totp() {
        signed_in.proof.satisfies_mfa_required()
    } else {
        signed_in.sign_in == SignInMethod::Password || !has_password
    };
    can_enrol
        && proved_all_it_holds
        && !factors.passkey_is_required()
        && !factors.holds_passkey()
        && !matches!(
            signed_in.sign_in,
            SignInMethod::Passkey | SignInMethod::Unknown
        )
        && signed_in.is_recent(now)
        && match config.passkey_prompt {
            Some(PasskeyPrompt::EveryLogin) => true,
            Some(PasskeyPrompt::Interval { days }) => dismissed.is_none_or(|at| {
                let age = now.as_micros().saturating_sub(at.as_micros());
                age >= i64::from(days).saturating_mul(DAY_MICROS)
            }),
            Some(PasskeyPrompt::Off) | None => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{AuthTime, MfaProof, OfferedMethods};

    const NOW: i64 = 1_000 * DAY_MICROS;

    struct Case {
        config: RealmConfig,
        factors: SecondFactors,
        has_password: bool,
        signed_in: SignedIn,
        dismissed: Option<Timestamp>,
    }

    fn signed_in_at(micros: i64, auth_time: AuthTime) -> SignedIn {
        let at = Timestamp::from_micros(micros);
        SignedIn::through(at, auth_time, MfaProof::None, SignInMethod::Password)
    }

    impl Case {
        fn password_user() -> Self {
            Self {
                config: RealmConfig {
                    passkey_prompt: Some(PasskeyPrompt::EveryLogin),
                    ..RealmConfig::default()
                },
                factors: SecondFactors {
                    offered: OfferedMethods::from_list(None),
                    ..SecondFactors::default()
                },
                has_password: true,
                signed_in: signed_in_at(NOW, AuthTime::AtSignIn),
                dismissed: None,
            }
        }

        fn with(change: impl FnOnce(&mut Self)) -> bool {
            let mut case = Self::password_user();
            change(&mut case);
            prompt_due(
                &case.config,
                case.factors,
                case.has_password,
                case.signed_in,
                case.dismissed,
                Timestamp::from_micros(NOW),
            )
        }
    }

    fn days_ago(days: i64) -> Timestamp {
        Timestamp::from_micros(NOW - days * DAY_MICROS)
    }

    #[test]
    fn a_password_user_without_a_passkey_sees_the_prompt() {
        assert!(Case::with(|_| {}));
    }

    #[test]
    fn a_realm_with_the_prompt_off_or_not_set_shows_none() {
        assert!(!Case::with(
            |c| c.config.passkey_prompt = Some(PasskeyPrompt::Off)
        ));
        assert!(!Case::with(|c| c.config.passkey_prompt = None));
    }

    #[test]
    fn a_realm_that_does_not_take_passkeys_shows_none() {
        let password_only = Some(vec!["password".to_string()]);
        let both = Some(vec!["password".to_string(), "passkey".to_string()]);
        assert!(!Case::with(
            |c| c.config.allowed_auth_methods = password_only
        ));
        assert!(Case::with(|c| c.config.allowed_auth_methods = both));
        assert!(!Case::with(|c| {
            c.factors.offered = OfferedMethods::from_list(Some(&["totp".to_string()]));
        }));
    }

    #[test]
    fn a_realm_that_forces_passkeys_shows_none() {
        assert!(!Case::with(|c| c.factors.passkey_required = true));
    }

    #[test]
    fn a_passkey_sign_in_and_an_account_with_a_passkey_see_none() {
        assert!(!Case::with(|c| c.signed_in.sign_in = SignInMethod::Passkey));
        assert!(!Case::with(|c| c.factors.passkey_enrolled = true));
    }

    #[test]
    fn a_totp_account_sees_it_only_when_the_sign_in_proved_the_code() {
        assert!(!Case::with(|c| c.factors.totp_enrolled = true));
        assert!(!Case::with(|c| {
            c.factors.totp_enrolled = true;
            c.signed_in.proof = MfaProof::EmailOtp;
        }));
        assert!(Case::with(|c| {
            c.factors.totp_enrolled = true;
            c.signed_in.proof = MfaProof::Proved;
        }));
    }

    #[test]
    fn a_sign_in_without_the_password_of_the_account_sees_none() {
        for sign_in in [SignInMethod::Inbox, SignInMethod::Federated] {
            assert!(!Case::with(|c| c.signed_in.sign_in = sign_in));
            assert!(Case::with(|c| {
                c.signed_in.sign_in = sign_in;
                c.has_password = false;
            }));
        }
    }

    #[test]
    fn a_sign_in_of_unknown_kind_sees_none() {
        assert!(!Case::with(|c| {
            c.signed_in.sign_in = SignInMethod::Unknown;
            c.has_password = false;
        }));
    }

    #[test]
    fn an_old_sign_in_sees_none() {
        let at_sign_in = |s: i64| signed_in_at(NOW - s * 1_000_000, AuthTime::AtSignIn);
        assert!(Case::with(|c| c.signed_in = at_sign_in(300)));
        assert!(!Case::with(|c| c.signed_in = at_sign_in(301)));
    }

    #[test]
    fn an_old_sign_in_at_the_provider_sees_none() {
        let long_ago = AuthTime::AtProvider(Timestamp::from_micros(NOW - 301 * 1_000_000));
        assert!(!Case::with(|c| {
            c.has_password = false;
            c.signed_in = signed_in_at(NOW, long_ago);
            c.signed_in.sign_in = SignInMethod::Federated;
        }));
    }

    #[test]
    fn an_interval_waits_its_days_after_a_dismissal() {
        let after = |dismissed| {
            Case::with(|c| {
                c.config.passkey_prompt = Some(PasskeyPrompt::Interval { days: 7 });
                c.dismissed = dismissed;
            })
        };
        assert!(after(None));
        assert!(!after(Some(days_ago(6))));
        assert!(after(Some(days_ago(7))));
    }

    #[test]
    fn every_login_asks_again_after_a_dismissal() {
        assert!(Case::with(|c| c.dismissed = Some(days_ago(0))));
    }
}
