use super::SignInStep::{Done, Enrol, NothingOffered, Prove, VerifyPasskeyUser};
use super::{FactorEnrolment, OfferedMethods, SecondFactor, SecondFactors, SignInStep};
use crate::identity::types::MfaProof::{EmailOtp, PasskeyPossession, Proved, ProvedWebAuthn};
use crate::identity::types::SignInMethod::{Federated, Inbox, Passkey, Password};
use crate::identity::types::{MfaProof, SignInMethod};

const NO_PROOF: MfaProof = MfaProof::None;
const PASSWORD: (SignInMethod, MfaProof) = (Password, NO_PROOF);
const FEDERATED: (SignInMethod, MfaProof) = (Federated, NO_PROOF);
const LINK: (SignInMethod, MfaProof) = (Inbox, NO_PROOF);
const KEY_ONLY: (SignInMethod, MfaProof) = (Passkey, PasskeyPossession);
const KEY_AND_PIN: (SignInMethod, MfaProof) = (Passkey, ProvedWebAuthn);

const ASK_TOTP: SignInStep = Prove(SecondFactor::Totp);
const ASK_OLD_TOTP: SignInStep = Prove(SecondFactor::WithdrawnTotp);
const ASK_OLD_KEY: SignInStep = Prove(SecondFactor::WithdrawnPasskey);
const ASK_EMAIL: SignInStep = Prove(SecondFactor::EmailOtp);
const ASK_KEY: SignInStep = Prove(SecondFactor::Passkey);
const SET_UP_TOTP: SignInStep = Enrol(FactorEnrolment::Totp);
const SET_UP_KEY: SignInStep = Enrol(FactorEnrolment::Passkey);

fn factors(offered: &str, enrolled: &str) -> SecondFactors {
    let list: Vec<String> = offered.split_whitespace().map(str::to_string).collect();
    let has = |name: &str| enrolled.split_whitespace().any(|x| x == name);
    SecondFactors {
        totp_enrolled: has("totp"),
        passkey_enrolled: has("webauthn"),
        email_otp_enrolled: has("email_otp"),
        offered: OfferedMethods::from_list((offered != "any").then_some(list.as_slice())),
        passkey_required: false,
        passkey_is_the_way_in: false,
    }
}

type Row = (
    &'static str,
    &'static str,
    (SignInMethod, MfaProof),
    SignInStep,
    SignInStep,
);

#[rustfmt::skip]
const TABLE: &[Row] = &[
    ("any", "", PASSWORD, Done, SET_UP_TOTP),
    ("any", "", FEDERATED, Done, SET_UP_TOTP),
    ("any", "", LINK, Done, SET_UP_TOTP),
    ("any", "webauthn", KEY_ONLY, Done, VerifyPasskeyUser),
    ("any", "webauthn", KEY_AND_PIN, Done, Done),

    ("any", "totp", PASSWORD, ASK_TOTP, ASK_TOTP),
    ("any", "totp", FEDERATED, ASK_TOTP, ASK_TOTP),
    ("any", "totp", LINK, ASK_TOTP, ASK_TOTP),
    ("any", "totp webauthn", KEY_ONLY, ASK_TOTP, ASK_TOTP),
    ("any", "totp webauthn", KEY_AND_PIN, Done, Done),
    ("any", "totp webauthn", PASSWORD, ASK_TOTP, ASK_TOTP),
    ("any", "totp email_otp", PASSWORD, ASK_TOTP, ASK_TOTP),
    ("any", "totp email_otp", LINK, ASK_TOTP, ASK_TOTP),

    ("any", "webauthn", PASSWORD, ASK_KEY, ASK_KEY),
    ("any", "webauthn", FEDERATED, ASK_KEY, ASK_KEY),
    ("any", "webauthn", LINK, ASK_KEY, ASK_KEY),
    ("any", "webauthn email_otp", PASSWORD, ASK_KEY, ASK_KEY),
    ("any", "webauthn email_otp", FEDERATED, ASK_KEY, ASK_KEY),
    ("any", "webauthn email_otp", LINK, ASK_KEY, ASK_KEY),
    ("any", "webauthn email_otp", KEY_ONLY, ASK_EMAIL, VerifyPasskeyUser),
    ("any", "webauthn email_otp", (Passkey, EmailOtp), Done, VerifyPasskeyUser),
    ("any", "webauthn email_otp", KEY_AND_PIN, Done, Done),

    ("any", "email_otp", PASSWORD, ASK_EMAIL, ASK_EMAIL),
    ("any", "email_otp", FEDERATED, ASK_EMAIL, ASK_EMAIL),
    ("any", "email_otp", (Password, EmailOtp), Done, SET_UP_TOTP),
    ("any", "email_otp", LINK, Done, SET_UP_TOTP),

    ("webauthn", "", PASSWORD, Done, SET_UP_KEY),
    ("webauthn", "", LINK, Done, SET_UP_KEY),
    ("webauthn email_otp", "email_otp", PASSWORD, ASK_EMAIL, ASK_EMAIL),
    ("webauthn email_otp", "email_otp", (Password, EmailOtp), Done, SET_UP_KEY),
    ("email_otp", "", PASSWORD, Done, NothingOffered),
    ("totp", "email_otp", PASSWORD, Done, SET_UP_TOTP),

    ("totp", "webauthn", PASSWORD, Done, ASK_OLD_KEY),
    ("totp", "webauthn", FEDERATED, Done, ASK_OLD_KEY),
    ("totp", "webauthn", LINK, Done, ASK_OLD_KEY),
    ("totp email_otp", "webauthn email_otp", PASSWORD, ASK_EMAIL, ASK_OLD_KEY),
    ("totp email_otp", "webauthn email_otp", LINK, Done, ASK_OLD_KEY),
    ("email_otp", "webauthn", PASSWORD, Done, NothingOffered),
    ("webauthn", "webauthn totp", KEY_AND_PIN, Done, Done),
    ("totp", "webauthn", KEY_ONLY, Done, VerifyPasskeyUser),
    ("totp", "webauthn", KEY_AND_PIN, Done, Done),

    ("webauthn", "totp webauthn", PASSWORD, ASK_KEY, ASK_KEY),
    ("webauthn", "totp webauthn", FEDERATED, ASK_KEY, ASK_KEY),
    ("webauthn", "totp webauthn", LINK, ASK_KEY, ASK_KEY),
    ("webauthn", "totp webauthn", KEY_ONLY, Done, VerifyPasskeyUser),
    ("webauthn email_otp", "totp email_otp", PASSWORD, ASK_EMAIL, ASK_OLD_TOTP),
    ("webauthn email_otp", "totp email_otp", LINK, Done, ASK_OLD_TOTP),
    ("webauthn", "totp", PASSWORD, ASK_OLD_TOTP, ASK_OLD_TOTP),
    ("webauthn", "totp", FEDERATED, ASK_OLD_TOTP, ASK_OLD_TOTP),
    ("webauthn", "totp", LINK, ASK_OLD_TOTP, ASK_OLD_TOTP),
    ("email_otp", "totp", PASSWORD, ASK_OLD_TOTP, ASK_OLD_TOTP),
];

#[test]
fn every_row_of_the_table_has_its_answer() {
    let wrong: Vec<String> = TABLE
        .iter()
        .flat_map(|(offered, enrolled, first, optional, required)| {
            [(false, *optional), (true, *required)].map(|(mfa_required, want)| {
                let got = factors(offered, enrolled).next_step(first.0, first.1, mfa_required);
                (got != want).then(|| {
                    format!(
                        "offered [{offered}], enrolled [{enrolled}], first {first:?}, \
                         required {mfa_required}: want {want:?}, got {got:?}"
                    )
                })
            })
        })
        .flatten()
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_realm_that_requires_passkeys_asks_for_one_with_a_pin() {
    let with = |enrolled: &str| SecondFactors {
        passkey_required: true,
        ..factors("any", enrolled)
    };
    for mfa_required in [false, true] {
        let step = |enrolled: &str, first: (SignInMethod, MfaProof)| {
            with(enrolled).next_step(first.0, first.1, mfa_required)
        };
        assert_eq!(step("", PASSWORD), SET_UP_KEY);
        assert_eq!(step("totp", PASSWORD), ASK_TOTP);
        assert_eq!(step("totp", (Password, Proved)), SET_UP_KEY);
        assert_eq!(step("totp webauthn", PASSWORD), ASK_KEY);
        assert_eq!(step("totp webauthn", (Password, Proved)), ASK_KEY);
        assert_eq!(step("totp webauthn", KEY_ONLY), VerifyPasskeyUser);
        assert_eq!(step("webauthn", KEY_ONLY), VerifyPasskeyUser);
        assert_eq!(step("webauthn", KEY_AND_PIN), Done);
    }
}

#[test]
fn mail_opens_a_passkey_realm_only_to_set_up_a_passkey() {
    let with = |enrolled: &str| SecondFactors {
        passkey_is_the_way_in: true,
        ..factors("totp", enrolled)
    };
    for mfa_required in [false, true] {
        let step = |enrolled: &str, first: (SignInMethod, MfaProof)| {
            with(enrolled).next_step(first.0, first.1, mfa_required)
        };
        assert_eq!(step("", LINK), SET_UP_KEY);
        assert_eq!(step("totp", LINK), ASK_TOTP);
        assert_eq!(step("totp", (Inbox, Proved)), SET_UP_KEY);
        assert_eq!(step("webauthn", LINK), ASK_KEY);
        assert_eq!(step("webauthn", KEY_AND_PIN), Done);
    }
    assert_eq!(with("").next_step(Federated, NO_PROOF, false), Done);

    let old_app = SecondFactors {
        passkey_is_the_way_in: true,
        ..factors("email_otp", "totp email_otp")
    };
    assert_eq!(old_app.next_step(Inbox, NO_PROOF, false), ASK_OLD_TOTP);
    assert_eq!(old_app.next_step(Inbox, Proved, false), SET_UP_KEY);
    assert_eq!(
        old_app.replacement_for_withdrawn_totp(false),
        Some(FactorEnrolment::Passkey)
    );
}

fn proof_after(factor: SecondFactor) -> Option<MfaProof> {
    match factor {
        SecondFactor::Totp => Some(Proved),
        SecondFactor::Passkey => Some(ProvedWebAuthn),
        SecondFactor::EmailOtp => Some(EmailOtp),
        SecondFactor::WithdrawnTotp | SecondFactor::WithdrawnPasskey => None,
    }
}

fn all_factors() -> impl Iterator<Item = SecondFactors> {
    (0u8..=255).map(|bits| {
        let bit = |n: u8| bits & (1 << n) != 0;
        SecondFactors {
            totp_enrolled: bit(0),
            passkey_enrolled: bit(1),
            email_otp_enrolled: bit(2),
            offered: OfferedMethods {
                totp: bit(3),
                passkey: bit(4),
                email_otp: bit(5),
            },
            passkey_required: bit(6),
            passkey_is_the_way_in: bit(7),
        }
    })
}

#[test]
fn a_proved_factor_is_never_followed_by_a_refusal() {
    for factors in all_factors() {
        for mfa_required in [false, true] {
            for (sign_in, start) in [PASSWORD, FEDERATED, LINK, KEY_ONLY, KEY_AND_PIN] {
                let mut proof = start;
                for _ in 0..4 {
                    let Prove(factor) = factors.next_step(sign_in, proof, mfa_required) else {
                        break;
                    };
                    let Some(next) = proof_after(factor) else {
                        break;
                    };
                    proof = next;
                }
                let end = factors.next_step(sign_in, proof, mfa_required);
                let nothing_to_enrol = factors.enrolment().is_none();
                let ended = match end {
                    Done | Enrol(_) => true,
                    Prove(SecondFactor::WithdrawnTotp | SecondFactor::WithdrawnPasskey) => true,
                    VerifyPasskeyUser => sign_in == Passkey,
                    NothingOffered => nothing_to_enrol,
                    Prove(_) => false,
                };
                assert!(
                    ended,
                    "{factors:?}, {sign_in:?}, required {mfa_required}: stuck at {end:?}"
                );
            }
        }
    }
}

#[test]
fn a_finished_sign_in_always_meets_the_rule_and_every_held_factor() {
    for factors in all_factors() {
        for mfa_required in [false, true] {
            for sign_in in [Password, Federated, Inbox, Passkey] {
                for proof in [
                    NO_PROOF,
                    EmailOtp,
                    PasskeyPossession,
                    Proved,
                    ProvedWebAuthn,
                ] {
                    if factors.next_step(sign_in, proof, mfa_required) != Done {
                        continue;
                    }
                    assert!(!mfa_required || proof.satisfies_mfa_required());
                    assert!(!factors.passkey_required || proof.satisfies_webauthn_required());
                    assert!(
                        !factors.totp() || proof.satisfies_mfa_required(),
                        "{factors:?} {sign_in:?} {proof:?} skipped TOTP"
                    );
                }
            }
        }
    }
}

#[test]
fn an_app_that_requires_mfa_never_loops_through_sign_in() {
    for factors in all_factors() {
        for (sign_in, start) in [PASSWORD, FEDERATED, LINK, KEY_ONLY, KEY_AND_PIN] {
            let mut proof = start;
            while let Prove(factor) = factors.next_step(sign_in, proof, false) {
                let Some(next) = proof_after(factor) else {
                    break;
                };
                proof = next;
            }
            if factors.next_step(sign_in, proof, false) != Done {
                continue;
            }
            let step = factors.next_step_for_app(sign_in, proof, false, true);
            assert!(
                !matches!(
                    step,
                    Prove(SecondFactor::Totp | SecondFactor::Passkey | SecondFactor::EmailOtp)
                ),
                "{factors:?} {sign_in:?} {proof:?}: a new sign-in ends in the same place"
            );
        }
    }
}

#[test]
fn a_proved_session_without_a_factor_left_sets_one_up() {
    let step =
        |enrolled: &str| factors("any", enrolled).next_step_for_app(Password, Proved, true, false);
    assert_eq!(step(""), SET_UP_TOTP);
    assert_eq!(step("email_otp"), SET_UP_TOTP);
    assert_eq!(step("totp"), Done);
    assert_eq!(
        factors("totp", "webauthn").next_step_for_app(Passkey, ProvedWebAuthn, true, false),
        Done
    );
}

#[test]
fn set_up_is_never_offered_while_a_held_factor_was_not_proved() {
    for factors in all_factors() {
        for (at_sign_in, for_app) in [(false, false), (true, false), (false, true)] {
            for sign_in in [Password, Federated, Inbox, Passkey] {
                for proof in [NO_PROOF, EmailOtp, PasskeyPossession] {
                    let opened_by_key = sign_in == Passkey || proof == PasskeyPossession;
                    let unproved =
                        factors.totp_enrolled || (factors.passkey_enrolled && !opened_by_key);
                    for step in [
                        factors.next_step(sign_in, proof, at_sign_in),
                        factors.next_step_for_app(sign_in, proof, at_sign_in, for_app),
                    ] {
                        assert!(
                            !(unproved && matches!(step, Enrol(_))),
                            "{factors:?} {sign_in:?} {proof:?} sign-in {at_sign_in} app {for_app}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn an_app_asks_for_a_withdrawn_factor_before_set_up() {
    let step = |offered: &str, enrolled: &str, first: (SignInMethod, MfaProof)| {
        factors(offered, enrolled).next_step_for_app(first.0, first.1, false, true)
    };
    let mailed = "webauthn email_otp";
    assert_eq!(step(mailed, "totp email_otp", LINK), ASK_OLD_TOTP);
    assert_eq!(
        step(mailed, "totp email_otp", (Password, EmailOtp)),
        ASK_OLD_TOTP
    );
    assert_eq!(step("totp", "webauthn", PASSWORD), ASK_OLD_KEY);
    assert_eq!(step("totp", "webauthn", LINK), ASK_OLD_KEY);
    assert_eq!(step("email_otp", "webauthn", PASSWORD), NothingOffered);
}

#[test]
fn a_sign_in_is_refused_only_where_no_offered_method_meets_the_requirement() {
    for factors in all_factors() {
        for mfa_required in [false, true] {
            let offered = factors.offered;
            let can_be_met = if factors.passkey() {
                true
            } else if factors.passkey_required {
                offered.passkey
            } else if mfa_required {
                offered.totp || offered.passkey
            } else {
                offered.totp
                    || offered.passkey
                    || offered.email_otp
                    || !factors.totp_enrolled
                    || (factors.passkey_is_the_way_in && !factors.passkey_enrolled)
            };
            let meets = !factors.passkey_required && factors.totp()
                || factors.passkey()
                || !factors.passkey_required && !mfa_required && factors.email_otp();
            for (sign_in, mut proof) in [PASSWORD, FEDERATED] {
                let first = factors.next_step(sign_in, proof, mfa_required);
                let mut end = first;
                while let Prove(factor) = end {
                    let Some(next) = proof_after(factor) else {
                        break;
                    };
                    proof = next;
                    end = factors.next_step(sign_in, proof, mfa_required);
                }
                let refused = match end {
                    NothingOffered => true,
                    Prove(SecondFactor::WithdrawnTotp) => factors
                        .replacement_for_withdrawn_totp(mfa_required)
                        .is_none(),
                    Prove(SecondFactor::WithdrawnPasskey) => factors.enrolment().is_none(),
                    _ => false,
                };
                let case = format!("{factors:?} {sign_in:?} required {mfa_required}: {end:?}");
                assert_eq!(refused, !can_be_met, "{case}");
                if meets {
                    assert!(matches!(first, Prove(_)), "a held factor is used: {case}");
                    assert_eq!(end, Done, "{case}");
                }
            }
        }
    }
}

#[test]
fn a_person_chooses_between_an_app_and_a_passkey_only_where_both_count() {
    let choice = |offered, enrolled| factors(offered, enrolled).passkey_instead_of_code(Password);
    assert!(choice("any", "totp webauthn"));
    assert!(!choice("any", "totp"));
    assert!(!choice("any", "webauthn"));
    assert!(!choice("totp", "totp webauthn"));
    assert!(!choice("webauthn", "totp webauthn"));
    assert!(!factors("any", "totp webauthn").passkey_instead_of_code(Passkey));
    let only_a_passkey_counts = SecondFactors {
        passkey_required: true,
        ..factors("any", "totp webauthn")
    };
    assert!(!only_a_passkey_counts.passkey_instead_of_code(Password));

    let set_up = |offered, enrolled| factors(offered, enrolled).passkey_instead_of_new_app();
    assert!(set_up("any", ""));
    assert!(set_up("totp webauthn", ""));
    assert!(!set_up("totp", ""));
    assert!(!set_up("webauthn", ""), "a passkey is the only way there");
    assert!(!set_up("any", "webauthn"));
}

#[test]
fn only_a_bare_password_owes_a_mailed_code_before_the_first_factor() {
    for (enrolled, (sign_in, proof), owed) in [
        ("", PASSWORD, true),
        ("email_otp", PASSWORD, true),
        ("", (SignInMethod::Unknown, NO_PROOF), true),
        ("", (Password, EmailOtp), false),
        ("", (Password, Proved), false),
        ("", LINK, false),
        ("", FEDERATED, false),
        ("", (Passkey, NO_PROOF), false),
        ("totp", PASSWORD, false),
        ("webauthn", PASSWORD, false),
    ] {
        for offered in ["any", "email_otp"] {
            let factors = factors(offered, enrolled);
            let answer = factors.mailed_code_before_set_up(sign_in, proof);
            assert_eq!(answer, owed, "{offered} {enrolled:?} {sign_in:?} {proof:?}");
        }
    }
}
