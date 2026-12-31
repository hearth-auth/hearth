use crate::identity::types::{MfaProof, SignInMethod};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondFactor {
    Totp,
    WithdrawnTotp,
    WithdrawnPasskey,
    EmailOtp,
    Passkey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactorEnrolment {
    Totp,
    Passkey,
    EmailOtp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInStep {
    Done,
    Prove(SecondFactor),
    VerifyPasskeyUser,
    Enrol(FactorEnrolment),
    NothingOffered,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OfferedMethods {
    pub totp: bool,
    pub passkey: bool,
    pub email_otp: bool,
}

impl OfferedMethods {
    #[must_use]
    pub fn from_list(methods: Option<&[String]>) -> Self {
        let offers = |name: &str| methods.is_none_or(|m| m.iter().any(|x| x == name));
        Self {
            totp: offers("totp"),
            passkey: offers("webauthn"),
            email_otp: offers("email_otp"),
        }
    }

    #[must_use]
    pub fn set_up_for_mfa(self, passkey_required: bool) -> Option<FactorEnrolment> {
        if passkey_required {
            return self.passkey.then_some(FactorEnrolment::Passkey);
        }
        if self.totp {
            Some(FactorEnrolment::Totp)
        } else if self.passkey {
            Some(FactorEnrolment::Passkey)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecondFactors {
    pub(crate) totp_enrolled: bool,
    pub(crate) passkey_enrolled: bool,
    pub(crate) email_otp_enrolled: bool,
    pub(crate) offered: OfferedMethods,
    pub(crate) passkey_required: bool,
    pub(crate) passkey_is_the_way_in: bool,
}

impl SecondFactors {
    #[must_use]
    pub fn totp(self) -> bool {
        self.totp_enrolled && self.offered.totp
    }

    #[must_use]
    pub fn withdrawn_totp(self) -> bool {
        self.totp_enrolled && !self.offered.totp
    }

    #[must_use]
    pub fn holds_totp(self) -> bool {
        self.totp_enrolled
    }

    #[must_use]
    pub fn holds_passkey(self) -> bool {
        self.passkey_enrolled
    }

    #[must_use]
    pub fn passkey(self) -> bool {
        self.passkey_enrolled && (self.offered.passkey || self.passkey_is_the_way_in)
    }

    #[must_use]
    pub fn email_otp(self) -> bool {
        self.email_otp_enrolled && self.offered.email_otp
    }

    #[must_use]
    pub fn passkey_offered(self) -> bool {
        self.offered.passkey
    }

    #[must_use]
    pub fn passkey_is_required(self) -> bool {
        self.passkey_required
    }

    #[must_use]
    pub fn email_otp_offered(self) -> bool {
        self.offered.email_otp
    }

    #[must_use]
    pub fn next_step(
        self,
        sign_in: SignInMethod,
        proof: MfaProof,
        mfa_required: bool,
    ) -> SignInStep {
        let only_a_pin_helps = self.passkey_required || (mfa_required && !self.totp());
        if only_a_pin_helps && opened_by_a_passkey(sign_in, proof) {
            return SignInStep::VerifyPasskeyUser;
        }
        if let Some(factor) = self.owed(sign_in, proof, mfa_required) {
            return SignInStep::Prove(factor);
        }
        if self.lacks_the_way_in(sign_in) {
            return if self.withdrawn_totp() && !proof.satisfies_mfa_required() {
                SignInStep::Prove(SecondFactor::WithdrawnTotp)
            } else {
                SignInStep::Enrol(FactorEnrolment::Passkey)
            };
        }
        if self.policy_met(proof, mfa_required) {
            return SignInStep::Done;
        }
        self.set_up()
    }

    #[must_use]
    pub fn lacks_the_way_in(self, sign_in: SignInMethod) -> bool {
        self.passkey_is_the_way_in && !self.passkey_enrolled && sign_in == SignInMethod::Inbox
    }

    #[must_use]
    pub fn passkey_instead_of_code(self, sign_in: SignInMethod) -> bool {
        self.totp() && self.passkey() && !self.passkey_required && sign_in != SignInMethod::Passkey
    }

    #[must_use]
    pub fn passkey_instead_of_new_app(self) -> bool {
        self.enrolment() == Some(FactorEnrolment::Totp)
            && self.offered.passkey
            && !self.passkey_enrolled
    }

    #[must_use]
    pub fn owed(
        self,
        sign_in: SignInMethod,
        proof: MfaProof,
        mfa_required: bool,
    ) -> Option<SecondFactor> {
        let passkey = self.passkey() && !opened_by_a_passkey(sign_in, proof);
        match proof {
            MfaProof::ProvedWebAuthn => return None,
            MfaProof::Proved => {
                return (self.passkey_required && self.passkey()).then_some(SecondFactor::Passkey)
            }
            MfaProof::None | MfaProof::EmailOtp | MfaProof::PasskeyPossession => {}
        }
        if passkey && self.passkey_required {
            return Some(SecondFactor::Passkey);
        }
        if self.totp() {
            return Some(SecondFactor::Totp);
        }
        if passkey {
            return Some(SecondFactor::Passkey);
        }
        let strict = mfa_required || self.passkey_required;
        if self.withdrawn_totp() && !self.passkey() && (strict || !self.email_otp()) {
            return Some(SecondFactor::WithdrawnTotp);
        }
        if strict {
            if let Some(factor) = self.withdrawn_before_set_up(sign_in, proof) {
                return Some(factor);
            }
        }
        let email_adds_proof = sign_in != SignInMethod::Inbox && proof != MfaProof::EmailOtp;
        (self.email_otp() && email_adds_proof).then_some(SecondFactor::EmailOtp)
    }

    #[must_use]
    pub fn withdrawn_before_set_up(
        self,
        sign_in: SignInMethod,
        proof: MfaProof,
    ) -> Option<SecondFactor> {
        if proof.satisfies_mfa_required() || self.enrolment().is_none() {
            return None;
        }
        if self.withdrawn_totp() {
            return Some(SecondFactor::WithdrawnTotp);
        }
        let passkey = self.passkey_enrolled && !self.passkey();
        (passkey && !opened_by_a_passkey(sign_in, proof)).then_some(SecondFactor::WithdrawnPasskey)
    }

    #[must_use]
    pub fn mailed_code_before_set_up(self, sign_in: SignInMethod, proof: MfaProof) -> bool {
        let only_a_password = proof == MfaProof::None
            && matches!(sign_in, SignInMethod::Password | SignInMethod::Unknown);
        only_a_password && !self.totp_enrolled && !self.passkey_enrolled
    }

    #[must_use]
    pub fn next_step_for_app(
        self,
        sign_in: SignInMethod,
        proof: MfaProof,
        sign_in_requires_mfa: bool,
        app_requires_mfa: bool,
    ) -> SignInStep {
        let mfa_required = sign_in_requires_mfa || app_requires_mfa;
        if self.policy_met(proof, mfa_required) {
            let none_left = (mfa_required || self.passkey_required) && !self.enrolled_for_mfa();
            return if none_left {
                self.set_up()
            } else {
                SignInStep::Done
            };
        }
        match self.next_step(sign_in, proof, sign_in_requires_mfa) {
            SignInStep::Done if opened_by_a_passkey(sign_in, proof) => {
                SignInStep::VerifyPasskeyUser
            }
            SignInStep::Done => self
                .withdrawn_before_set_up(sign_in, proof)
                .map_or_else(|| self.set_up(), SignInStep::Prove),
            step => step,
        }
    }

    fn enrolled_for_mfa(self) -> bool {
        self.passkey_enrolled || (self.totp_enrolled && !self.passkey_required)
    }

    fn set_up(self) -> SignInStep {
        self.enrolment()
            .map_or(SignInStep::NothingOffered, SignInStep::Enrol)
    }

    #[must_use]
    pub fn holds_a_factor_beside(self, sign_in: SignInMethod, proof: MfaProof) -> bool {
        let passkey = self.passkey() && !opened_by_a_passkey(sign_in, proof);
        passkey || (self.totp() && !self.passkey_required)
    }

    fn policy_met(self, proof: MfaProof, mfa_required: bool) -> bool {
        (!mfa_required || proof.satisfies_mfa_required())
            && (!self.passkey_required || proof.satisfies_webauthn_required())
    }

    #[must_use]
    pub fn enrolment(self) -> Option<FactorEnrolment> {
        self.offered.set_up_for_mfa(self.passkey_required)
    }

    #[must_use]
    pub fn replacement_for_withdrawn_totp(self, mfa_required: bool) -> Option<FactorEnrolment> {
        self.enrolment().or_else(|| {
            if mfa_required || self.passkey_required {
                None
            } else if self.passkey_is_the_way_in && !self.passkey_enrolled {
                Some(FactorEnrolment::Passkey)
            } else {
                self.offered.email_otp.then_some(FactorEnrolment::EmailOtp)
            }
        })
    }
}

fn opened_by_a_passkey(sign_in: SignInMethod, proof: MfaProof) -> bool {
    match proof {
        MfaProof::PasskeyPossession => true,
        MfaProof::None | MfaProof::EmailOtp => sign_in == SignInMethod::Passkey,
        MfaProof::Proved | MfaProof::ProvedWebAuthn => false,
    }
}

#[cfg(test)]
mod tests;
