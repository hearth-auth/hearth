#[derive(Debug, Clone, Copy, Default)]
pub(super) struct HeldSecondFactors {
    pub(super) totp: bool,
    pub(super) email_otp: bool,
    pub(super) webauthn: bool,
}

impl HeldSecondFactors {
    pub(super) fn any(self) -> bool {
        self.totp || self.email_otp || self.webauthn
    }

    pub(super) fn any_besides_webauthn(self) -> bool {
        self.totp || self.email_otp
    }

    pub(super) fn any_besides_email_otp(self) -> bool {
        self.totp || self.webauthn
    }
}
