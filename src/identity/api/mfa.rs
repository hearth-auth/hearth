use crate::core::{RealmId, SessionId, UserId};
use crate::identity::{
    email, AuthenticationOptions, ClientExtensionResults, CompleteAuthenticationParams,
    IdentityError, MailedCodeUse, RegistrationOptions, SecondFactors, SignedIn, TotpEnrollment,
    WebAuthnAuthResult, WebAuthnCredentialInfo,
};

pub trait MfaEngine: Send + Sync {
    fn mfa_lockout_remaining(&self, realm_id: &RealmId, user_id: &UserId) -> std::time::Duration;

    fn enroll_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<TotpEnrollment, IdentityError> {
        self.enroll_totp_in_session(realm_id, user_id, None)
    }

    fn enroll_totp_in_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session: Option<&SessionId>,
    ) -> Result<TotpEnrollment, IdentityError>;

    #[cfg(feature = "dev-endpoints")]
    fn dev_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError>;

    fn verify_totp_enrollment(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError>;

    fn start_totp_replacement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn pending_totp_replacement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<TotpEnrollment>, IdentityError>;

    fn confirm_totp_replacement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        access_generation: uuid::Uuid,
        code: &str,
    ) -> Result<uuid::Uuid, IdentityError>;

    fn verify_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError>;

    fn verify_recovery_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError>;

    fn disable_mfa(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError>;

    fn mfa_enabled(&self, realm_id: &RealmId, user_id: &UserId) -> Result<bool, IdentityError>;

    fn second_factors(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<SecondFactors, IdentityError>;

    fn verify_withdrawn_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError>;

    fn claim_second_factor_guess(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn record_second_factor_failure(&self, realm_id: &RealmId, user_id: &UserId);

    fn clear_second_factor_failures(&self, realm_id: &RealmId, user_id: &UserId);

    fn burn_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<(), IdentityError>;

    fn is_mfa_nonce_burned(&self, realm_id: &RealmId, nonce: &str) -> Result<bool, IdentityError>;

    fn redeem_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<bool, IdentityError>;

    fn regenerate_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<String>, IdentityError>;

    fn load_pending_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session: Option<&SessionId>,
    ) -> Result<Option<Vec<String>>, IdentityError>;

    fn load_pending_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session: Option<&SessionId>,
    ) -> Result<Option<String>, IdentityError>;

    fn start_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        options: &RegistrationOptions,
    ) -> Result<Vec<u8>, IdentityError>;

    fn start_webauthn_registration_under(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        access_generation: uuid::Uuid,
        options: &RegistrationOptions,
    ) -> Result<Vec<u8>, IdentityError>;

    fn complete_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &ClientExtensionResults,
    ) -> Result<WebAuthnCredentialInfo, IdentityError>;

    fn complete_webauthn_registration_user_verified(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &ClientExtensionResults,
    ) -> Result<WebAuthnCredentialInfo, IdentityError>;

    fn start_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        options: &AuthenticationOptions,
    ) -> Result<Vec<u8>, IdentityError>;

    fn complete_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        params: CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError>;

    fn complete_webauthn_second_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        params: CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError>;

    fn sign_in_with_passkey(
        &self,
        realm_id: &RealmId,
        params: CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError>;

    fn list_webauthn_credentials(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<WebAuthnCredentialInfo>, IdentityError>;

    fn revoke_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), IdentityError>;

    fn remove_own_passkey(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), IdentityError>;

    fn rename_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
        name: &str,
    ) -> Result<(), IdentityError>;

    fn passkey_prompt_due(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        signed_in: SignedIn,
    ) -> Result<bool, IdentityError>;

    fn dismiss_passkey_prompt(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn issue_email_otp(
        &self,
        realm_id: &RealmId,
        email: &str,
        otp_hmac_key_bytes: &[u8],
        email_service: &email::EmailService,
        purpose: MailedCodeUse,
        now_unix_ts: u64,
    ) -> Result<String, IdentityError>;

    fn verify_email_otp(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        email: &str,
        candidate_code: &str,
        otp_hmac_key_bytes: &[u8],
        purpose: MailedCodeUse,
        now_unix_ts: u64,
    ) -> Result<(), IdentityError>;
}
