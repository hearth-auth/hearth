use crate::core::{ImportOutcome, RealmId, SessionId, Timestamp, UserId};
use crate::identity::{
    ra_token, IdentityError, JwksDocument, MfaProof, RealmConfig, RequiredAction, SignInMethod,
};

pub trait KeyEngine: Send + Sync {
    fn realm_jwks(&self, realm_id: &RealmId) -> Result<JwksDocument, IdentityError>;

    fn generate_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<RequiredAction>,
        oidc_params: ra_token::OidcParams,
        access_generation: uuid::Uuid,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError>;

    fn generate_browser_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<RequiredAction>,
        return_to: Option<String>,
        mfa_proof: MfaProof,
        inbox_first_factor: bool,
        sign_in: SignInMethod,
        access_generation: uuid::Uuid,
        old_factor_proved: bool,
        replaces: Option<(SessionId, RealmId)>,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError>;

    fn validate_ra_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        now: Timestamp,
    ) -> Result<ra_token::RaClaims, ra_token::RaTokenError>;

    fn consume_required_action_flow(
        &self,
        realm_id: &RealmId,
        claims: &ra_token::RaClaims,
    ) -> Result<(), IdentityError>;

    fn rotate_realm_signing_key(
        &self,
        realm_id: &RealmId,
        grace_period_secs: u64,
    ) -> Result<(), IdentityError>;

    fn jwks(&self) -> JwksDocument;

    fn import_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn preview_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn check_archived_realm_keys(
        &self,
        realm_id: &RealmId,
        signing_key_pkcs8: Option<&[u8]>,
        id_token_rsa_pkcs8: Option<&[u8]>,
    ) -> Result<(), IdentityError>;

    fn restorable_realm_settings(&self, config: &RealmConfig)
        -> Result<RealmConfig, IdentityError>;
}
