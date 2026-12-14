use serde::{Deserialize, Serialize};

use crate::core::{ClientId, RealmId, Timestamp};
use crate::identity::MfaSetting;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientTrustLevel {
    #[default]
    FirstParty,
    ThirdParty,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdTokenSigningAlg {
    #[default]
    #[serde(rename = "EdDSA")]
    EdDsa,
    #[serde(rename = "RS256")]
    Rs256,
}

impl IdTokenSigningAlg {
    pub const SUPPORTED: [Self; 2] = [Self::Rs256, Self::EdDsa];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Rs256 => "RS256",
        }
    }

    pub fn parse(value: &str) -> Result<Self, crate::identity::IdentityError> {
        Self::SUPPORTED
            .into_iter()
            .find(|alg| alg.as_str() == value)
            .ok_or_else(|| crate::identity::IdentityError::InvalidInput {
                reason: "unsupported id_token_signed_response_alg; supported values are RS256 \
                         and EdDSA"
                    .to_string(),
            })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum ApplicationStatus {
    #[default]
    Active,
    Archived,
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub authorization_code_ttl_secs: i64,

    pub issuer: String,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            authorization_code_ttl_secs: 60,
            issuer: "https://hearth.local".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RegisterClientRequest {
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub client_secret: Option<String>,
    pub generated_client_secret: Option<GeneratedClientSecret>,
    pub grant_types: Vec<String>,
    pub require_consent: bool,
    pub client_logo_url: Option<String>,
    pub slug: Option<String>,
    pub trust_level: ClientTrustLevel,
    pub declared_scopes: Vec<String>,
    pub consent_spans_orgs: bool,
    pub access_token_authorization: AccessTokenAuthorization,
    pub jwks: Option<String>,
    pub jwks_uri: Option<String>,
    pub id_token_signed_response_alg: Option<String>,
    pub dpop_bound_access_tokens: bool,
    pub mfa_required: Option<bool>,
    pub cors_origins: Vec<String>,
    pub require_pkce: bool,
}

impl Default for RegisterClientRequest {
    fn default() -> Self {
        Self {
            client_name: String::new(),
            redirect_uris: Vec::new(),
            cors_origins: Vec::new(),
            client_secret: None,
            generated_client_secret: None,
            grant_types: Vec::new(),
            require_consent: true,
            client_logo_url: None,
            slug: None,
            trust_level: ClientTrustLevel::ThirdParty,
            declared_scopes: Vec::new(),
            consent_spans_orgs: false,
            access_token_authorization: AccessTokenAuthorization::Embedded,
            jwks: None,
            jwks_uri: None,
            id_token_signed_response_alg: None,
            dpop_bound_access_tokens: false,
            mfa_required: None,
            require_pkce: true,
        }
    }
}

impl RegisterClientRequest {
    pub fn apply_token_endpoint_auth_method(
        &mut self,
        method: Option<&str>,
    ) -> Result<(), crate::identity::IdentityError> {
        let refuse = |reason: &str| {
            Err(crate::identity::IdentityError::InvalidInput {
                reason: reason.to_string(),
            })
        };
        if self.client_secret.is_some() {
            return refuse(
                "client_secret must not be supplied: Hearth generates the secret of a \
                 client_secret_basic or client_secret_post client and returns it once",
            );
        }
        let Some(method) = method else {
            return Ok(());
        };
        if !matches!(
            method,
            "client_secret_basic" | "client_secret_post" | "private_key_jwt" | "none"
        ) {
            return refuse(
                "token_endpoint_auth_method must be client_secret_basic, client_secret_post, \
                 private_key_jwt or none",
            );
        }
        match method {
            "client_secret_basic" | "client_secret_post" => {
                self.generated_client_secret = Some(GeneratedClientSecret::generate());
            }
            "private_key_jwt" if self.jwks.is_none() => {
                return refuse("private_key_jwt requires the client's public keys in jwks");
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct GeneratedClientSecret(zeroize::Zeroizing<String>);

impl GeneratedClientSecret {
    pub const ENTROPY_BYTES: usize = 32;

    #[must_use]
    pub fn generate() -> Self {
        use base64::Engine as _;
        use rand_core::RngCore as _;
        let mut bytes = zeroize::Zeroizing::new([0u8; Self::ENTROPY_BYTES]);
        rand_core::OsRng.fill_bytes(bytes.as_mut());
        Self(zeroize::Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes.as_ref()),
        ))
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for GeneratedClientSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GeneratedClientSecret(<redacted>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccessTokenAuthorization {
    #[default]
    Embedded,
    Introspection,
    Decision,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthClient {
    client_id: ClientId,
    client_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    slug: String,
    redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cors_origins: Vec<String>,
    created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_secret_hash: Option<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default = "default_require_consent")]
    require_consent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_logo_url: Option<String>,
    #[serde(default)]
    trust_level: ClientTrustLevel,
    #[serde(default)]
    declared_scopes: Vec<String>,
    #[serde(default)]
    consent_spans_orgs: bool,
    #[serde(default)]
    status: ApplicationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backchannel_logout_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    frontchannel_logout_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    assertion_public_key: Option<String>,
    #[serde(default)]
    access_token_authorization: AccessTokenAuthorization,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jwks: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jwks_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id_token_signed_response_alg: Option<IdTokenSigningAlg>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dpop_bound_access_tokens: bool,
    #[serde(default, skip_serializing_if = "mfa_setting_is_unset")]
    mfa_required: MfaSetting,
    #[serde(default)]
    grant_types_enforced: bool,
    #[serde(default = "default_require_pkce")]
    require_pkce: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn mfa_setting_is_unset(setting: &MfaSetting) -> bool {
    *setting == MfaSetting::default()
}

fn default_require_pkce() -> bool {
    true
}

fn default_require_consent() -> bool {
    true
}

pub const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";
pub const GRANT_REFRESH_TOKEN: &str = "refresh_token";
pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";

pub fn default_grant_types() -> Vec<String> {
    vec![
        GRANT_AUTHORIZATION_CODE.to_string(),
        GRANT_REFRESH_TOKEN.to_string(),
    ]
}

impl OAuthClient {
    pub(crate) fn new(
        client_id: ClientId,
        client_name: String,
        redirect_uris: Vec<String>,
        created_at: Timestamp,
    ) -> Self {
        Self {
            client_id,
            client_name,
            slug: String::new(),
            redirect_uris,
            cors_origins: Vec::new(),
            created_at,
            client_secret_hash: None,
            grant_types: vec!["authorization_code".to_string()],
            require_consent: true,
            client_logo_url: None,
            trust_level: ClientTrustLevel::FirstParty,
            declared_scopes: Vec::new(),
            consent_spans_orgs: false,
            status: ApplicationStatus::Active,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            post_logout_redirect_uris: Vec::new(),
            assertion_public_key: None,
            access_token_authorization: AccessTokenAuthorization::Embedded,
            jwks: None,
            jwks_uri: None,
            id_token_signed_response_alg: Some(IdTokenSigningAlg::EdDsa),
            dpop_bound_access_tokens: false,
            mfa_required: MfaSetting::default(),
            grant_types_enforced: true,
            require_pkce: true,
        }
    }

    pub(crate) fn new_confidential(
        client_id: ClientId,
        client_name: String,
        redirect_uris: Vec<String>,
        created_at: Timestamp,
        client_secret_hash: String,
        grant_types: Vec<String>,
    ) -> Self {
        Self {
            client_id,
            client_name,
            slug: String::new(),
            redirect_uris,
            cors_origins: Vec::new(),
            created_at,
            client_secret_hash: Some(client_secret_hash),
            grant_types,
            require_consent: true,
            client_logo_url: None,
            trust_level: ClientTrustLevel::FirstParty,
            declared_scopes: Vec::new(),
            consent_spans_orgs: false,
            status: ApplicationStatus::Active,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            post_logout_redirect_uris: Vec::new(),
            assertion_public_key: None,
            access_token_authorization: AccessTokenAuthorization::Embedded,
            jwks: None,
            jwks_uri: None,
            id_token_signed_response_alg: Some(IdTokenSigningAlg::EdDsa),
            dpop_bound_access_tokens: false,
            mfa_required: MfaSetting::default(),
            grant_types_enforced: true,
            require_pkce: true,
        }
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn client_name(&self) -> &str {
        &self.client_name
    }

    pub fn slug(&self) -> &str {
        &self.slug
    }

    pub fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn client_secret_hash(&self) -> Option<&str> {
        self.client_secret_hash.as_deref()
    }

    pub fn is_confidential(&self) -> bool {
        self.client_secret_hash.is_some()
    }

    pub fn grant_types(&self) -> &[String] {
        &self.grant_types
    }

    pub(crate) fn set_grant_types(&mut self, grant_types: Vec<String>) {
        self.grant_types = grant_types;
        self.grant_types_enforced = true;
    }

    pub fn allows_grant_type(&self, grant_type: &str) -> bool {
        self.grant_types.iter().any(|g| g == grant_type)
            || (grant_type == GRANT_REFRESH_TOKEN && !self.grant_types_enforced)
    }

    pub fn allows_refresh_token(&self) -> bool {
        self.allows_grant_type(GRANT_REFRESH_TOKEN)
    }

    pub(crate) fn set_client_name(&mut self, name: String) {
        self.client_name = name;
    }

    pub(crate) fn set_redirect_uris(&mut self, uris: Vec<String>) {
        self.redirect_uris = uris;
    }

    pub fn cors_origins(&self) -> &[String] {
        &self.cors_origins
    }

    pub(crate) fn set_cors_origins(&mut self, origins: Vec<String>) {
        self.cors_origins = origins;
    }

    pub(crate) fn set_client_secret_hash(&mut self, hash: String) {
        self.client_secret_hash = Some(hash);
    }

    pub fn require_consent(&self) -> bool {
        self.require_consent
    }

    pub fn has_consent_step(&self) -> bool {
        self.require_consent && self.trust_level == ClientTrustLevel::ThirdParty
    }

    pub(crate) fn set_require_consent(&mut self, require: bool) {
        self.require_consent = require;
    }

    pub fn client_logo_url(&self) -> Option<&str> {
        self.client_logo_url.as_deref()
    }

    pub fn trust_level(&self) -> ClientTrustLevel {
        self.trust_level
    }

    pub fn declared_scopes(&self) -> &[String] {
        &self.declared_scopes
    }

    pub fn consent_spans_orgs(&self) -> bool {
        self.consent_spans_orgs
    }

    pub(crate) fn set_client_logo_url(&mut self, url: Option<String>) {
        self.client_logo_url = url;
    }

    pub(crate) fn set_slug(&mut self, slug: String) {
        self.slug = slug;
    }

    pub(crate) fn set_trust_level(&mut self, trust_level: ClientTrustLevel) {
        self.trust_level = trust_level;
    }

    pub(crate) fn set_declared_scopes(&mut self, declared_scopes: Vec<String>) {
        self.declared_scopes = declared_scopes;
    }

    pub(crate) fn set_consent_spans_orgs(&mut self, value: bool) {
        self.consent_spans_orgs = value;
    }

    pub fn backchannel_logout_uri(&self) -> Option<&str> {
        self.backchannel_logout_uri.as_deref()
    }

    pub fn frontchannel_logout_uri(&self) -> Option<&str> {
        self.frontchannel_logout_uri.as_deref()
    }

    pub fn post_logout_redirect_uris(&self) -> &[String] {
        &self.post_logout_redirect_uris
    }

    pub(crate) fn set_backchannel_logout_uri(&mut self, uri: Option<String>) {
        self.backchannel_logout_uri = uri;
    }

    pub(crate) fn set_frontchannel_logout_uri(&mut self, uri: Option<String>) {
        self.frontchannel_logout_uri = uri;
    }

    pub(crate) fn set_post_logout_redirect_uris(&mut self, uris: Vec<String>) {
        self.post_logout_redirect_uris = uris;
    }

    pub fn assertion_public_key(&self) -> Option<&str> {
        self.assertion_public_key.as_deref()
    }

    pub fn requires_client_assertion(&self) -> bool {
        self.client_secret_hash.is_none()
            && (self.assertion_public_key.is_some()
                || self.jwks.is_some()
                || self.jwks_uri.is_some())
    }

    pub fn has_verifiable_assertion_keys(&self) -> bool {
        self.assertion_public_key.is_some() || self.jwks.is_some()
    }

    pub fn is_public(&self) -> bool {
        self.client_secret_hash.is_none() && !self.requires_client_assertion()
    }

    pub(crate) fn set_assertion_public_key(&mut self, key: Option<String>) {
        self.assertion_public_key = key;
    }

    pub fn status(&self) -> ApplicationStatus {
        self.status
    }

    pub(crate) fn set_status(&mut self, status: ApplicationStatus) {
        self.status = status;
    }

    pub fn access_token_authorization(&self) -> AccessTokenAuthorization {
        self.access_token_authorization
    }

    pub(crate) fn set_access_token_authorization(&mut self, mode: AccessTokenAuthorization) {
        self.access_token_authorization = mode;
    }

    pub fn jwks(&self) -> Option<&str> {
        self.jwks.as_deref()
    }

    pub(crate) fn set_jwks(&mut self, jwks: Option<String>) {
        self.jwks = jwks;
    }

    pub fn jwks_uri(&self) -> Option<&str> {
        self.jwks_uri.as_deref()
    }

    pub(crate) fn set_jwks_uri(&mut self, uri: Option<String>) {
        self.jwks_uri = uri;
    }

    pub fn id_token_signed_response_alg(&self) -> IdTokenSigningAlg {
        self.id_token_signed_response_alg.unwrap_or_default()
    }

    pub(crate) fn set_id_token_signed_response_alg(&mut self, alg: IdTokenSigningAlg) {
        self.id_token_signed_response_alg = Some(alg);
    }

    pub fn dpop_bound_access_tokens(&self) -> bool {
        self.dpop_bound_access_tokens
    }

    pub(crate) fn set_dpop_bound_access_tokens(&mut self, required: bool) {
        self.dpop_bound_access_tokens = required;
    }

    pub fn mfa_required(&self) -> MfaSetting {
        self.mfa_required
    }

    pub(crate) fn set_mfa_required(&mut self, value: MfaSetting) {
        self.mfa_required = value;
    }

    pub fn require_pkce(&self) -> bool {
        self.require_pkce
    }

    pub fn pkce_required(&self) -> bool {
        self.require_pkce || self.is_public()
    }

    pub(crate) fn set_require_pkce(&mut self, value: bool) {
        self.require_pkce = value;
    }

    pub fn is_yaml_managed(&self) -> bool {
        self.client_id.as_uuid().get_version_num() == 5
    }
}

#[derive(Debug, Clone, Default)]
pub struct UpdateClientRequest {
    pub client_name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub grant_types: Option<Vec<String>>,
    pub require_consent: Option<bool>,
    pub client_logo_url: Option<Option<String>>,
    pub slug: Option<String>,
    pub trust_level: Option<ClientTrustLevel>,
    pub declared_scopes: Option<Vec<String>>,
    pub consent_spans_orgs: Option<bool>,
    pub backchannel_logout_uri: Option<Option<String>>,
    pub frontchannel_logout_uri: Option<Option<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub status: Option<ApplicationStatus>,
    pub assertion_public_key: Option<Option<String>>,
    pub access_token_authorization: Option<AccessTokenAuthorization>,
    pub id_token_signed_response_alg: Option<String>,
    pub dpop_bound_access_tokens: Option<bool>,
    pub jwks: Option<Option<String>>,
    pub mfa_required: Option<Option<bool>>,
    pub cors_origins: Option<Vec<String>>,
    pub require_pkce: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct BackchannelTarget {
    pub uri: String,
    pub logout_token: String,
}

#[derive(Debug, Clone)]
pub struct FrontchannelTarget {
    pub uri: String,
    pub client_id: crate::core::ClientId,
}

#[derive(Debug, Clone, Default)]
pub struct RpLogoutRequest {
    pub id_token_hint: Option<String>,
    pub session_id: Option<crate::core::SessionId>,
    pub post_logout_redirect_uri: Option<String>,
    pub client_id: Option<crate::core::ClientId>,
    pub state: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RpLogoutResult {
    pub issuer: String,
    pub user_id: crate::core::UserId,
    pub session_id: crate::core::SessionId,
    pub backchannel_targets: Vec<BackchannelTarget>,
    pub frontchannel_targets: Vec<FrontchannelTarget>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodeChallengeMethod {
    S256,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ResponseMode {
    #[default]
    Query,
    Fragment,
}

impl ResponseMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Fragment => "fragment",
        }
    }

    pub fn effective(requested: Option<&ResponseMode>) -> Self {
        requested.cloned().unwrap_or_default()
    }

    pub fn uses_fragment(&self) -> bool {
        matches!(self, Self::Fragment)
    }
}

impl std::str::FromStr for ResponseMode {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "query" => Ok(Self::Query),
            "fragment" => Ok(Self::Fragment),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthorizationRequest {
    pub client_id: ClientId,
    pub redirect_uri: String,
    pub scope: String,
    pub state: String,
    pub resource: Option<String>,
    pub organization: Option<String>,
    pub response_type: String,
    pub user_id: crate::core::UserId,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub nonce: Option<String>,
    pub amr_values: Vec<String>,
    pub response_mode: Option<ResponseMode>,
    pub request: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthorizationResponse {
    code: String,
    state: String,
    iss: String,
    response_mode: ResponseMode,
    redirect_uri: String,
}

impl AuthorizationResponse {
    pub(crate) fn new(code: String, state: String, iss: String, redirect_uri: String) -> Self {
        Self {
            code,
            state,
            iss,
            response_mode: ResponseMode::Query,
            redirect_uri,
        }
    }

    #[must_use]
    pub(crate) fn with_response_mode(mut self, mode: ResponseMode) -> Self {
        self.response_mode = mode;
        self
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn state(&self) -> &str {
        &self.state
    }

    pub fn iss(&self) -> &str {
        &self.iss
    }

    pub fn response_mode(&self) -> &ResponseMode {
        &self.response_mode
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }
}

#[derive(Debug, Clone)]
pub struct TokenExchangeRequest {
    pub client_id: ClientId,
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: Option<String>,
    pub dpop_jkt: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    pub resource: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OidcTokenResponse {
    access_token: String,
    id_token: String,
    token_type: String,
    expires_in: i64,
    refresh_token: String,
}

impl OidcTokenResponse {
    pub(crate) fn new(
        access_token: String,
        id_token: String,
        token_type: String,
        expires_in: i64,
        refresh_token: String,
    ) -> Self {
        Self {
            access_token,
            id_token,
            token_type,
            expires_in,
            refresh_token,
        }
    }

    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    pub fn id_token(&self) -> &str {
        &self.id_token
    }

    pub fn token_type(&self) -> &str {
        &self.token_type
    }

    pub fn expires_in(&self) -> i64 {
        self.expires_in
    }

    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredAuthorizationCode {
    pub(crate) code_hash: String,
    pub(crate) client_id: ClientId,
    pub(crate) user_id: crate::core::UserId,
    pub(crate) redirect_uri: String,
    pub(crate) scope: String,
    pub(crate) code_challenge: Option<String>,
    pub(crate) code_challenge_method: Option<CodeChallengeMethod>,
    pub(crate) created_at: Timestamp,
    pub(crate) expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) resource: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) amr_values: Vec<String>,
    #[serde(default)]
    pub(crate) mfa_proof: crate::identity::MfaProof,
    #[serde(default)]
    pub(crate) scope_narrowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) org_id: Option<crate::core::OrganizationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) authorizing_session_id: Option<crate::core::SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) issued_session_id: Option<crate::core::SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auth_time: Option<Timestamp>,
}

#[derive(Debug, Clone, Default)]
pub struct RefreshBindContext {
    pub authenticated_client_id: Option<crate::core::ClientId>,
    pub dpop_jti: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: String,
    pub response_types_supported: Vec<String>,
    pub response_modes_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_endpoint_auth_signing_alg_values_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocation_endpoint_auth_signing_alg_values_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub introspection_endpoint_auth_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    pub resource_indicators_supported: bool,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub backchannel_logout_supported: bool,
    #[serde(default)]
    pub backchannel_logout_session_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed_authorization_request_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dpop_signing_alg_values_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_object_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    pub request_parameter_supported: bool,
    #[serde(default)]
    pub request_uri_parameter_supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JarClaims {
    pub iss: String,
    pub aud: crate::identity::tokens::Audience,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PushedAuthorizationRequest {
    pub client_id: ClientId,
    pub redirect_uri: String,
    pub scope: String,
    pub state: String,
    pub resource: Option<String>,
    pub organization: Option<String>,
    pub response_type: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub nonce: Option<String>,
    pub request: Option<String>,
    pub response_mode: Option<String>,
    pub prompt: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PushedAuthorizationResponse {
    pub request_uri: String,
    pub expires_in: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StoredPushedAuthorizationRequest {
    pub(crate) request_uri_id: String,
    pub(crate) client_id: ClientId,
    pub(crate) redirect_uri: String,
    pub(crate) scope: String,
    pub(crate) state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) resource: Option<String>,
    pub(crate) response_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) code_challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) code_challenge_method: Option<CodeChallengeMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) response_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) organization: Option<String>,
    pub(crate) created_at: Timestamp,
    pub(crate) expires_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct ClientCredentialsRequest {
    pub client_id: ClientId,
    pub client_secret: Option<String>,
    pub scope: Option<String>,
    pub dpop_jkt: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    pub resource: Option<String>,
}

#[derive(Debug, Clone)]
pub struct JwtBearerRequest {
    pub client_id: ClientId,
    pub assertion: String,
    pub scope: Option<String>,
    pub dpop_jkt: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ClientCredentialsResponse {
    access_token: String,
    token_type: String,
    expires_in: i64,
    scope: Option<String>,
}

impl ClientCredentialsResponse {
    pub(crate) fn new(
        access_token: String,
        token_type: String,
        expires_in: i64,
        scope: Option<String>,
    ) -> Self {
        Self {
            access_token,
            token_type,
            expires_in,
            scope,
        }
    }

    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    pub fn token_type(&self) -> &str {
        &self.token_type
    }

    pub fn expires_in(&self) -> i64 {
        self.expires_in
    }

    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }
}

#[derive(Debug, Clone)]
pub struct PendingDeviceAuthorization {
    pub client_id: ClientId,
    pub scope: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DeviceAuthorizationRequest {
    pub client_id: ClientId,
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: i64,
    pub interval: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceCodeStatus {
    Pending,
    Approved { user_id: crate::core::UserId },
    Denied,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredDeviceCode {
    pub(crate) device_code_hash: String,
    pub(crate) user_code: String,
    pub(crate) client_id: ClientId,
    pub(crate) realm_id: RealmId,
    pub(crate) scope: Option<String>,
    pub(crate) status: DeviceCodeStatus,
    pub(crate) created_at: Timestamp,
    pub(crate) expires_at: Timestamp,
    pub(crate) interval: i64,
    pub(crate) last_polled_at: Option<Timestamp>,
    #[serde(default)]
    pub(crate) mfa_proof: crate::identity::MfaProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredGrantFamily {
    pub(crate) family_id: String,
    pub(crate) current_refresh_hash: String,
    pub(crate) session_id: crate::core::SessionId,
    pub(crate) realm_id: RealmId,
    pub(crate) revoked: bool,
    pub(crate) created_at: Timestamp,
    pub(crate) expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) client_id: Option<ClientId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) resources: Vec<crate::core::Uri>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) amr_values: Vec<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) bound_jkt: Option<String>,
    #[serde(default)]
    pub(crate) scope_narrowed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TokenRevocationRequest {
    pub token: String,
    pub token_type_hint: Option<String>,
    pub revoking_client_id: Option<crate::core::ClientId>,
}

#[derive(Debug, Clone)]
pub struct TokenIntrospectionRequest {
    pub token: String,
    pub token_type_hint: Option<String>,
    pub introspecting_client_id: Option<crate::core::ClientId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntrospectionResponse {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<AccessTokenAuthorization>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

impl IntrospectionResponse {
    pub fn inactive() -> Self {
        Self {
            active: false,
            scope: None,
            client_id: None,
            sub: None,
            exp: None,
            iat: None,
            nbf: None,
            token_type: None,
            iss: None,
            aud: None,
            mode: None,
            permissions: Vec::new(),
            roles: Vec::new(),
            groups: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecidePermissionRequest {
    pub token: String,
    pub permission: String,
    pub organization_id: Option<String>,
    pub resource: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecidePermissionResponse {
    pub allowed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveTokenAuthority {
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserInfoResponse {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, flatten)]
    pub custom: crate::core::CustomClaims,
}

pub fn fuzz_parse_token_exchange(data: &[u8]) {
    use crate::identity::types::canonicalize_scopes;
    use crate::identity::validation::{validate_redirect_uri, validate_scope_tokens};

    let _ = serde_json::from_slice::<serde::de::IgnoredAny>(data);

    let input = String::from_utf8_lossy(data);
    let _ = serde_json::from_str::<OidcDiscoveryDocument>(&input);

    let _ = serde_json::from_str::<IntrospectionResponse>(&input);

    let scope_tokens: Vec<String> = input.split_whitespace().map(String::from).collect();
    let _ = canonicalize_scopes(scope_tokens);
    let _ = validate_scope_tokens(&input);

    let _ = validate_redirect_uri(&input);

    #[derive(Deserialize)]
    struct TokenExchangeFields {
        #[serde(default)]
        redirect_uri: Option<String>,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        code_verifier: Option<String>,
    }
    if let Ok(fields) = serde_json::from_str::<TokenExchangeFields>(&input) {
        if let Some(s) = &fields.redirect_uri {
            let _ = validate_redirect_uri(s);
        }
        if let Some(s) = &fields.scope {
            let _ = validate_scope_tokens(s);
            let tokens: Vec<String> = s.split_whitespace().map(String::from).collect();
            let _ = canonicalize_scopes(tokens);
        }
        if let Some(v) = &fields.code_verifier {
            let _ = v.len() > 128;
            let _ = v.len() < 43;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_response_mode_defaults_to_query() {
        use ResponseMode::{Fragment, Query};
        assert_eq!(ResponseMode::effective(None), Query);
        assert_eq!(ResponseMode::effective(Some(&Fragment)), Fragment);
        assert!(Fragment.uses_fragment() && !Query.uses_fragment());
    }

    #[test]
    fn oidc_config_default_values() {
        let config = OidcConfig::default();
        assert_eq!(config.authorization_code_ttl_secs, 60);
        assert_eq!(config.issuer, "https://hearth.local");
    }

    #[test]
    fn oauth_client_serde_round_trip() {
        let client = OAuthClient::new(
            ClientId::generate(),
            "Test App".to_string(),
            vec!["https://app.example.com/callback".to_string()],
            Timestamp::from_micros(1_700_000_000_000_000),
        );

        let json = serde_json::to_string(&client).expect("serialize");
        let deserialized: OAuthClient = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(client, deserialized);
    }

    #[test]
    fn id_token_signing_alg_accepts_exactly_rs256_and_eddsa() {
        assert_eq!(
            IdTokenSigningAlg::parse("RS256").expect("RS256"),
            IdTokenSigningAlg::Rs256
        );
        assert_eq!(
            IdTokenSigningAlg::parse("EdDSA").expect("EdDSA"),
            IdTokenSigningAlg::EdDsa
        );
        for refused in [
            "none", "None", "HS256", "HS384", "HS512", "rs256", "eddsa", "ES256", "PS256", "RS512",
            "", " RS256",
        ] {
            assert!(
                matches!(
                    IdTokenSigningAlg::parse(refused),
                    Err(crate::identity::IdentityError::InvalidInput { .. })
                ),
                "{refused:?} must be refused"
            );
        }
    }

    #[test]
    fn id_token_signing_alg_serializes_as_its_jwa_name() {
        assert_eq!(
            serde_json::to_string(&IdTokenSigningAlg::Rs256).expect("ser"),
            "\"RS256\""
        );
        assert_eq!(
            serde_json::to_string(&IdTokenSigningAlg::EdDsa).expect("ser"),
            "\"EdDSA\""
        );
        assert_eq!(IdTokenSigningAlg::Rs256.as_str(), "RS256");
        assert_eq!(IdTokenSigningAlg::EdDsa.as_str(), "EdDSA");
    }

    #[test]
    fn legacy_client_record_without_the_field_reads_as_eddsa() {
        let client = OAuthClient::new(
            ClientId::generate(),
            "Legacy App".to_string(),
            vec!["https://app.example.com/cb".to_string()],
            Timestamp::from_micros(1_000_000),
        );
        let mut json = serde_json::to_value(&client).expect("serialize");
        json.as_object_mut()
            .expect("object")
            .remove("id_token_signed_response_alg");
        let legacy: OAuthClient = serde_json::from_value(json).expect("deserialize legacy");
        assert_eq!(
            legacy.id_token_signed_response_alg(),
            IdTokenSigningAlg::EdDsa
        );
    }

    #[test]
    fn refresh_grant_follows_grant_types_except_on_pre_enforcement_records() {
        let mut client = OAuthClient::new(
            ClientId::generate(),
            "Code only".to_string(),
            vec!["https://app.example.com/cb".to_string()],
            Timestamp::from_micros(1_000_000),
        );
        client.set_grant_types(vec![GRANT_AUTHORIZATION_CODE.to_string()]);
        assert!(
            !client.allows_refresh_token(),
            "declared without refresh_token"
        );
        assert!(client.allows_grant_type(GRANT_AUTHORIZATION_CODE));
        assert!(!client.allows_grant_type(GRANT_DEVICE_CODE));

        let mut json = serde_json::to_value(&client).expect("serialize");
        assert_eq!(
            json["grant_types_enforced"], true,
            "new records carry the marker"
        );
        json.as_object_mut()
            .expect("object")
            .remove("grant_types_enforced");
        let mut legacy: OAuthClient = serde_json::from_value(json).expect("deserialize");
        assert!(
            legacy.allows_refresh_token(),
            "a pre-enforcement record keeps its refresh tokens"
        );
        assert!(
            !legacy.allows_grant_type(GRANT_DEVICE_CODE),
            "the exception covers the refresh grant only"
        );

        legacy.set_grant_types(vec![GRANT_AUTHORIZATION_CODE.to_string()]);
        assert!(
            !legacy.allows_refresh_token(),
            "editing the grant types makes them authoritative"
        );
    }

    #[test]
    fn client_alg_round_trips_through_storage_json() {
        let mut client = OAuthClient::new(
            ClientId::generate(),
            "RS App".to_string(),
            vec!["https://app.example.com/cb".to_string()],
            Timestamp::from_micros(1_000_000),
        );
        client.set_id_token_signed_response_alg(IdTokenSigningAlg::Rs256);
        let json = serde_json::to_value(&client).expect("serialize");
        assert_eq!(json["id_token_signed_response_alg"], "RS256");
        let back: OAuthClient = serde_json::from_value(json).expect("deserialize");
        assert_eq!(
            back.id_token_signed_response_alg(),
            IdTokenSigningAlg::Rs256
        );
    }

    #[test]
    fn oauth_client_accessors() {
        let client_id = ClientId::generate();
        let now = Timestamp::from_micros(1_000_000);
        let client = OAuthClient::new(
            client_id.clone(),
            "My App".to_string(),
            vec![
                "https://app.example.com/cb".to_string(),
                "https://app.example.com/alt".to_string(),
            ],
            now,
        );

        assert_eq!(client.client_id(), &client_id);
        assert_eq!(client.client_name(), "My App");
        assert_eq!(client.redirect_uris().len(), 2);
        assert_eq!(client.created_at(), now);
    }

    #[test]
    fn authorization_response_accessors() {
        let resp = AuthorizationResponse::new(
            "code123".to_string(),
            "state456".to_string(),
            "https://auth.example.com".to_string(),
            "https://app.example.com/cb".to_string(),
        );
        assert_eq!(resp.code(), "code123");
        assert_eq!(resp.state(), "state456");
        assert_eq!(resp.redirect_uri(), "https://app.example.com/cb");
        assert_eq!(resp.iss(), "https://auth.example.com");
    }

    #[test]
    fn oidc_token_response_accessors() {
        let resp = OidcTokenResponse::new(
            "access".to_string(),
            "id".to_string(),
            "Bearer".to_string(),
            900,
            "refresh".to_string(),
        );
        assert_eq!(resp.access_token(), "access");
        assert_eq!(resp.id_token(), "id");
        assert_eq!(resp.token_type(), "Bearer");
        assert_eq!(resp.expires_in(), 900);
        assert_eq!(resp.refresh_token(), "refresh");
    }

    #[test]
    fn stored_authorization_code_serde_round_trip() {
        let code = StoredAuthorizationCode {
            org_id: None,
            code_hash: "abc123".to_string(),
            client_id: ClientId::generate(),
            user_id: crate::core::UserId::generate(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            code_challenge: Some("challenge".to_string()),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            created_at: Timestamp::from_micros(1_000_000),
            expires_at: Timestamp::from_micros(2_000_000),
            nonce: Some("test-nonce-abc".to_string()),
            resource: None,
            amr_values: Vec::new(),
            mfa_proof: crate::identity::MfaProof::None,
            scope_narrowed: false,
            authorizing_session_id: Some(crate::core::SessionId::generate()),
            issued_session_id: None,
            auth_time: None,
        };

        let json = serde_json::to_string(&code).expect("serialize");
        let deserialized: StoredAuthorizationCode =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deserialized.code_hash, code.code_hash);
        assert_eq!(deserialized.nonce, code.nonce);
        assert_eq!(
            deserialized.authorizing_session_id,
            code.authorizing_session_id
        );
    }

    #[test]
    fn a_stored_code_without_an_authorizing_session_decodes() {
        let code = StoredAuthorizationCode {
            org_id: None,
            code_hash: "abc123".to_string(),
            client_id: ClientId::generate(),
            user_id: crate::core::UserId::generate(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            code_challenge: None,
            code_challenge_method: None,
            created_at: Timestamp::from_micros(1_000_000),
            expires_at: Timestamp::from_micros(2_000_000),
            nonce: None,
            resource: None,
            amr_values: Vec::new(),
            mfa_proof: crate::identity::MfaProof::None,
            scope_narrowed: false,
            authorizing_session_id: None,
            issued_session_id: None,
            auth_time: None,
        };
        let json = serde_json::to_string(&code).expect("serialize");
        assert!(
            !json.contains("authorizing_session_id"),
            "an absent session is not written: {json}"
        );
        let deserialized: StoredAuthorizationCode =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deserialized.authorizing_session_id, None);
    }

    #[test]
    fn discovery_document_serde_round_trip() {
        let doc = OidcDiscoveryDocument {
            issuer: "https://hearth.local".to_string(),
            authorization_endpoint: "https://hearth.local/authorize".to_string(),
            token_endpoint: "https://hearth.local/token".to_string(),
            jwks_uri: "https://hearth.local/.well-known/jwks.json".to_string(),
            userinfo_endpoint: "https://hearth.local/userinfo".to_string(),
            response_types_supported: vec!["code".to_string()],
            response_modes_supported: vec!["query".to_string()],
            subject_types_supported: vec!["public".to_string()],
            id_token_signing_alg_values_supported: vec!["EdDSA".to_string()],
            scopes_supported: vec!["openid".to_string()],
            claims_supported: vec!["sub".to_string()],
            token_endpoint_auth_methods_supported: vec![
                "none".to_string(),
                "client_secret_basic".to_string(),
            ],
            code_challenge_methods_supported: vec!["S256".to_string()],
            grant_types_supported: vec![
                "authorization_code".to_string(),
                "client_credentials".to_string(),
                "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            ],
            registration_endpoint: Some("https://hearth.local/register".to_string()),
            device_authorization_endpoint: Some(
                "https://hearth.local/device/authorize".to_string(),
            ),
            revocation_endpoint: Some("https://hearth.local/revoke".to_string()),
            introspection_endpoint: Some("https://hearth.local/introspect".to_string()),
            revocation_endpoint_auth_methods_supported: vec![],
            introspection_endpoint_auth_methods_supported: vec![],
            token_endpoint_auth_signing_alg_values_supported: vec![],
            revocation_endpoint_auth_signing_alg_values_supported: vec![],
            introspection_endpoint_auth_signing_alg_values_supported: vec![],
            resource_indicators_supported: true,
            authorization_response_iss_parameter_supported: true,
            end_session_endpoint: Some("https://hearth.local/end_session".to_string()),
            backchannel_logout_supported: false,
            backchannel_logout_session_supported: false,
            pushed_authorization_request_endpoint: None,
            dpop_signing_alg_values_supported: Vec::new(),
            request_object_signing_alg_values_supported: Vec::new(),
            request_parameter_supported: true,
            request_uri_parameter_supported: false,
        };

        let json = serde_json::to_string(&doc).expect("serialize");
        let deserialized: OidcDiscoveryDocument = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(doc, deserialized);
    }
}
