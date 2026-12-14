pub mod approval_notifier;
pub mod audit_prune;
pub mod backchannel_logout;
pub mod claims_config;
pub(crate) mod cleanup;
pub mod client_auth;
pub(crate) mod credentials;
pub mod dpop;
pub mod email;
mod engine;
pub mod error;
mod facade;
pub mod federation;
pub mod hibp;
pub mod kdf_gate;
pub mod kek_rotation;
pub(crate) mod keys;
pub(crate) mod magic_link;
pub mod mcp;
pub mod mfa_policy;
pub mod migration;
pub mod oidc;
pub mod onboarding;
pub mod operator_token;
pub(crate) mod otp;
pub mod pre_token_webhook;
pub mod ra_token;
pub mod reconcile;
pub mod search;
pub(crate) mod search_index;
pub mod session_version;
pub mod sessions;
pub mod signing_key_probe;
pub mod step_up;
pub mod tokens;
pub mod tool_permissions;
pub(crate) mod totp;
mod types;
pub mod user_code;
pub mod user_create_gate;
pub(crate) mod user_index;
mod validation;
pub(crate) mod webauthn;

#[cfg(any(test, feature = "test-hooks"))]
pub mod keys_test_helpers {
    use crate::core::RealmId;

    pub fn system_realm_id() -> RealmId {
        RealmId::new(uuid::Uuid::nil())
    }

    pub fn encode_global_signing_key() -> Vec<u8> {
        b"sys:global:key".to_vec()
    }

    pub fn encode_realm_signing_key(realm_id: &RealmId) -> Vec<u8> {
        format!("realm:key:{}", realm_id.as_uuid()).into_bytes()
    }

    pub fn is_key_material(key: &[u8]) -> bool {
        super::keys::is_key_material(key)
    }
}

pub use crate::storage::kek as key_encryption;
pub use credentials::{
    hash_password, validate_argon2_cost, verify_password_with_pepper, CleartextPassword,
    CredentialConfig, PepperConfig, PepperKey, StoredCredential, ARGON2_MAX_MEMORY_KIB,
    ARGON2_MAX_PARALLELISM, ARGON2_MAX_TIME_COST, OWASP_ARGON2_MIN_MEMORY_KIB_T1,
    OWASP_ARGON2_MIN_MEMORY_KIB_T2,
};
pub use email::{
    ApiKey, EmailBranding, EmailError, EmailMessage, EmailSender, EmailService, LoggingEmailSender,
    MailgunEmailSender, MailtrapEmailSender, PostmarkEmailSender, SendgridEmailSender,
    SharedEmailSender, StubHttpTransport,
};
pub(crate) use engine::client_jwks::validate_client_jwks;
pub use engine::cross_realm::{find_system_sourced_cross_realm_policies, SystemSourcedPolicy};
pub use engine::{
    EmbeddedIdentityEngine, IdentityConfig, RateLimitConfig, SessionConfig, StartUpWindow,
    TokenIssuanceContext,
};
pub use error::IdentityError;
pub use facade::IdentityFacade;
pub use kdf_gate::{
    admin_gate, gate, gate_for_realm, init_admin_gate, init_gate, KdfGate, KdfGateConfig,
    KdfGateError, KdfPermit, DEFAULT_ADMIN_MAX_IN_FLIGHT, DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS,
};
pub use magic_link::MagicLinkResponse;
pub use mfa_policy::{realm_requires_mfa, realms_with_mfa_off, MfaSetting, OrgMfaSetting};
pub use oidc::{
    fuzz_parse_token_exchange, AccessTokenAuthorization, ApplicationStatus, AuthorizationRequest,
    AuthorizationResponse, ClientCredentialsRequest, ClientCredentialsResponse, ClientTrustLevel,
    CodeChallengeMethod, DecidePermissionRequest, DecidePermissionResponse,
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, DeviceCodeStatus,
    GeneratedClientSecret, IdTokenSigningAlg, IntrospectionResponse, JarClaims, JwtBearerRequest,
    LiveTokenAuthority, OAuthClient, OidcConfig, OidcDiscoveryDocument, OidcTokenResponse,
    PushedAuthorizationRequest, PushedAuthorizationResponse, RefreshBindContext,
    RegisterClientRequest, ResponseMode, TokenExchangeRequest, TokenIntrospectionRequest,
    TokenRevocationRequest, UpdateClientRequest, UserInfoResponse,
};
pub use operator_token::{
    OperatorToken, OperatorTokenIssuer, OPERATOR_TOKEN_DEFAULT_TTL, OPERATOR_TOKEN_MAX_TTL,
    OPERATOR_TOKEN_MIN_TTL,
};
pub use session_version::{SessionVersionStore, SvDeltaEntry, SvDeltaResponse, SvSnapshotResponse};
pub use step_up::{
    has_step_up_credential, password_retry_after, totp_retry_after, verify_operator_step_up,
    verify_step_up, SecondFactorProof, StepUpAssertion, StepUpError, StepUpProof,
};
pub use tokens::{
    decode_claims_unverified, validate_token_with_time, verify_assertion_signature,
    verify_rs256_id_token_signature, verify_token_signature, CnfClaim, IssueTokenRequest, Jwk,
    JwksDocument, JwtAssertionClaims, RsaIdTokenSigningKey, SigningKey, TokenClaims, TokenConfig,
    TokenPair, RSA_ID_TOKEN_MIN_MODULUS_BITS, RSA_ID_TOKEN_MODULUS_BITS,
};
pub use totp::{RecoveryCodes, TotpEnrollment};
pub use types::{
    canonicalize_scopes, ApprovalWebhookConfig, AttributeDefinition, AttributeDefinitions,
    AttributeType, AuthorizationScopes, BreachCheckConfig, BulkResult, CidrPolicy, ConsentDecision,
    ConsentDisclosure, ConsentExport, ConsentGrant, ConsentKey, ConsentListEntry, ConsentRecord,
    ConsentState, ConsentSurface, CreateInvitationRequest, CreateOrganizationRequest,
    CreateRealmRequest, CreateUserRequest, CreateWebhookRequest, CredentialExport, DcrPolicy,
    DemoSeedOutcome, DemoSeedSpec, FederationLinkExport, ImportClientRequest, ImportRecords,
    ImportUserRequest, InvitationStatus, MfaFactorExport, MfaProof, MigrationReport, Organization,
    OrganizationConfig, OrganizationInvitation, OrganizationMembership, OrganizationRole,
    OrganizationStatus, Page, PasswordEmail, PasswordEmailKind, PasswordPolicy,
    PendingAuthorizationRequest, PreTokenWebhookConfig, PreTokenWebhookErrorPolicy, RawCredential,
    Realm, RealmConfig, RealmQuotaConfig, RealmStatus, RegisterUserRequest, RegisterUserResponse,
    RegistrationPolicy, RequiredAction, RestoredUserState, ScimMappingExport, ScimMappingKind,
    Session, SessionContext, SessionLimitPolicy, SessionVersionConfig, SignInMethod,
    UpdateOrganizationRequest, UpdateRealmRequest, UpdateUserRequest, UpdateWebhookRequest, User,
    UserStatus, VerificationOrigin, WebAuthnAttestationPolicy, Webhook,
};
pub use types::{
    AatClaims, AatConstraints, AatResponse, AatToolPermission, Agent, AgentCredential,
    AgentCredentialKind, AgentExport, AgentOwner, AgentStatus, ApprovalRequest,
    ApprovalRequestResponse, ApprovalRequestStatus, CapabilityTokenInfo, CreateAgentApiKeyRequest,
    CreateAgentApiKeyResponse, CreateAgentRequest, CreateApprovalRequestInput,
    CreateCrossRealmPolicyRequest, CreateTransactionTokenRequest, CrossRealmTrustPolicy,
    DelegationGrantEntry, DeriveAatRequest, IssueAatRequest, ListAgentsQuery, PlaintextApiKey,
    ProtectedResource, ProtectedResourceReconcileReport, RegisterProtectedResourceRequest,
    RegisterSpiffeIdRequest, RetiringSigningKeyExport, RevocationExport, Rfc8693Request,
    Rfc8693Response, SpiffeIdentityMapping, StoredDelegationGrant, TransactionTokenClaims,
    TransactionTokenResponse, UpdateAgentRequest, UpdateProtectedResourceRequest,
};
pub use user_create_gate::{
    init_user_create_gate, user_create_gate, UserCreateGate, UserCreateGateConfig,
    UserCreateGateError, UserCreatePermit, DEFAULT_USER_CREATE_MAX_IN_FLIGHT,
    DEFAULT_USER_CREATE_MAX_QUEUE_WAIT_MS,
};
pub use validation::fuzz_validate_redirect_uri;
pub use webauthn::{
    fuzz_parse_webauthn, AuthenticationOptions, ClientExtensionResults,
    CompleteAuthenticationParams, LargeBlobInputs, LargeBlobOutputs, PrfInputs,
    RegistrationExtensionInputs, RegistrationOptions, WebAuthnAuthResult, WebAuthnCredentialInfo,
};

use crate::audit::AuditContext;
use crate::core::{
    AgentId, ClientId, ImportOutcome, InvitationId, OrganizationId, PageRequest, PagedResult,
    RealmId, ResourceServerId, SessionId, Timestamp, UserId, WebhookId,
};

#[must_use]
pub fn credential_scan_prefix_for_migration() -> Vec<u8> {
    crate::identity::keys::credential_scan_prefix()
}

pub const MAX_PAGE_SIZE: usize = crate::abuse::MAX_PAGE_SIZE;

pub fn cap_page_size(limit: usize) -> Result<usize, IdentityError> {
    if limit > MAX_PAGE_SIZE {
        return Err(IdentityError::InvalidInput {
            reason: format!("page size {limit} exceeds maximum {MAX_PAGE_SIZE}"),
        });
    }
    Ok(limit)
}

pub trait IdentityEngine: Send + Sync {
    fn create_realm(&self, request: &CreateRealmRequest) -> Result<Realm, IdentityError>;

    fn get_realm(&self, realm_id: &RealmId) -> Result<Option<Realm>, IdentityError>;

    fn get_realm_by_name(&self, name: &str) -> Result<Option<Realm>, IdentityError>;

    fn update_realm(
        &self,
        realm_id: &RealmId,
        request: &UpdateRealmRequest,
    ) -> Result<Realm, IdentityError>;

    fn effective_mfa_requirement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: Option<&ClientId>,
    ) -> Result<bool, IdentityError>;

    fn apply_system_realm_mfa_required(&self, required: bool) -> Result<bool, IdentityError>;

    fn set_realm_suspended(
        &self,
        realm_id: &RealmId,
        suspended: bool,
        audit_ctx: &AuditContext,
    ) -> Result<(RealmStatus, Realm), IdentityError>;

    fn delete_realm(&self, realm_id: &RealmId) -> Result<(), IdentityError>;

    fn realm_jwks(&self, realm_id: &RealmId) -> Result<JwksDocument, IdentityError>;

    fn generate_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<RequiredAction>,
        oidc_params: ra_token::OidcParams,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError>;

    #[allow(clippy::too_many_arguments)]
    fn generate_browser_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<RequiredAction>,
        return_to: Option<String>,
        mfa_proof: MfaProof,
        inbox_first_factor: bool,
        sign_in: SignInMethod,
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

    fn create_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
    ) -> Result<User, IdentityError>;

    fn provision_federated_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        email_verified: bool,
    ) -> Result<User, IdentityError>;

    fn create_admin_user(&self, request: &CreateUserRequest) -> Result<User, IdentityError>;

    fn get_user(&self, realm_id: &RealmId, user_id: &UserId)
        -> Result<Option<User>, IdentityError>;

    fn get_user_by_email(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IdentityError>;

    fn update_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
    ) -> Result<User, IdentityError>;

    fn delete_user(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError>;

    fn create_user_attributed(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError>;

    fn update_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError>;

    fn delete_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        audit_ctx: &AuditContext,
    ) -> Result<(), IdentityError>;

    fn set_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError>;

    fn verify_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<bool, IdentityError>;

    fn has_password_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError>;

    fn dummy_verify_password(&self, password: &CleartextPassword);

    fn dummy_verify_password_for_realm(&self, realm_id: &RealmId, password: &CleartextPassword);

    fn login_lockout_remaining(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Option<std::time::Duration>;

    fn mfa_lockout_remaining(&self, realm_id: &RealmId, user_id: &UserId) -> std::time::Duration;

    fn check_ip_login_rate_limit(
        &self,
        _realm_id: &RealmId,
        _ip: &str,
    ) -> Result<(), IdentityError> {
        Ok(())
    }

    fn record_ip_login_attempt(&self, _realm_id: &RealmId, _ip: &str) {}

    fn ip_login_retry_after_secs(&self, _realm_id: &RealmId, _ip: &str) -> u64 {
        0
    }

    fn change_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        old_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError>;

    fn complete_required_password_update(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ra_session_token: &str,
        ra_expires_at: Timestamp,
        current_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError>;

    fn create_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
    ) -> Result<Session, IdentityError>;

    fn get_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError>;

    fn revoke_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError>;

    fn refresh_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Session, IdentityError>;

    fn list_sessions_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        page: &PageRequest,
    ) -> Result<PagedResult<Session>, IdentityError>;

    fn list_sessions_by_realm(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Session>, IdentityError>;

    fn session_page_by_cursor(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        status: crate::identity::search::SessionStatusFilter,
        cursor: &crate::identity::search::SessionPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::SessionCursorPage, IdentityError>;

    fn revoke_all_user_sessions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&SessionId>,
    ) -> Result<u32, IdentityError>;

    fn issue_tokens(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
    ) -> Result<TokenPair, IdentityError>;

    fn issue_tokens_with_context(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
        ctx: &TokenIssuanceContext,
    ) -> Result<TokenPair, IdentityError>;

    fn issue_operator_token(
        &self,
        user_id: &UserId,
        ttl: std::time::Duration,
        issuer: &OperatorTokenIssuer,
    ) -> Result<OperatorToken, IdentityError>;

    fn validate_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<std::sync::Arc<TokenClaims>, IdentityError>;

    fn refresh_tokens(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
    ) -> Result<TokenPair, IdentityError>;

    fn refresh_tokens_for_resource(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
        resource: Option<&str>,
    ) -> Result<TokenPair, IdentityError>;

    fn jwks(&self) -> JwksDocument;

    fn register_client(
        &self,
        realm_id: &RealmId,
        request: &RegisterClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    fn authorize(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationResponse, IdentityError>;

    #[allow(clippy::too_many_arguments)]
    fn authorization_scopes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        scope: &str,
        resource: Option<&str>,
        organization: Option<&str>,
    ) -> Result<AuthorizationScopes, IdentityError>;

    fn authorize_from_session(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        mfa_proof: MfaProof,
        session_id: Option<&SessionId>,
    ) -> Result<AuthorizationResponse, IdentityError>;

    fn authorize_non_interactive(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: &TokenClaims,
    ) -> Result<AuthorizationResponse, IdentityError>;

    fn exchange_authorization_code(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
    ) -> Result<OidcTokenResponse, IdentityError>;

    fn oidc_discovery(&self) -> OidcDiscoveryDocument;

    fn initiate_logout(
        &self,
        realm_id: &RealmId,
        request: &oidc::RpLogoutRequest,
    ) -> Result<oidc::RpLogoutResult, IdentityError>;

    fn realm_oidc_discovery(
        &self,
        realm_id: &RealmId,
    ) -> Result<OidcDiscoveryDocument, IdentityError>;

    fn client_credentials_token(
        &self,
        realm_id: &RealmId,
        request: &ClientCredentialsRequest,
    ) -> Result<ClientCredentialsResponse, IdentityError>;

    fn jwt_bearer_token(
        &self,
        realm_id: &RealmId,
        request: &JwtBearerRequest,
    ) -> Result<ClientCredentialsResponse, IdentityError>;

    fn verify_client_assertion(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        assertion: &str,
    ) -> Result<(), IdentityError>;

    fn verify_jar(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        request_jwt: &str,
    ) -> Result<JarClaims, IdentityError>;

    fn device_authorize(
        &self,
        realm_id: &RealmId,
        request: &DeviceAuthorizationRequest,
    ) -> Result<DeviceAuthorizationResponse, IdentityError>;

    fn approve_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn approve_device_from_session(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
        mfa_proof: MfaProof,
    ) -> Result<(), IdentityError>;

    fn pending_device_authorization(
        &self,
        realm_id: &RealmId,
        user_code: &str,
    ) -> Result<Option<oidc::PendingDeviceAuthorization>, IdentityError>;

    fn deny_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn poll_device_token(
        &self,
        realm_id: &RealmId,
        device_code: &str,
        client_id: &crate::core::ClientId,
        dpop_jkt: Option<&str>,
    ) -> Result<OidcTokenResponse, IdentityError>;

    fn push_authorization_request(
        &self,
        realm_id: &RealmId,
        request: &PushedAuthorizationRequest,
    ) -> Result<PushedAuthorizationResponse, IdentityError>;

    fn consume_par(
        &self,
        realm_id: &RealmId,
        request_uri: &str,
    ) -> Result<oidc::StoredPushedAuthorizationRequest, IdentityError>;

    fn revoke_token(
        &self,
        realm_id: &RealmId,
        request: &TokenRevocationRequest,
    ) -> Result<(), IdentityError>;

    fn introspect_token(
        &self,
        realm_id: &RealmId,
        request: &TokenIntrospectionRequest,
    ) -> Result<IntrospectionResponse, IdentityError>;

    fn decide_token_permission(
        &self,
        realm_id: &RealmId,
        request: &oidc::DecidePermissionRequest,
    ) -> Result<oidc::DecidePermissionResponse, IdentityError>;

    fn live_token_authority(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        org_id: Option<&crate::core::OrganizationId>,
        narrow_scope: Option<&str>,
    ) -> Result<oidc::LiveTokenAuthority, IdentityError>;

    fn enroll_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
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

    fn has_second_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError>;

    fn check_second_factor_budget(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn record_second_factor_failure(&self, realm_id: &RealmId, user_id: &UserId);

    fn clear_second_factor_failures(&self, realm_id: &RealmId, user_id: &UserId);

    fn check_realm_network_policy(
        &self,
        realm_id: &RealmId,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError>;

    fn has_passkey_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError>;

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
    ) -> Result<Option<Vec<String>>, IdentityError>;

    fn load_pending_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError>;

    fn start_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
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

    fn rename_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
        name: &str,
    ) -> Result<(), IdentityError>;

    fn request_magic_link(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<MagicLinkResponse, IdentityError>;

    fn validate_magic_link(&self, realm_id: &RealmId, token: &str)
        -> Result<UserId, IdentityError>;

    fn register_user(
        &self,
        realm_id: &RealmId,
        request: &RegisterUserRequest,
    ) -> Result<RegisterUserResponse, IdentityError>;

    fn request_password_reset(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<String>, IdentityError>;

    fn reset_password_with_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        new_password: &CleartextPassword,
    ) -> Result<UserId, IdentityError>;

    fn request_password_email(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<PasswordEmail, IdentityError>;

    fn password_link_kind(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Option<PasswordEmailKind>, IdentityError>;

    fn issue_email_verification_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<String, IdentityError>;

    fn verify_email_token(&self, realm_id: &RealmId, token: &str) -> Result<UserId, IdentityError> {
        self.verify_email_token_from(realm_id, token, VerificationOrigin::Elsewhere)
    }

    fn verify_email_token_from(
        &self,
        realm_id: &RealmId,
        token: &str,
        origin: VerificationOrigin,
    ) -> Result<UserId, IdentityError>;

    fn initiate_email_change(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        new_email: &str,
    ) -> Result<String, IdentityError>;

    fn confirm_email_change(&self, realm_id: &RealmId, token: &str) -> Result<User, IdentityError>;

    fn check_silent_auth_probe(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &str,
        outcome: &str,
    ) -> Result<(), IdentityError>;

    fn userinfo(
        &self,
        realm_id: &RealmId,
        access_token: &str,
    ) -> Result<UserInfoResponse, IdentityError>;

    fn list_users(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<User>, IdentityError>;

    fn walk_users(
        &self,
        realm_id: &RealmId,
        walk: crate::identity::search::UserWalk,
        after: Option<&UserId>,
        limit: u32,
    ) -> Result<crate::identity::search::UserWalkPage, IdentityError>;

    fn user_page_by_cursor(
        &self,
        realm_id: &RealmId,
        field: crate::identity::search::UserSortField,
        dir: crate::identity::search::SortDir,
        cursor: &crate::identity::search::UserPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::UserCursorPage, IdentityError>;

    fn list_users_at_position(
        &self,
        realm_id: &RealmId,
        position: u64,
        limit: u32,
    ) -> Result<PagedResult<User>, IdentityError>;

    fn search_users(
        &self,
        realm_id: &RealmId,
        query: &str,
        page: &PageRequest,
        sort_field: Option<crate::identity::search::UserSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<PagedResult<User>, IdentityError>;

    fn list_realms(&self, page: &PageRequest) -> Result<PagedResult<Realm>, IdentityError>;

    fn search_realms(
        &self,
        query: &str,
        page: &PageRequest,
        sort_field: Option<crate::identity::search::RealmSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<PagedResult<Realm>, IdentityError>;

    fn list_clients(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<OAuthClient>, IdentityError>;

    fn get_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<Option<OAuthClient>, IdentityError>;

    fn authenticate_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError>;

    fn authenticate_confidential_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError>;

    fn update_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    fn update_client_from_config(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    fn regenerate_client_secret(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<String, IdentityError>;

    fn delete_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError>;

    fn bulk_create_users(
        &self,
        realm_id: &RealmId,
        requests: &[CreateUserRequest],
    ) -> Result<Vec<BulkResult<User>>, IdentityError>;

    fn bulk_disable_users(
        &self,
        realm_id: &RealmId,
        user_ids: &[UserId],
    ) -> Result<Vec<BulkResult<()>>, IdentityError>;

    fn create_scim_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError>;

    fn create_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError>;

    fn get_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<Organization>, IdentityError>;

    fn get_organization_by_slug(
        &self,
        realm_id: &RealmId,
        slug: &str,
    ) -> Result<Option<Organization>, IdentityError>;

    fn update_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        request: &UpdateOrganizationRequest,
    ) -> Result<Organization, IdentityError>;

    fn delete_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError>;

    fn list_organizations(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Organization>, IdentityError>;

    fn import_organization(
        &self,
        realm_id: &RealmId,
        org: &Organization,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn add_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError>;

    fn remove_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn update_member_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        new_role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError>;

    fn get_membership(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Option<OrganizationMembership>, IdentityError>;

    fn list_members(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError>;

    fn list_user_organizations(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError>;

    fn create_invitation(
        &self,
        realm_id: &RealmId,
        request: &CreateInvitationRequest,
    ) -> Result<(OrganizationInvitation, String), IdentityError>;

    fn accept_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<OrganizationMembership, IdentityError>;

    fn revoke_invitation(
        &self,
        realm_id: &RealmId,
        invitation_id: &InvitationId,
    ) -> Result<(), IdentityError>;

    fn list_invitations(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationInvitation>, IdentityError>;

    fn get_consent(
        &self,
        realm_id: &RealmId,
        key: &ConsentKey,
    ) -> Result<Option<ConsentRecord>, IdentityError>;

    fn list_consents_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<ConsentListEntry>, IdentityError>;

    fn grant_consent(
        &self,
        realm_id: &RealmId,
        grant: &ConsentGrant,
    ) -> Result<ConsentRecord, IdentityError>;

    fn revoke_consent(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        actor: &crate::audit::Actor,
    ) -> Result<usize, IdentityError>;

    fn revoke_all_consents_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<usize, IdentityError>;

    fn put_pending_authorization(
        &self,
        realm_id: &RealmId,
        request: &PendingAuthorizationRequest,
    ) -> Result<String, IdentityError>;

    fn take_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<PendingAuthorizationRequest, IdentityError>;

    fn get_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<Option<PendingAuthorizationRequest>, IdentityError>;

    #[allow(clippy::too_many_arguments)]
    fn issue_authorization_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        redirect_uri: &str,
        scope: &str,
        state: &str,
        code_challenge: Option<String>,
        code_challenge_method: Option<CodeChallengeMethod>,
        nonce: Option<String>,
        amr_values: Vec<String>,
        response_mode: Option<ResponseMode>,
        jar_request: Option<String>,
    ) -> Result<AuthorizationResponse, IdentityError>;

    fn register_idp(&self, config: &federation::IdpConfig) -> Result<(), IdentityError>;

    fn get_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<Option<federation::IdpConfig>, IdentityError>;

    fn get_idp_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<federation::IdpConfig>, IdentityError>;

    fn list_idps(&self, realm_id: &RealmId) -> Result<Vec<federation::IdpConfig>, IdentityError>;

    fn delete_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError>;

    fn put_federation_state(&self, bag: &federation::StateBag) -> Result<(), IdentityError>;

    fn take_federation_state(
        &self,
        realm_id: &RealmId,
        state_token: &str,
    ) -> Result<federation::StateBag, IdentityError>;

    fn put_confirm_link_ticket(
        &self,
        ticket: &federation::ConfirmLinkTicket,
    ) -> Result<(), IdentityError>;

    fn take_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<federation::ConfirmLinkTicket, IdentityError>;

    fn get_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<federation::ConfirmLinkTicket, IdentityError>;

    fn link_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<(), IdentityError>;

    fn unlink_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError>;

    fn find_user_by_external_identity(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<Option<UserId>, IdentityError>;

    fn list_external_identities_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<(crate::core::IdpId, String)>, IdentityError>;

    fn get_or_create_saml_signing_key(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<std::sync::Arc<crate::identity::tokens::RsaSigningKey>, IdentityError>;

    fn put_saml_state(&self, bag: &federation::saml::SamlStateBag) -> Result<(), IdentityError>;

    fn take_saml_state(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<federation::saml::SamlStateBag, IdentityError>;

    fn mark_saml_assertion_consumed(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        assertion_id: &str,
        expires_at_secs: i64,
    ) -> Result<(), IdentityError>;

    fn import_realm(
        &self,
        request: &CreateRealmRequest,
        requested_id: Option<RealmId>,
        signing_key_pkcs8: Option<&[u8]>,
    ) -> Result<Realm, IdentityError>;

    fn import_user(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<User, IdentityError>;

    fn import_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>>;

    fn restore_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>>;

    fn import_admin_user(&self, request: &ImportUserRequest) -> Result<User, IdentityError>;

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

    fn import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    fn validate_import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<(), IdentityError>;

    fn seed_demo_users(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        spec: &DemoSeedSpec,
    ) -> Result<DemoSeedOutcome, IdentityError>;

    fn set_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        external_id: &str,
    ) -> Result<(), IdentityError>;

    fn clear_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn get_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError>;

    fn find_user_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<User>, IdentityError>;

    fn set_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        external_id: &str,
    ) -> Result<(), IdentityError>;

    fn clear_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError>;

    fn get_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<String>, IdentityError>;

    fn find_group_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<Organization>, IdentityError>;

    fn create_webhook(
        &self,
        realm_id: &RealmId,
        req: &CreateWebhookRequest,
    ) -> Result<Webhook, IdentityError>;

    fn get_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<Option<Webhook>, IdentityError>;

    fn list_webhooks(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Webhook>, IdentityError>;

    fn update_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
        req: &UpdateWebhookRequest,
    ) -> Result<Webhook, IdentityError>;

    fn delete_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<(), IdentityError>;

    fn create_agent(
        &self,
        realm_id: &RealmId,
        request: &types::CreateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn get_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Option<types::Agent>, IdentityError>;

    fn update_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &types::UpdateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn delete_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError>;

    fn list_agents(
        &self,
        realm_id: &RealmId,
        query: &types::ListAgentsQuery,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<types::Page<types::Agent>, IdentityError>;

    fn suspend_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn reactivate_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn revoke_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn create_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &types::CreateAgentApiKeyRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::CreateAgentApiKeyResponse, IdentityError>;

    fn list_agent_credentials(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Vec<types::AgentCredential>, IdentityError>;

    fn revoke_agent_credential(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        cred_id: &crate::core::AgentCredentialId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError>;

    fn verify_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        plaintext_key_hex: &str,
    ) -> Result<bool, IdentityError>;

    fn active_org_context(
        &self,
        realm_id: &RealmId,
        org_id: Option<OrganizationId>,
    ) -> Option<OrganizationId>;

    fn sweep_expired(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::identity::cleanup::CleanupStats, IdentityError>;

    fn merge_search_index(
        &self,
        realm_id: &RealmId,
        max_entries: usize,
    ) -> Result<usize, IdentityError>;

    fn flush_approval_webhook_outbox(&self, realm_id: &RealmId) -> (u64, u64);

    fn is_storage_healthy(&self) -> bool {
        true
    }

    fn is_write_fenced(&self) -> bool {
        false
    }

    fn export_all_users(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, User>,
    ) -> Result<(), IdentityError>;

    fn export_all_credentials(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, CredentialExport>,
    ) -> Result<(), IdentityError>;

    fn export_all_mfa_factors(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, MfaFactorExport>,
    ) -> Result<(), IdentityError>;

    fn import_mfa_factor(
        &self,
        realm_id: &RealmId,
        factor: &MfaFactorExport,
        overwrite: bool,
    ) -> Result<crate::core::ImportOutcome, IdentityError>;

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>>;

    fn export_all_organization_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationMembership>,
    ) -> Result<(), IdentityError>;

    fn import_organization_membership(
        &self,
        realm_id: &RealmId,
        membership: &OrganizationMembership,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_consents(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ConsentExport>,
    ) -> Result<(), IdentityError>;

    fn import_consent(
        &self,
        realm_id: &RealmId,
        consent: &ConsentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_agents(&self, realm_id: &RealmId) -> Result<Vec<AgentExport>, IdentityError>;

    fn import_agent(
        &self,
        realm_id: &RealmId,
        export: &AgentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_identity_providers(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError>;

    fn import_identity_provider(
        &self,
        realm_id: &RealmId,
        idp: &crate::identity::federation::IdpConfig,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_federation_links(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, FederationLinkExport>,
    ) -> Result<(), IdentityError>;

    fn import_federation_link(
        &self,
        realm_id: &RealmId,
        link: &FederationLinkExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_webhooks(&self, realm_id: &RealmId) -> Result<Vec<Webhook>, IdentityError>;

    fn import_webhook(
        &self,
        realm_id: &RealmId,
        webhook: &Webhook,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_realm_saml_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, IdentityError>;

    fn import_realm_saml_key(
        &self,
        realm_id: &RealmId,
        plaintext_json: &[u8],
    ) -> Result<(), IdentityError>;

    fn export_all_scim_mappings(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ScimMappingExport>,
    ) -> Result<(), IdentityError>;

    fn import_scim_mapping(
        &self,
        realm_id: &RealmId,
        mapping: &ScimMappingExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_invitations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationInvitation>,
    ) -> Result<(), IdentityError>;

    fn import_invitation(
        &self,
        realm_id: &RealmId,
        invitation: &OrganizationInvitation,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_retiring_signing_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError>;

    fn import_retiring_signing_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_realm_signing_key_pkcs8(&self, realm_id: &RealmId) -> Result<Vec<u8>, IdentityError>;

    fn export_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, IdentityError>;

    fn import_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_retiring_id_token_rsa_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError>;

    fn import_retiring_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_revocations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RevocationExport>,
    ) -> Result<(), IdentityError>;

    fn import_revocation(
        &self,
        realm_id: &RealmId,
        revocation: &RevocationExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn read_snapshot(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn crate::storage::StorageEngine>>, IdentityError> {
        Ok(None)
    }

    fn read_view(
        &self,
        _storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
        _rbac: std::sync::Arc<dyn crate::rbac::RbacEngine>,
        _audit: std::sync::Arc<dyn crate::audit::AuditEngine>,
    ) -> Result<Option<std::sync::Arc<dyn IdentityEngine>>, IdentityError> {
        Ok(None)
    }

    fn issue_email_otp(
        &self,
        realm_id: &RealmId,
        email: &str,
        otp_hmac_key_bytes: &[u8],
        email_service: &email::EmailService,
        realm_branding: Option<&email::EmailBranding>,
        now_unix_ts: u64,
    ) -> Result<String, IdentityError>;

    fn verify_email_otp(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        email: &str,
        candidate_code: &str,
        otp_hmac_key_bytes: &[u8],
        now_unix_ts: u64,
    ) -> Result<(), IdentityError>;

    fn sv_list_deltas(
        &self,
        realm_id: &RealmId,
        since: u64,
        limit: usize,
    ) -> Result<Option<SvDeltaResponse>, IdentityError>;

    fn sv_snapshot(&self, realm_id: &RealmId) -> Result<SvSnapshotResponse, IdentityError>;

    fn sv_bump_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<u64, IdentityError>;

    fn sv_bump_all(&self, realm_id: &RealmId) -> Result<usize, IdentityError>;

    fn check_and_record_dpop_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        now_secs: i64,
    ) -> Result<(), IdentityError>;

    fn get_realm_dpop_nonce_secret(&self, realm_id: &RealmId) -> Result<[u8; 32], IdentityError>;

    fn register_protected_resource(
        &self,
        realm_id: &RealmId,
        request: &types::RegisterProtectedResourceRequest,
    ) -> Result<types::ProtectedResource, IdentityError>;

    fn get_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &ResourceServerId,
    ) -> Result<Option<types::ProtectedResource>, IdentityError>;

    fn list_protected_resources(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<types::ProtectedResource>, IdentityError>;

    fn update_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &ResourceServerId,
        request: &types::UpdateProtectedResourceRequest,
    ) -> Result<types::ProtectedResource, IdentityError>;

    fn delete_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &ResourceServerId,
    ) -> Result<(), IdentityError>;

    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        declared: &[types::RegisterProtectedResourceRequest],
    ) -> Result<types::ProtectedResourceReconcileReport, IdentityError>;

    fn canonical_protected_resource(
        &self,
        realm_id: &RealmId,
        resource: &str,
    ) -> Result<String, IdentityError>;

    fn rfc8693_token_exchange(
        &self,
        realm_id: &RealmId,
        request: &types::Rfc8693Request,
    ) -> Result<types::Rfc8693Response, IdentityError>;

    fn check_and_record_actor_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        now_secs: i64,
        exp_secs: i64,
    ) -> Result<(), IdentityError>;

    fn list_delegation_grants(
        &self,
        realm_id: &RealmId,
        user_sub: &str,
    ) -> Result<Vec<types::DelegationGrantEntry>, IdentityError>;

    fn revoke_delegation_grant(
        &self,
        realm_id: &RealmId,
        delegation_id: &str,
        user_sub: &str,
    ) -> Result<(), IdentityError>;

    fn create_approval_request(
        &self,
        realm_id: &RealmId,
        request: &types::CreateApprovalRequestInput,
    ) -> Result<types::ApprovalRequest, IdentityError>;
    fn get_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
    ) -> Result<types::ApprovalRequest, IdentityError>;
    fn approve_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        capability_ttl_secs: Option<i64>,
    ) -> Result<types::ApprovalRequestResponse, IdentityError>;
    fn deny_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        reason: Option<String>,
    ) -> Result<types::ApprovalRequestResponse, IdentityError>;
    fn list_approval_requests(
        &self,
        realm_id: &RealmId,
        status_filter: Option<types::ApprovalRequestStatus>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<types::Page<types::ApprovalRequest>, IdentityError>;

    fn validate_capability_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        tool_name: &str,
        action: &str,
        caller_sub: &str,
    ) -> Result<crate::core::AgentId, IdentityError>;

    fn issue_aat(
        &self,
        realm_id: &RealmId,
        request: &types::IssueAatRequest,
    ) -> Result<types::AatResponse, IdentityError>;

    fn derive_aat(
        &self,
        realm_id: &RealmId,
        request: &types::DeriveAatRequest,
    ) -> Result<types::AatResponse, IdentityError>;

    fn validate_aat(
        &self,
        realm_id: &RealmId,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<types::AatClaims, IdentityError>;

    fn revoke_aat(&self, realm_id: &RealmId, jti: &str) -> Result<(), IdentityError>;

    fn issue_transaction_token(
        &self,
        realm_id: &RealmId,
        request: &types::CreateTransactionTokenRequest,
    ) -> Result<types::TransactionTokenResponse, IdentityError>;

    fn consume_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<types::TransactionTokenClaims, IdentityError>;

    fn block_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError>;

    fn unblock_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError>;

    fn create_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        request: &types::CreateCrossRealmPolicyRequest,
    ) -> Result<types::CrossRealmTrustPolicy, IdentityError>;

    fn get_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<Option<types::CrossRealmTrustPolicy>, IdentityError>;

    fn list_cross_realm_policies(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<types::CrossRealmTrustPolicy>, IdentityError>;

    fn delete_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<(), IdentityError>;

    fn check_cross_realm_policy(
        &self,
        target_realm: &RealmId,
        source_realm: &RealmId,
        capability: &str,
    ) -> Result<bool, IdentityError>;

    fn register_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        request: &types::RegisterSpiffeIdRequest,
    ) -> Result<types::SpiffeIdentityMapping, IdentityError>;

    fn lookup_agent_by_spiffe_id(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> Result<Option<AgentId>, IdentityError>;

    fn delete_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError>;

    fn validate_spiffe_svid(
        &self,
        realm_id: &RealmId,
        der_cert: &[u8],
    ) -> Result<AgentId, IdentityError>;
}
