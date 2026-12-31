#![forbid(unsafe_code)]

mod api;
mod argon2_pool;
pub mod audit_prune;
pub mod backchannel_logout;
pub mod claims_config;
pub(crate) mod cleanup;
pub mod client_auth;
pub mod client_metadata;
pub mod clock_guard;
pub(crate) mod credentials;
pub mod dpop;
pub mod email;
mod engine;
pub mod error;
mod facade;
pub mod federation;
pub mod hibp;
pub mod host_operator;
pub mod kdf_gate;
pub mod kek_rotation;
pub(crate) mod keys;
#[cfg(any(test, feature = "test-hooks"))]
pub mod keys_test_helpers;
pub(crate) mod magic_link;
pub mod mcp;
pub mod mfa_policy;
pub mod migration;
pub mod oidc;
pub mod onboarding;
pub mod operator_token;
pub(crate) mod otp;
mod paging;
mod passkey_prompt;
pub mod prelude;
pub mod ra_token;
pub(crate) mod realm_limits;
pub mod realm_rounds;
pub mod search;
pub(crate) mod search_index;
pub mod second_factors;
pub mod signing_key_probe;
pub mod step_up;
pub mod tokens;
pub(crate) mod totp;
mod types;
pub mod user_code;
pub mod user_create_gate;
pub(crate) mod user_index;
pub(crate) mod validation;
pub(crate) mod webauthn;

pub use crate::storage::kek as key_encryption;
pub use api::{
    AccountFlowEngine, AgentEngine, AuthorizeEngine, ClientEngine, ConsentEngine, CredentialEngine,
    DelegationEngine, DeviceFlowEngine, EngineControl, FederationEngine, KeyEngine, MfaEngine,
    OidcEndpointEngine, OrganizationEngine, RealmEngine, RealmWebhookEngine, RecordEngine,
    SessionEngine, TokenEngine, UserEngine,
};
pub use argon2_pool::{configure_argon2_memory_pool, Argon2PoolSize};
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
pub use facade::{IdentityFacade, MAX_IDENTITY_CALLS};
pub(crate) use kdf_gate::admitted_for_hashing;
pub use kdf_gate::{
    admin_gate, gate, gate_for_realm, init_admin_gate, init_gate, KdfClass, KdfGate, KdfGateConfig,
    KdfGateError, KdfPermit, DEFAULT_ADMIN_MAX_IN_FLIGHT, DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS,
    DEFAULT_KDF_NICE, DEFAULT_PRESSURE_WINDOW_SECS, DEFAULT_TRUSTED_MAX_QUEUE_WAIT_MS,
    MAX_KDF_IN_FLIGHT, MAX_KDF_NICE,
};
pub use magic_link::{MagicLinkResponse, MagicLinkSignIn};
pub use mfa_policy::{
    mfa_can_be_met, realm_requires_mfa, realms_with_mfa_off, settings_no_method_can_meet,
    MfaSetting, OrgMfaSetting, UnmetMfaSettings,
};
pub use oidc::{
    fuzz_parse_token_exchange, AccessTokenAuthorization, ApplicationStatus, AuthorizationRequest,
    AuthorizationResponse, ClientCredentialsRequest, ClientCredentialsResponse, ClientTrustLevel,
    CodeChallengeMethod, DecidePermissionRequest, DecidePermissionResponse, DeclaredClient,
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
pub use otp::MailedCodeUse;
pub use paging::{cap_page_size, credential_history_prefix, credential_prefix, MAX_PAGE_SIZE};
pub use second_factors::{
    FactorEnrolment, OfferedMethods, SecondFactor, SecondFactors, SignInStep,
};
pub use step_up::{
    password_retry_after, set_up_needs_new_sign_in, step_up_need, step_up_takes_a_tap,
    totp_retry_after, verify_operator_step_up, verify_step_up, SecondFactorProof, SignedIn,
    StepUpAssertion, StepUpError, StepUpNeed, StepUpProof,
};
pub use tokens::{
    decode_claims_unverified, validate_token_with_time, verify_assertion_signature,
    verify_rs256_id_token_signature, verify_token_signature, CnfClaim, IssueTokenRequest, Jwk,
    JwksDocument, JwtAssertionClaims, RsaIdTokenSigningKey, SigningKey, TokenClaims, TokenConfig,
    TokenPair, RSA_ID_TOKEN_MIN_MODULUS_BITS, RSA_ID_TOKEN_MODULUS_BITS,
};
pub use totp::{is_totp_code, RecoveryCodes, TotpEnrollment};
pub use types::{
    canonicalize_scopes, AttributeDefinition, AttributeDefinitions, AttributeType, AuthTime,
    AuthorizationScopes, BeforeUserWrite, BreachCheckConfig, BulkResult, ChangedEmail, CidrPolicy,
    ConsentDecision, ConsentDisclosure, ConsentExport, ConsentGrant, ConsentKey, ConsentListEntry,
    ConsentPreview, ConsentRecord, ConsentState, ConsentSurface, CreateInvitationRequest,
    CreateOrganizationRequest, CreateRealmRequest, CreateScimUserRequest, CreateUserRequest,
    CreateWebhookRequest, CredentialExport, DcrPolicy, DeclaredUser, DemoSeedOutcome, DemoSeedSpec,
    ExternalIdChange, FederationLinkExport, ImportClientRequest, ImportRecords, ImportUserRequest,
    ImportedApplication, InvitationAcceptor, InvitationDetails, InvitationStatus, MfaFactorExport,
    MfaProof, MigrationReport, NewMember, Organization, OrganizationConfig, OrganizationInvitation,
    OrganizationMembership, OrganizationRole, OrganizationStatus, Page, PasskeyPrompt,
    PasswordEmail, PasswordEmailKind, PasswordPolicy, PendingAuthorizationRequest,
    PendingEmailChange, ProviderSignIn, RawCredential, Realm, RealmConfig, RealmQuotaConfig,
    RealmStatus, RegisterUserRequest, RegisterUserResponse, RegistrationMail, RegistrationPolicy,
    RequiredAction, RestoredUserState, SamlKeyStep, ScimMappingExport, ScimMappingKind,
    ScimMembersStored, ScimUserChange, ScopesByResource, Session, SessionContext,
    SessionLimitPolicy, SignInMethod, UpdateOrganizationRequest, UpdateRealmRequest,
    UpdateScimOrganizationRequest, UpdateScimUserRequest, UpdateUserRequest, UpdateWebhookRequest,
    User, UserStatus, VerificationOrigin, WebAuthnAttestationPolicy, Webhook,
};
pub use types::{
    AatClaims, AatConstraints, AatResponse, AatToolPermission, Agent, AgentAatRequest, AgentExport,
    AgentLoginRequest, AgentNotServed, AgentOwner, AgentStatus, AgentTransactionRequest,
    ApprovalDecider, ApprovalRequest, ApprovalRequestStatus, CallParameters, CapabilityTokenInfo,
    CreateAgentRequest, CreateApprovalRequestInput, CreateCrossRealmPolicyRequest,
    CreateTransactionTokenRequest, CreatedAgent, CrossRealmTrustPolicy, DelegationGrantEntry,
    DeriveAatRequest, IssueAatRequest, ListAgentsQuery, ParameterValue, ProtectedResource,
    ProtectedResourceReconcileReport, RealmRestoreStart, RegisterProtectedResourceRequest,
    RestoreRunId, RetiringSigningKeyExport, RevocationExport, Rfc8693Request, Rfc8693Response,
    StoredDelegationGrant, ToolCall, ToolCaller, TransactionTokenClaims, TransactionTokenResponse,
    UpdateAgentLoginRequest, UpdateAgentRequest, UpdateProtectedResourceRequest,
    CROSS_REALM_ADMIN_CAPABILITY,
};
pub use user_create_gate::{
    init_user_create_gate, user_create_gate, UserCreateGate, UserCreateGateConfig,
    UserCreateGateError, UserCreatePermit, DEFAULT_USER_CREATE_MAX_IN_FLIGHT,
    DEFAULT_USER_CREATE_MAX_QUEUE_WAIT_MS,
};
pub use validation::fuzz_validate_redirect_uri;
pub(crate) use validation::{
    validate_cors_origin, validate_email, validate_logout_uri, validate_realm_name,
    validate_redirect_uri,
};
pub(crate) use webauthn::{attestation_to_ask_for, PASSKEY_ALGORITHMS};
pub use webauthn::{
    fuzz_parse_webauthn, AuthenticationOptions, ClientExtensionResults,
    CompleteAuthenticationParams, LargeBlobInputs, LargeBlobOutputs, PrfInputs,
    RegistrationExtensionInputs, RegistrationOptions, WebAuthnAuthResult, WebAuthnCredentialInfo,
};

use crate::audit::AuditContext;
use crate::core::{
    ClientId, ImportOutcome, InvitationId, OrganizationId, PageRequest, PagedResult, RealmId,
    ResourceServerId, SessionId, Timestamp, UserId, WebhookId,
};

pub trait IdentityEngine:
    RealmEngine
    + UserEngine
    + CredentialEngine
    + MfaEngine
    + SessionEngine
    + TokenEngine
    + KeyEngine
    + AccountFlowEngine
    + ConsentEngine
    + OrganizationEngine
    + FederationEngine
    + AgentEngine
    + DelegationEngine
    + RecordEngine
    + EngineControl
    + ClientEngine
    + AuthorizeEngine
    + DeviceFlowEngine
    + OidcEndpointEngine
    + RealmWebhookEngine
{
}
