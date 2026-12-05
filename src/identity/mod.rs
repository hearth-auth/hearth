//! Identity engine: users, credentials, sessions, realms, and tokens.
//!
//! Domain logic layer that orchestrates authentication flows.
//! Depends on `storage` (for persistence) and `core` (for shared types).
//! May call `authz` (lateral dependency). Never the reverse.

pub mod approval_notifier;
pub(crate) mod argon2_pool;
pub mod audit_prune;
pub mod claims_config;
pub(crate) mod cleanup;
pub mod client_auth;
pub(crate) mod credentials;
pub mod dpop;
pub mod email;
mod engine;
pub mod error;
pub mod federation;
pub mod hibp;
pub mod kdf_gate;
pub mod kek_rotation;
pub mod key_encryption;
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

/// Public re-implementations of key-storage helpers for integration tests and
/// the `test-hooks` feature.  Not part of the stable public API.
#[cfg(any(test, feature = "test-hooks"))]
pub mod keys_test_helpers {
    use crate::core::RealmId;

    /// Returns the nil-UUID system realm used for internal key storage.
    pub fn system_realm_id() -> RealmId {
        RealmId::new(uuid::Uuid::nil())
    }

    /// Returns the storage key for the global Ed25519 signing key.
    pub fn encode_global_signing_key() -> Vec<u8> {
        b"sys:global:key".to_vec()
    }

    /// Returns the storage key for a per-realm Ed25519 signing key.
    pub fn encode_realm_signing_key(realm_id: &RealmId) -> Vec<u8> {
        format!("realm:key:{}", realm_id.as_uuid()).into_bytes()
    }

    /// Returns `true` when the given storage key holds cryptographic key
    /// material that must never appear in admin exports or scans.
    pub fn is_key_material(key: &[u8]) -> bool {
        super::keys::is_key_material(key)
    }
}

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
pub use kdf_gate::{
    admin_gate, gate, gate_for_realm, init_admin_gate, init_gate, KdfGate, KdfGateConfig,
    KdfGateError, DEFAULT_ADMIN_MAX_IN_FLIGHT, DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS,
};
pub use magic_link::MagicLinkResponse;
pub use mfa_policy::{realm_requires_mfa, realms_with_mfa_off};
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
    AatClaims, AatResponse, AatToolPermission, Agent, AgentCredential, AgentCredentialKind,
    AgentExport, AgentOwner, AgentStatus, ApprovalRequest, ApprovalRequestResponse,
    ApprovalRequestStatus, CapabilityTokenInfo, CreateAgentApiKeyRequest,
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

// Maximum page size for all paginated list operations (A-23).
// Callers supplying `limit > MAX_PAGE_SIZE` receive `IdentityError::InvalidInput`.
// This constant is also re-exported from `crate::abuse::MAX_PAGE_SIZE`.

// ─────────────────────────────────────────────────────────────────────────────
// Migration helpers (pepper rotation tooling)
// ─────────────────────────────────────────────────────────────────────────────

/// Returns the storage scan prefix for credentials (used by migration tools).
#[must_use]
pub fn credential_scan_prefix_for_migration() -> Vec<u8> {
    crate::identity::keys::credential_scan_prefix()
}

pub const MAX_PAGE_SIZE: usize = crate::abuse::MAX_PAGE_SIZE;

/// Clamps `limit` to [`MAX_PAGE_SIZE`], returning an `IdentityError` if the
/// caller requested more rows than the cap allows.
///
/// Handlers should call this before passing `limit` to any trait method.
///
/// # Errors
///
/// Returns `IdentityError::InvalidInput` when `limit > MAX_PAGE_SIZE`.
pub fn cap_page_size(limit: usize) -> Result<usize, IdentityError> {
    if limit > MAX_PAGE_SIZE {
        return Err(IdentityError::InvalidInput {
            reason: format!("page size {limit} exceeds maximum {MAX_PAGE_SIZE}"),
        });
    }
    Ok(limit)
}

/// Trait defining the identity engine interface.
///
/// Synchronous for Phase 0 — callers should use `spawn_blocking` for async
/// contexts. All operations require a `RealmId` for multi-realm isolation.
///
/// # Realm lifecycle
///
/// Phase 1 adds first-class realm management. Realms are stored in a
/// system namespace and each realm gets an independent Ed25519 signing
/// key for token issuance.
pub trait IdentityEngine: Send + Sync {
    // ===== Realm lifecycle =====

    /// Creates a new realm with the given configuration.
    ///
    /// Generates a `RealmId`, creates a per-realm Ed25519 signing key,
    /// and persists both the realm record and key material.
    fn create_realm(&self, request: &CreateRealmRequest) -> Result<Realm, IdentityError>;

    /// Retrieves a realm by ID. Returns `None` if not found.
    fn get_realm(&self, realm_id: &RealmId) -> Result<Option<Realm>, IdentityError>;

    /// Retrieves a realm by name. Returns `None` if not found.
    ///
    /// Uses the `realm:name:{name}` index for O(1) lookup.
    fn get_realm_by_name(&self, name: &str) -> Result<Option<Realm>, IdentityError>;

    /// Updates an existing realm's fields.
    ///
    /// Only non-`None` fields in the request are applied.
    fn update_realm(
        &self,
        realm_id: &RealmId,
        request: &UpdateRealmRequest,
    ) -> Result<Realm, IdentityError>;

    /// Whether signing `user_id` in needs a qualifying second factor (a
    /// passkey, a TOTP code or a recovery code) — the one MFA resolver (spec
    /// `mfa-policy`). It is the logical OR of the realm policy, any
    /// organization of the user that requires MFA, the client named by
    /// `client_id` (its `mfa_required`), and the user's roles listed in the
    /// realm's `mfa_required_roles`. Nothing loosens another's requirement.
    ///
    /// # Errors
    /// A realm, client, role or membership lookup failed; the caller refuses.
    fn effective_mfa_requirement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: Option<&ClientId>,
    ) -> Result<bool, IdentityError>;

    /// Records `required` as the system realm's `mfa_required` — the one
    /// write the system realm accepts, made at startup from the configured
    /// policy (spec `mfa-policy`). A change is audited as
    /// `MfaRequirementChanged`. Returns whether the stored value changed.
    ///
    /// # Errors
    /// A storage or audit failure.
    fn apply_system_realm_mfa_required(&self, required: bool) -> Result<bool, IdentityError>;

    /// Suspends (`suspended = true`) or reinstates a realm — the
    /// incident-response freeze control.
    ///
    /// Suspension reuses [`RealmStatus::Suspended`]: every token of the realm
    /// stops validating, its sessions are revoked, and no new session starts
    /// until the realm is reinstated. Only an `Active` or `Suspended` realm
    /// moves; the check runs under the realm-ops lock. The `RealmUpdated`
    /// audit event is attributed to `audit_ctx` and carries
    /// `previous_status` / `status`. YAML reconciliation never clears a
    /// suspension (it only unarchives).
    ///
    /// Returns the status the realm had before, and the updated realm.
    ///
    /// # Errors
    ///
    /// `SystemRealmProtected` for the system realm, `RealmNotFound`,
    /// `RealmArchived` for an archived or deleting realm.
    fn set_realm_suspended(
        &self,
        realm_id: &RealmId,
        suspended: bool,
        audit_ctx: &AuditContext,
    ) -> Result<(RealmStatus, Realm), IdentityError>;

    /// Deletes a realm and all associated data.
    ///
    /// Cascading deletion removes all users, sessions, credentials,
    /// authorization tuples, OAuth clients, and the realm's signing key.
    fn delete_realm(&self, realm_id: &RealmId) -> Result<(), IdentityError>;

    /// Returns the JWKS document for a specific realm.
    ///
    /// Each realm has its own signing key, so its JWKS document contains
    /// only that realm's public key. During a key rotation grace period both
    /// the new active key and any non-expired retiring keys are included.
    fn realm_jwks(&self, realm_id: &RealmId) -> Result<JwksDocument, IdentityError>;

    /// Generates a signed Required-Action session JWT for the OIDC login path.
    ///
    /// Signs with the realm's Ed25519 key. The `pending_actions` list is
    /// embedded in the token verbatim — callers are responsible for sorting by
    /// priority before calling this function. `flow` continues an existing
    /// flow ([`ra_token::RaClaims::flow`]); `None` starts a new one. The token
    /// records the user's current required-action generation.
    fn generate_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<RequiredAction>,
        oidc_params: ra_token::OidcParams,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError>;

    /// Generates a signed Required-Action session JWT for the direct browser
    /// login path.
    ///
    /// After all actions complete, the flow resumes by creating a session
    /// cookie and redirecting to `return_to` (or `/ui` when `None`).
    /// `mfa_proof` is what the login has proved so far; the session created
    /// when the flow ends records it (see [`ra_token::RaClaims::mfa_proof`]),
    /// and how the user signed in (`sign_in`, [`ra_token::RaClaims::sign_in`]).
    /// `flow` as for [`Self::generate_ra_token`].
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

    /// Validates a Required-Action session JWT using the realm's public key.
    ///
    /// Checks signature, `alg`/`typ` headers and expiry, and that the token
    /// was minted under the user's current required-action generation:
    /// revoking any of the user's sessions ends every flow under way
    /// ([`ra_token::RaTokenError::Revoked`], GA audit round 3, D-2). Returns
    /// the decoded claims on success.
    fn validate_ra_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        now: Timestamp,
    ) -> Result<ra_token::RaClaims, ra_token::RaTokenError>;

    /// Ends the required-action flow `claims` belongs to, once: the first
    /// call succeeds, and every later call for the same flow — a replayed
    /// copy of any of the flow's tokens — fails with
    /// [`IdentityError::InvalidToken`] (GA audit round 3, D-2). Callers claim
    /// the flow before the session or authorization code it ends in.
    fn consume_required_action_flow(
        &self,
        realm_id: &RealmId,
        claims: &ra_token::RaClaims,
    ) -> Result<(), IdentityError>;

    /// Rotates the Ed25519 signing key for a realm.
    ///
    /// Generates a new key, writes it as the active key, and stores the old
    /// key as a retiring key with a deadline of `now + grace_period_secs`.
    /// The JWKS endpoint will serve both keys until the deadline passes.
    fn rotate_realm_signing_key(
        &self,
        realm_id: &RealmId,
        grace_period_secs: u64,
    ) -> Result<(), IdentityError>;

    /// Creates a new user in the given realm.
    ///
    /// Validates input, normalizes the email, checks uniqueness, generates
    /// a `UserId`, and persists the user record with both primary and email
    /// index entries.
    ///
    /// Rejects the reserved system realm with `SystemRealmProtected`.
    /// To create an administrator, use [`Self::create_admin_user`].
    fn create_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
    ) -> Result<User, IdentityError>;

    /// Creates the local account for a just-in-time federated login, with
    /// the checks [`Self::create_user`] applies.
    ///
    /// `email_verified` is whether the upstream identity provider asserted
    /// that it verified `request.email`. A verified address gives an account
    /// in the engine's default status whose email is recorded as verified. An
    /// unverified one gives a `PendingVerification` account, exactly as
    /// self-registration does: `create_session` refuses it until the owner of
    /// the address consumes an email-verification token.
    ///
    /// A federated login used to create an `Active` account on whatever
    /// address the upstream named, verified or not (GA audit round 3, G-3).
    /// Behind an IdP that lets a user claim any address, that pre-created
    /// someone else's account — and Hearth's SAML IdP then asserted that
    /// address to every registered service provider.
    fn provision_federated_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        email_verified: bool,
    ) -> Result<User, IdentityError>;

    /// Creates a new user record in the reserved system realm.
    ///
    /// This is the only public entry point that writes into the system
    /// realm. It does *not* grant the `realm.admin` RBAC role —
    /// callers (onboarding, admin UI) must issue the corresponding
    /// `assign_role` call themselves so the two writes sit next to each
    /// other at the call site rather than hidden inside the engine.
    fn create_admin_user(&self, request: &CreateUserRequest) -> Result<User, IdentityError>;

    /// Retrieves a user by ID. Returns `None` if not found.
    fn get_user(&self, realm_id: &RealmId, user_id: &UserId)
        -> Result<Option<User>, IdentityError>;

    /// Retrieves a user by email address. Returns `None` if not found.
    ///
    /// The email is normalized (lowercase, trimmed, NFC) before lookup.
    fn get_user_by_email(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IdentityError>;

    /// Updates an existing user's fields.
    ///
    /// Only non-`None` fields in the request are applied. If the email changes,
    /// the old email index is removed and a new one is created (with uniqueness check).
    fn update_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
    ) -> Result<User, IdentityError>;

    /// Deletes a user by ID, removing both primary and email index entries.
    ///
    /// Returns `IdentityError::UserNotFound` if the user does not exist.
    fn delete_user(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError>;

    /// Creates a new user and emits exactly one `UserCreated` audit event
    /// attributed to the provided actor.
    ///
    /// Equivalent to [`Self::create_user`] but the caller supplies the audit
    /// context (actor identity + optional metadata such as `{"via":"admin_api"}`).
    /// Use this from protocol handlers that have an authenticated principal —
    /// it replaces the pattern of calling `create_user` then appending a second
    /// `UserCreated` event manually.
    fn create_user_attributed(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError>;

    /// Updates an existing user and emits exactly one `UserUpdated` audit event
    /// attributed to the provided actor.
    ///
    /// See [`Self::create_user_attributed`] for the design rationale.
    fn update_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError>;

    /// Deletes a user and emits exactly one `UserDeleted` audit event
    /// attributed to the provided actor.
    ///
    /// See [`Self::create_user_attributed`] for the design rationale.
    fn delete_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        audit_ctx: &AuditContext,
    ) -> Result<(), IdentityError>;

    /// Sets (or replaces) the password for a user.
    ///
    /// Hashes the password using Argon2id with the configured parameters
    /// and stores the credential. The user must exist.
    fn set_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError>;

    /// Verifies a password against the stored credential for a user.
    ///
    /// Returns `Ok(true)` if the password matches, `Ok(false)` if it does
    /// not match. Returns `Err` if the user or credential does not exist.
    ///
    /// If the stored credential uses a legacy algorithm (bcrypt/scrypt),
    /// a successful verification will automatically upgrade the hash to
    /// Argon2id.
    fn verify_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<bool, IdentityError>;

    /// Returns whether the account holds a password credential that the realm
    /// still accepts.
    ///
    /// Answers `Ok(false)` when the realm's `allowed_auth_methods` excludes
    /// `password`, because such a credential can no longer be presented. Used
    /// by [`crate::identity::step_up`] to decide whether a step-up proof can
    /// be demanded at all. Performs no hashing.
    ///
    /// # Errors
    ///
    /// Returns an error if the credential record cannot be read.
    fn has_password_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError>;

    /// Runs a dummy Argon2id hash of `password` and discards the result.
    ///
    /// Call this when a user is not found during login so the response
    /// timing is indistinguishable from a real failed verification, preventing
    /// user enumeration via timing side-channels.
    fn dummy_verify_password(&self, password: &CleartextPassword);

    /// Runs a dummy Argon2id verify of `password` under `realm_id`'s own
    /// credential parameters and discards the result.
    ///
    /// Use this, not [`Self::dummy_verify_password`], on a login's
    /// unknown-account arm: a realm that raises `password_memory_cost` /
    /// `password_time_cost` verifies real users at that cost, so the global
    /// dummy answered measurably faster for an address with no account
    /// (GA audit L14).
    fn dummy_verify_password_for_realm(&self, realm_id: &RealmId, password: &CleartextPassword);

    /// How long the account's login lockout still runs — the lockout
    /// [`Self::verify_password`] answers with [`IdentityError::RateLimited`]
    /// — or `None` when it is not engaged. Feeds the `Retry-After` of a
    /// locked step-up (GA sweep 4).
    fn login_lockout_remaining(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Option<std::time::Duration>;

    /// How long until [`Self::verify_totp`] checks a code for this account
    /// again after answering [`IdentityError::RateLimited`]: the node-local
    /// TOTP lockout's remaining time, or the end of the cluster-wide guess
    /// window, whichever is later. An upper bound, at most the 5-minute TOTP
    /// window. Feeds the `Retry-After` of a locked step-up (GA sweep 4).
    fn mfa_lockout_remaining(&self, realm_id: &RealmId, user_id: &UserId) -> std::time::Duration;

    /// Checks whether the given IP has exceeded the per-IP login rate limit
    /// for a realm. Returns `Err(RateLimited)` when blocked.
    ///
    /// The default implementation is a no-op (`Ok(())`); the embedded engine
    /// overrides it with a sliding-window counter.
    fn check_ip_login_rate_limit(
        &self,
        _realm_id: &RealmId,
        _ip: &str,
    ) -> Result<(), IdentityError> {
        Ok(())
    }

    /// Records a failed login attempt for the given IP so subsequent calls
    /// to `check_ip_login_rate_limit` can enforce the window threshold.
    ///
    /// The default implementation is a no-op; the embedded engine overrides.
    fn record_ip_login_attempt(&self, _realm_id: &RealmId, _ip: &str) {}

    /// Returns the number of seconds remaining in the current rate-limit window
    /// for an IP that has already hit its limit (for `Retry-After` headers).
    ///
    /// Returns 0 when the IP is not blocked. Default implementation returns 0.
    fn ip_login_retry_after_secs(&self, _realm_id: &RealmId, _ip: &str) -> u64 {
        0
    }

    /// Changes a user's password after verifying the old one.
    ///
    /// Returns `Err(InvalidCredential)` if the old password is wrong.
    /// Returns `Err(CredentialNotFound)` if no credential exists.
    fn change_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        old_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError>;

    /// Completes the `UPDATE_PASSWORD` required action once per
    /// required-action session token.
    ///
    /// Claims the single use of `ra_session_token` cluster-wide before
    /// writing, then changes the password (proving `current_password`), or
    /// sets it when the user has no password credential yet. A submission the
    /// engine refuses — wrong current password, password policy, reuse —
    /// releases the claim, so the user can correct it and resubmit with the
    /// same session. Returns `Err(InvalidToken)` when the token was already
    /// spent. `ra_expires_at` is the token's expiry; the claim marker lives
    /// until then.
    fn complete_required_password_update(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ra_session_token: &str,
        ra_expires_at: Timestamp,
        current_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError>;

    // ===== Session management =====

    /// Creates a new session bound to the given user.
    ///
    /// Generates a random `SessionId`, sets TTL from configuration,
    /// and persists the session record. The user must exist.
    ///
    /// `context` carries optional device and network metadata (IP, User-Agent)
    /// captured at the point of authentication. Pass `&SessionContext::default()`
    /// for API-originated or test sessions without browser context.
    ///
    /// When the realm sets `mfa_required`, the call is refused with
    /// `IdentityError::MfaRequired` unless `context.mfa_proof` says a second
    /// factor was used in this authentication. Enrolment alone does not pass
    /// the gate (audit 2026-08-28 §4.18#3).
    ///
    /// When the realm sets `webauthn_required`, the same refusal applies
    /// unless that second factor was a WebAuthn assertion that proved user
    /// verification (`MfaProof::ProvedWebAuthn`). A TOTP code, a recovery code
    /// or an OTP does not pass, however many passkeys the account holds
    /// (task 25.26).
    fn create_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
    ) -> Result<Session, IdentityError>;

    /// Looks up a session by ID.
    ///
    /// Returns `Ok(Some(session))` only if the session exists, is not
    /// expired, and has not been revoked. Returns `Ok(None)` for all
    /// other cases (enumeration resistance).
    fn get_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError>;

    /// Revokes a session immediately.
    ///
    /// After revocation, `get_session` will return `None`.
    /// Returns `Err(SessionNotFound)` if the session does not exist.
    fn revoke_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError>;

    /// Refreshes a session, extending its TTL from the current time.
    ///
    /// Returns the updated session. Returns `Err(SessionNotFound)` if
    /// the session does not exist, is expired, or has been revoked.
    /// Records no audit event: no session is created.
    fn refresh_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Session, IdentityError>;

    /// Lists all sessions belonging to a user, with offset-based pagination.
    ///
    /// Sessions are returned by their UUID ordering in the
    /// `ses:user:{user_uuid}:{session_uuid}` index.
    fn list_sessions_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        page: &PageRequest,
    ) -> Result<PagedResult<Session>, IdentityError>;

    /// Lists all active sessions in a realm, with offset-based pagination.
    ///
    /// Revoked sessions are excluded. Sessions are returned by their UUID
    /// ordering in the `ses:live:{session_uuid}` live-session index (#644);
    /// a page reads one page of session records, and the total is the kept
    /// count of that index.
    fn list_sessions_by_realm(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Session>, IdentityError>;

    /// One page of the live sessions of a realm in created-time order, with
    /// a key cursor (#847).
    ///
    /// The page walks the created-time index of `dir` from the cursor and
    /// keeps the sessions that `status` selects, until the page holds
    /// `limit` sessions (capped at
    /// [`MAX_PAGE_LIMIT`](crate::core::MAX_PAGE_LIMIT)) or the walk reaches
    /// its bound. A page that reaches the bound can hold fewer sessions and
    /// still have a next page. A cursor session that no longer exists gives
    /// the first page.
    fn session_page_by_cursor(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        status: crate::identity::search::SessionStatusFilter,
        cursor: &crate::identity::search::SessionPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::SessionCursorPage, IdentityError>;

    /// Revokes all active sessions (and their grant families) for a user.
    ///
    /// `keep` exempts one session from revocation so the caller's device
    /// can stay logged in after a sensitive credential mutation.
    /// Pass `None` to revoke every session.
    ///
    /// Returns the count of sessions that were actually revoked.
    fn revoke_all_user_sessions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&SessionId>,
    ) -> Result<u32, IdentityError>;

    // ===== Token management =====

    /// Issues an access/refresh token pair for a session.
    ///
    /// The user and session must exist and be valid. Tokens are signed
    /// with Ed25519 and contain claims binding the token to the user,
    /// session, and realm.
    fn issue_tokens(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
    ) -> Result<TokenPair, IdentityError>;

    /// Issues a token pair with explicit OAuth / org context.
    ///
    /// Compared to the plain `issue_tokens`, this method additionally:
    /// - Looks up the `OAuthClient` identified by `ctx.client_id` (if any)
    ///   and uses it as the client context for claim-profile gate evaluation.
    /// - Passes `ctx.granted_scopes` to the claim-profile resolver so
    ///   scope-gated claim mappings are evaluated correctly.
    /// - Embeds `ctx.oid` as the `oid` (org context) claim.
    ///
    /// The existing `issue_tokens` is a thin wrapper that calls this method
    /// with `TokenIssuanceContext::default()`.
    fn issue_tokens_with_context(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
        ctx: &TokenIssuanceContext,
    ) -> Result<TokenPair, IdentityError>;

    /// Mints a short-lived access token for a **system-realm** operator
    /// account (GA audit 3 DOC-2): the token the realm and cluster admin API
    /// need, carried as a Bearer with `X-Realm-ID` set to the nil UUID.
    ///
    /// The token is bound to a new session that expires with it (revoking
    /// that session revokes the token), carries the account's resolved RBAC
    /// claims — which must include `hearth.admin` — and has no usable refresh
    /// token. The issuance is written to the system realm's audit trail
    /// (actor, `issuer`, lifetime, `jti`; never the token) before the token
    /// is returned; if that write fails, no token is returned.
    ///
    /// The caller authenticates the requester first: this method runs no
    /// interactive gate. See [`OperatorTokenIssuer`].
    ///
    /// # Errors
    ///
    /// - [`IdentityError::InvalidInput`] — `ttl` is outside
    ///   [`OPERATOR_TOKEN_MIN_TTL`]..=[`OPERATOR_TOKEN_MAX_TTL`].
    /// - [`IdentityError::UserNotFound`] — no such account in the system realm.
    /// - [`IdentityError::UserNotVerified`] / [`IdentityError::Unauthorized`] —
    ///   the account is pending verification or disabled.
    /// - [`IdentityError::Unauthorized`] — the token would not carry
    ///   `hearth.admin`.
    /// - [`IdentityError::AuditFailure`] — the issuance could not be audited.
    fn issue_operator_token(
        &self,
        user_id: &UserId,
        ttl: std::time::Duration,
        issuer: &OperatorTokenIssuer,
    ) -> Result<OperatorToken, IdentityError>;

    /// Validates an access token: verifies the Ed25519 signature, enforces
    /// `exp`, checks the realm binding (`tid`), and confirms the session is
    /// still active. Returns decoded claims only when all checks pass.
    ///
    /// Returns `Arc<TokenClaims>` so the zero-allocation hot path can serve a
    /// warm token-claims-cache hit by bumping a refcount rather than deep-cloning
    /// every claim field (HEA-1771). `Arc<TokenClaims>` derefs to `TokenClaims`,
    /// so callers reading claim fields need no change.
    fn validate_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<std::sync::Arc<TokenClaims>, IdentityError>;

    /// Refreshes tokens: validates the refresh token, then issues a new pair.
    ///
    /// The refresh token's session must still be valid. The session's TTL
    /// is also refreshed. Returns a new token pair with updated expiration.
    ///
    /// Rotation is mandatory and has no fallback. The presented token must
    /// carry an `fid` naming a live grant family whose current hash it matches;
    /// a stale hash is treated as theft and revokes the family and its session,
    /// and a token carrying no `fid` at all is refused rather than served by a
    /// weaker path (audit 2026-08-28 §4.16#6). A family revoked by logout,
    /// `revoke_token`, client deletion or consent revocation fails here with
    /// [`IdentityError::TokenRevoked`].
    ///
    /// `dpop_jkt` is the JWK thumbprint extracted from the DPoP proof header on
    /// the current request (RFC 9449). A client registered with
    /// `dpop_bound_access_tokens` requires it; the refreshed access token will carry `cnf.jkt` bound to this thumbprint.
    fn refresh_tokens(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
    ) -> Result<TokenPair, IdentityError>;

    /// [`Self::refresh_tokens`] for a token request that carries an RFC 8707
    /// `resource`. An absent `resource`, or one equal in canonical form to
    /// the grant's resource, is accepted; any other value fails with
    /// `invalid_target`. A refresh never switches resource.
    fn refresh_tokens_for_resource(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
        resource: Option<&str>,
    ) -> Result<TokenPair, IdentityError>;

    /// Returns the JWKS document containing public keys for external verification.
    fn jwks(&self) -> JwksDocument;

    // ===== OIDC / OAuth 2.0 =====

    /// Registers a new OAuth 2.0 client.
    ///
    /// Validates the client name and redirect URIs, generates a `ClientId`,
    /// and persists the client record.
    fn register_client(
        &self,
        realm_id: &RealmId,
        request: &RegisterClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    /// Initiates an OAuth 2.0 authorization code flow.
    ///
    /// Validates the client, redirect URI, response type, and state parameter.
    /// Generates a cryptographically random authorization code, stores it
    /// (hashed), and returns the code with the echoed state.
    ///
    /// The code records no second-factor proof, so the session its exchange
    /// opens proves none ([`MfaProof::None`]); a code minted for a browser
    /// session goes through [`Self::authorize_from_session`].
    fn authorize(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationResponse, IdentityError>;

    /// The scopes `/authorize` would grant `user_id` for this client, scope
    /// string, RFC 8707 resource and `organization` parameter
    /// (`scope-consent-integrity` design §1, §2, §5), and whether a stored
    /// consent covers them. The browser gate calls it before the consent
    /// screen, so the screen lists only what can be granted.
    ///
    /// A refusal is `InvalidScope`, `InvalidTarget` for an unregistered
    /// resource, or `OrganizationAccessDenied` for an organization the user
    /// cannot sign in to.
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

    /// [`Self::authorize`] for a code minted from a browser session whose
    /// login proved `mfa_proof`. The code records it, and the session its
    /// exchange opens records exactly that proof — never more (GA audit
    /// round 3, D-7). The exchange used to open every token session as
    /// `MfaProof::Inherited`, which every later second-factor gate read as
    /// proved.
    ///
    /// `session_id` is that browser session. The exchange links the token
    /// session to it, so RP-initiated logout ends it too
    /// (`rp-initiated-logout`). `None` when no browser session exists, as
    /// at the end of a required-action flow.
    fn authorize_from_session(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        mfa_proof: MfaProof,
        session_id: Option<&SessionId>,
    ) -> Result<AuthorizationResponse, IdentityError>;

    /// [`Self::authorize`] for a surface that cannot show a consent screen —
    /// JSON `POST /authorize` and `POST /realms/{realm}/authorize`, which mint
    /// a code from a bearer token alone.
    ///
    /// `bearer` is the validated claims of the caller's bearer token, which
    /// must belong to `request.user_id` and name a session. A token issued
    /// to a client (RFC 9068 `client_id`) may authorize that client only; a
    /// first-party session token (no `client_id`) a first-party client only.
    /// Anything else fails with [`IdentityError::ClientMismatch`] (GA audit 3
    /// B-1). Issues only when the client has no consent step or a stored
    /// consent covers what the grant discloses — the browser consent gate's
    /// rule — and otherwise fails with
    /// [`IdentityError::ConsentRequired`] (GA audit B2). For a client or role
    /// that demands a second factor, the token's session must have proved
    /// one, or the call fails with [`IdentityError::MfaRequired`] (the
    /// browser MFA-use gate's rule, GA audit B5). [`Self::authorize`] is for
    /// callers that have already run those gates interactively.
    fn authorize_non_interactive(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: &TokenClaims,
    ) -> Result<AuthorizationResponse, IdentityError>;

    /// Exchanges an authorization code for access, ID, and refresh tokens.
    ///
    /// Validates the code (exists, not expired, not used, correct client and
    /// redirect URI), verifies PKCE if a code challenge was present, marks
    /// the code as used, creates a session, and issues tokens.
    fn exchange_authorization_code(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
    ) -> Result<OidcTokenResponse, IdentityError>;

    /// Returns the OIDC Discovery document.
    ///
    /// Contains metadata about the provider's endpoints, supported response
    /// types, signing algorithms, and PKCE methods.
    fn oidc_discovery(&self) -> OidcDiscoveryDocument;

    /// Processes RP-initiated logout (OIDC RPL §2 + OIDC BCL §2.5).
    ///
    /// Revokes the identified session and its associated refresh-token grant
    /// families, then collects back-channel and front-channel logout targets
    /// for all RPs that received tokens under this session. Pre-signs a
    /// logout token for each back-channel target so the HTTP layer can fan
    /// out notifications without touching cryptographic material directly.
    ///
    /// Accepts an expired `id_token_hint` per the OIDC spec (§2, ¶3). When
    /// neither an `id_token_hint` nor an explicit `session_id` is supplied,
    /// returns `InvalidToken`.
    fn initiate_logout(
        &self,
        realm_id: &RealmId,
        request: &oidc::RpLogoutRequest,
    ) -> Result<oidc::RpLogoutResult, IdentityError>;

    /// Returns a per-realm OIDC Discovery document.
    ///
    /// The `issuer` in the returned document is `{base_issuer}/realms/{name}`,
    /// enabling distinct OIDC issuers per realm. All endpoint URLs are prefixed
    /// with the per-realm issuer.
    ///
    /// Returns `RealmNotFound` when the realm does not exist.
    fn realm_oidc_discovery(
        &self,
        realm_id: &RealmId,
    ) -> Result<OidcDiscoveryDocument, IdentityError>;

    // ===== OAuth 2.0 Extended (Step 22) =====

    /// Issues an access token via the Client Credentials Grant (RFC 6749 §4.4).
    ///
    /// Verifies the client secret using Argon2id, then issues an access token
    /// scoped to the client (no user context). Per RFC 6749 §4.4.3, refresh
    /// tokens SHOULD NOT be included.
    fn client_credentials_token(
        &self,
        realm_id: &RealmId,
        request: &ClientCredentialsRequest,
    ) -> Result<ClientCredentialsResponse, IdentityError>;

    /// Issues an access token via the JWT Bearer Grant (RFC 7523).
    ///
    /// Validates the JWT assertion against the client's registered Ed25519
    /// public key, enforces RFC 7523 §3 claim constraints (`iss`, `aud`,
    /// `exp`), and prevents JTI replay.  Issues a sessionless access token
    /// analogous to the client credentials grant.
    fn jwt_bearer_token(
        &self,
        realm_id: &RealmId,
        request: &JwtBearerRequest,
    ) -> Result<ClientCredentialsResponse, IdentityError>;

    /// Verifies a `private_key_jwt` client assertion per RFC 7523 §2.2.
    ///
    /// Validates signature, `iss == sub == client_id`, `exp` in the future,
    /// `aud` contains the realm issuer URL, and JTI replay prevention.
    /// `client_id` means the value the client was issued at registration (the
    /// bare UUID), exactly — not the internal `client_<uuid>` display form.
    fn verify_client_assertion(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        assertion: &str,
    ) -> Result<(), IdentityError>;

    /// Verifies a JAR (RFC 9101) signed request object.
    ///
    /// Looks up the client's registered `jwks`, selects the key matching the
    /// JWT header `kid`/`alg`, verifies the signature (EdDSA or RS256), and
    /// validates `iss == client_id` (and a `client_id` claim, when present,
    /// `== client_id`), `aud` contains the realm issuer URL, and `exp` is in
    /// the future. `client_id` means the value the client was issued (the bare
    /// UUID), exactly. Returns the decoded [`JarClaims`] on success.
    ///
    /// Rejects `alg: none`, missing JWKS, unknown `kid`, and any claim
    /// validation failure with [`IdentityError::InvalidJar`].
    fn verify_jar(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        request_jwt: &str,
    ) -> Result<JarClaims, IdentityError>;

    /// Initiates a Device Authorization Grant (RFC 8628).
    ///
    /// Generates a device code and a short user code, stores them, and
    /// returns the verification URI and polling interval.
    fn device_authorize(
        &self,
        realm_id: &RealmId,
        request: &DeviceAuthorizationRequest,
    ) -> Result<DeviceAuthorizationResponse, IdentityError>;

    /// Approves a device authorization by user code.
    ///
    /// Transitions the device code status from `Pending` to `Approved`. The
    /// device's token session proves no second factor ([`MfaProof::None`]);
    /// an approval from a browser session goes through
    /// [`Self::approve_device_from_session`].
    fn approve_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    /// [`Self::approve_device`] from a browser session whose login proved
    /// `mfa_proof`: the device's token session records exactly that proof
    /// (GA audit round 3, D-7).
    fn approve_device_from_session(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
        mfa_proof: MfaProof,
    ) -> Result<(), IdentityError>;

    /// Returns the pending device authorization a user code names — the
    /// client that started it and the scope it requested — so the approval
    /// page can show them before the user decides (GA audit B3).
    ///
    /// `Ok(None)` when no device code carries `user_code`;
    /// [`IdentityError::DeviceCodeExpired`] when it has expired;
    /// [`IdentityError::InvalidAuthorizationCode`] when it was already
    /// approved or denied.
    fn pending_device_authorization(
        &self,
        realm_id: &RealmId,
        user_code: &str,
    ) -> Result<Option<oidc::PendingDeviceAuthorization>, IdentityError>;

    /// Denies a pending device authorization by user code, so the polling
    /// device receives `access_denied` (RFC 8628 §3.5).
    fn deny_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    /// Polls for a device authorization token (RFC 8628 §3.4).
    ///
    /// Returns tokens if the user has approved, or an appropriate error
    /// (`AuthorizationPending`, `SlowDown`, `DeviceCodeExpired`, `DeviceCodeDenied`).
    ///
    /// `dpop_jkt` is the thumbprint of a DPoP proof (RFC 9449) the caller has
    /// already validated on the token request. When present, the access and
    /// refresh tokens carry `cnf.jkt`, the grant family is bound to that key
    /// and the response's `token_type` is `DPoP` — as for the
    /// authorization-code grant. For a client registered with
    /// `dpop_bound_access_tokens`, `None` is refused with
    /// [`IdentityError::InvalidDPopProof`] and the approved code stays
    /// redeemable.
    fn poll_device_token(
        &self,
        realm_id: &RealmId,
        device_code: &str,
        client_id: &crate::core::ClientId,
        dpop_jkt: Option<&str>,
    ) -> Result<OidcTokenResponse, IdentityError>;

    /// Revokes a token (RFC 7009).
    ///
    /// For access tokens: extracts session ID and revokes the session.
    /// For refresh tokens: looks up the grant family and marks it revoked.
    /// Pushes authorization parameters to the PAR endpoint (RFC 9126).
    ///
    /// Validates the client, redirect URI, and PKCE (required for public
    /// clients), then stores the parameters under a 90-second TTL.
    /// Returns a `request_uri` the client passes to `/authorize`.
    ///
    /// `request.client_id` is trusted as the pushing client: the caller MUST
    /// have authenticated it first (RFC 9126 §2 — a confidential client with
    /// the method it uses at the token endpoint, a public client by
    /// `client_id`). A request object's `iss` and `client_id` are checked
    /// against it here.
    fn push_authorization_request(
        &self,
        realm_id: &RealmId,
        request: &PushedAuthorizationRequest,
    ) -> Result<PushedAuthorizationResponse, IdentityError>;

    /// Consumes a stored PAR entry identified by its `request_uri`.
    ///
    /// Returns the stored parameters on success. Consumption is single-use
    /// across the whole cluster: it is decided by one replicated
    /// put-if-absent evaluated in the Raft state machine, so exactly one
    /// caller on any node wins; every other call returns
    /// `InvalidPushedAuthorizationRequest`.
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

    /// Introspects a token (RFC 7662).
    ///
    /// Returns `active: true` with metadata if the token is valid, or
    /// `active: false` for expired, revoked, or invalid tokens.
    fn introspect_token(
        &self,
        realm_id: &RealmId,
        request: &TokenIntrospectionRequest,
    ) -> Result<IntrospectionResponse, IdentityError>;

    /// Evaluates whether the bearer token holder has a specific permission
    /// (`POST /oauth/authorize` — decision endpoint, HEA-922).
    ///
    /// Validates the token exactly as [`Self::validate_token`] does
    /// (signature, expiry, session, revocation, audience cutoff, DPoP key
    /// blocklist), refuses a `resource` the token's `aud` does not name
    /// (RFC 8707), resolves the token's [`Self::live_token_authority`], and
    /// returns `allowed: true` only when it contains the requested
    /// permission. Fail-closed: any validation or resolution error returns
    /// `allowed: false`.
    fn decide_token_permission(
        &self,
        realm_id: &RealmId,
        request: &oidc::DecidePermissionRequest,
    ) -> Result<oidc::DecidePermissionResponse, IdentityError>;

    /// Resolves the live RBAC authority of a validated user access token
    /// (GA audit 3 B-2 / C-8) — what an `embedded` token issued to the same
    /// client for the same grant would carry, resolved now.
    ///
    /// The client the token was issued to (RFC 9068 `client_id`; none means
    /// a first-party session token) selects the claim profile, so a
    /// third-party client gets no roles, groups or permissions by default.
    /// The token's permission-bearing scopes narrow the permissions (OIDC
    /// scopes carry none and do not widen), `narrow_scope` — the caller's own
    /// optional filter — narrows them further, and a delegated (`act`) token
    /// is capped at the permissions it carries. A token whose subject, user
    /// or client is unknown resolves to no authority.
    ///
    /// `claims` MUST already be validated by the caller.
    fn live_token_authority(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        org_id: Option<&crate::core::OrganizationId>,
        narrow_scope: Option<&str>,
    ) -> Result<oidc::LiveTokenAuthority, IdentityError>;

    // ===== MFA / TOTP (Step 23) =====

    /// Begins TOTP enrollment for a user.
    ///
    /// Generates a secret, provisioning URI, and 8 recovery codes.
    /// The MFA state is stored in a disabled state until verified via
    /// `verify_totp_enrollment()`.
    fn enroll_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<TotpEnrollment, IdentityError>;

    /// The base32 secret of the user's active TOTP factor, or `None` when the
    /// user has none. Dev builds only: the dev console (`/dev`) shows the dev
    /// accounts' current codes. Production code never reads a secret back.
    #[cfg(feature = "dev-endpoints")]
    fn dev_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError>;

    /// Verifies the initial TOTP setup code and enables MFA.
    ///
    /// The user must have a pending enrollment (from `enroll_totp()`).
    /// After success, MFA is active and `verify_totp()` must be used
    /// for subsequent authentication.
    fn verify_totp_enrollment(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError>;

    /// Verifies a TOTP code for an authenticated user.
    ///
    /// Enforces rate limiting (5 attempts / 5 min lockout) and
    /// replay protection (rejects codes for already-used time steps).
    fn verify_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError>;

    /// Verifies a single-use recovery code.
    ///
    /// On success, the code is consumed and cannot be reused.
    fn verify_recovery_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError>;

    /// Disables MFA for a user, removing all TOTP state.
    fn disable_mfa(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError>;

    /// Returns whether MFA is currently enabled for a user.
    ///
    /// This is TOTP only. For "does this user hold any usable second factor?"
    /// call [`IdentityEngine::has_second_factor`].
    fn mfa_enabled(&self, realm_id: &RealmId, user_id: &UserId) -> Result<bool, IdentityError>;

    /// Returns whether the user holds a second factor this realm can challenge.
    ///
    /// True for an enabled TOTP enrolment, for an email-OTP enrolment when the
    /// realm offers `email_otp`, and for a registered passkey when the realm
    /// offers `webauthn` (GA audit B5). An absent `mfa_methods` offers every method.
    /// Login paths use it to choose between a challenge and forced enrolment:
    /// forced enrolment is only ever offered when this is `false`. It MUST NOT
    /// be used to decide whether the `mfa_required` policy is met — that gate
    /// reads factor use, not enrolment (audit 2026-08-28 §4.18#3).
    fn has_second_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError>;

    /// Refuses a second-factor attempt once the user's MFA failure budget is
    /// spent (the budget TOTP and recovery codes already share: five failures,
    /// then a five-minute lockout).
    ///
    /// Login paths that verify an email OTP call this before the
    /// verify, and record each failure with
    /// [`Self::record_second_factor_failure`]: an OTP record allows five
    /// guesses of its own, but a new code can be requested, so without a
    /// per-user budget the guesses were unbounded (GA audit M12).
    ///
    /// # Errors
    ///
    /// [`IdentityError::RateLimited`] while the budget is spent.
    fn check_second_factor_budget(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    /// Counts one failed second-factor attempt against the user's budget.
    fn record_second_factor_failure(&self, realm_id: &RealmId, user_id: &UserId);

    /// Resets the user's second-factor failure budget after a success.
    fn clear_second_factor_failures(&self, realm_id: &RealmId, user_id: &UserId);

    /// Refuses an authentication from a network the realm's `cidr_policy`
    /// denies (A-9, "CIDRs permitted to authenticate").
    ///
    /// `create_session` applies this to every session it creates, from the
    /// `ip_address` in its [`SessionContext`]; login paths that do work before
    /// the session — provisioning a federated user, verifying a password —
    /// call it first so a denied network gets nothing (GA audit M13). An
    /// absent or unparseable address is not judged: the policy can only
    /// refuse an address it has.
    ///
    /// # Errors
    ///
    /// [`IdentityError::Unauthorized`] when the policy denies the address; a
    /// storage error when the realm cannot be read.
    fn check_realm_network_policy(
        &self,
        realm_id: &RealmId,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError>;

    /// Returns whether the user holds a passkey this realm accepts as a second
    /// factor (a registered WebAuthn credential, and `mfa_methods` absent or
    /// listing `webauthn`).
    ///
    /// Login paths use it to challenge the passkey after a first factor that
    /// is not a passkey — a password, a magic link, a federated login
    /// (GA audit B5).
    fn has_passkey_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError>;

    /// Records a burned MFA pending cookie nonce in WAL storage.
    ///
    /// `exp_secs` is the Unix-second timestamp at which the nonce entry may be
    /// considered stale (it equals the cookie issue time plus
    /// `MFA_PENDING_TTL_SECS`). Must be called after a successful MFA
    /// verification, before creating the session — prevents replay of a
    /// captured pending cookie across server restarts.
    fn burn_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<(), IdentityError>;

    /// Returns `true` if the nonce has already been burned (replay detected).
    ///
    /// Reads directly from WAL storage so the check survives server restarts.
    fn is_mfa_nonce_burned(&self, realm_id: &RealmId, nonce: &str) -> Result<bool, IdentityError>;

    /// Atomically redeems an MFA pending-cookie nonce.
    ///
    /// Holds a per-nonce redemption lock across the burned-check and burn write
    /// so two concurrent redemptions of the same nonce cannot both succeed
    /// (TOCTOU — HEA-1752 M1a). Returns `Ok(true)` when this call burned the
    /// nonce for the first time and the caller may proceed to create a session,
    /// or `Ok(false)` when it was already burned (replayed or concurrent).
    /// `exp_secs` matches the semantics of [`burn_mfa_nonce`](Self::burn_mfa_nonce).
    fn redeem_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<bool, IdentityError>;

    /// Generates a new set of recovery codes, replacing any existing ones.
    ///
    /// Requires MFA to be already enabled. Returns the new plaintext codes
    /// (shown once; hashes are stored immediately).
    fn regenerate_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<String>, IdentityError>;

    /// Returns the plaintext pending recovery codes if the user has a pending
    /// enrollment (codes not yet confirmed/hashed). Returns `None` if MFA is
    /// already enabled or there is no pending enrollment.
    fn load_pending_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<Vec<String>>, IdentityError>;

    /// Returns the base32-encoded pending TOTP secret if the user has a pending
    /// enrollment that is not yet confirmed. Returns `None` if MFA is already
    /// enabled or there is no pending enrollment. Used to re-populate the QR
    /// code and secret on failed activation attempts.
    fn load_pending_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError>;

    // ===== WebAuthn / Passkeys (Step 24) =====

    /// Starts a `WebAuthn` registration ceremony.
    ///
    /// Generates a challenge and returns it along with the challenge key
    /// for use in `complete_webauthn_registration()`.
    fn start_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        options: &RegistrationOptions,
    ) -> Result<Vec<u8>, IdentityError>;

    /// Completes a `WebAuthn` registration ceremony.
    ///
    /// Validates the attestation response, extracts the credential, and
    /// stores it. Returns the credential info. `client_extensions` is the
    /// client's `getClientExtensionResults()` for the ceremony, read by the
    /// realm's attestation policy.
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

    /// Completes a `WebAuthn` registration that MUST prove user verification,
    /// whatever the realm's `webauthn_user_verification` policy says.
    ///
    /// The login-time passkey enrolment uses it: the passkey it registers is
    /// the factor a `webauthn_required` realm accepts, so a touch-only
    /// credential would register a factor that can never satisfy the realm.
    /// Otherwise identical to [`Self::complete_webauthn_registration`].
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

    /// Starts a `WebAuthn` authentication ceremony.
    ///
    /// Generates a challenge. If `user_id` is `None`, this is a
    /// discoverable credential (username-less) flow.
    fn start_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        options: &AuthenticationOptions,
    ) -> Result<Vec<u8>, IdentityError>;

    /// Completes a `WebAuthn` authentication ceremony.
    ///
    /// Validates the assertion, verifies the signature, updates the
    /// sign counter, and returns the authentication result.
    fn complete_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        params: &CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError>;

    /// Lists all `WebAuthn` credentials for a user.
    fn list_webauthn_credentials(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<WebAuthnCredentialInfo>, IdentityError>;

    /// Revokes (deletes) a `WebAuthn` credential.
    fn revoke_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), IdentityError>;

    /// Sets a user-supplied display name on an existing `WebAuthn` credential.
    ///
    /// The name is cosmetic only (e.g., "MacBook Touch ID") and does not affect
    /// the cryptographic ceremony. Returns `WebAuthnCredentialNotFound` if the
    /// credential does not exist or belongs to a different user.
    fn rename_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
        name: &str,
    ) -> Result<(), IdentityError>;

    // ===== Magic Link / Passwordless (Step 25) =====

    /// Requests a magic link token for the given email address.
    ///
    /// Generates a random 32-byte token, stores its SHA-256 hash, and
    /// returns the plaintext token exactly once. The consuming application
    /// is responsible for delivering the token to the user (e.g., via email).
    ///
    /// For enumeration resistance, this method always succeeds regardless
    /// of whether the email is registered. If the email is unknown, the
    /// link is still created — account creation happens at validation time.
    fn request_magic_link(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<MagicLinkResponse, IdentityError>;

    /// Validates a magic link token and returns the associated user.
    ///
    /// On success, marks the token as used (single-use enforcement).
    /// If the email was not registered at request time, a new user account
    /// is created automatically.
    ///
    /// Returns `Err(MagicLinkTokenInvalid)` if the token is not found,
    /// expired, or already used. The error is intentionally vague for
    /// enumeration resistance.
    fn validate_magic_link(&self, realm_id: &RealmId, token: &str)
        -> Result<UserId, IdentityError>;

    // ===== Self-service registration =====

    /// Registers a new user via the public signup flow.
    ///
    /// Enforces the realm's [`RegistrationPolicy`], applies per-email
    /// (3/hr) and per-IP (10/hr) rate limits, creates the user in
    /// [`UserStatus::PendingVerification`], sets their password, and
    /// issues an email-verification token. The plaintext token is
    /// returned exactly once so the caller can email it to the user.
    ///
    /// For enumeration resistance, a request targeting an already-registered
    /// email returns `Ok` with an unusable token rather than an error.
    fn register_user(
        &self,
        realm_id: &RealmId,
        request: &RegisterUserRequest,
    ) -> Result<RegisterUserResponse, IdentityError>;

    // ===== Password reset =====

    /// Requests a password reset token for the given email address.
    ///
    /// If the email belongs to an existing user, generates a random token,
    /// stores its SHA-256 hash under `rst:token:{hash}`, and returns
    /// `Some(plaintext_token)`. If the email is unknown, returns `None`.
    ///
    /// Unlike magic links, password reset tokens MUST NOT auto-create
    /// accounts for unknown emails.
    ///
    /// Rate-limited per email address (reuses magic link rate tracker).
    fn request_password_reset(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<String>, IdentityError>;

    /// Resets a user's password using a password reset token.
    ///
    /// Validates the token (exists, not expired, not used), marks it as
    /// used, sets the new password via `set_password()`, and returns the
    /// user ID.
    ///
    /// Returns `Err(PasswordResetTokenInvalid)` if the token is not found,
    /// expired, or already used. Intentionally vague for enumeration
    /// resistance.
    fn reset_password_with_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        new_password: &CleartextPassword,
    ) -> Result<UserId, IdentityError>;

    /// Issues the password email an administrator sends a user (OpenSpec
    /// `password-email`): a set-password link for a user with no password,
    /// a reset link for a user with one.
    ///
    /// The token is redeemed by `reset_password_with_token`. The request
    /// counts against the per-address reset limit, and it supersedes every
    /// earlier link for the user.
    ///
    /// # Errors
    ///
    /// `UserNotFound` for an unknown user, `AuthMethodNotAllowed` when the
    /// realm does not allow password sign-in, `RateLimited` past the limit.
    fn request_password_email(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<PasswordEmail, IdentityError>;

    /// The kind of a live password link, without spending it. `None` when
    /// the token is unknown, used, superseded or expired.
    fn password_link_kind(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Option<PasswordEmailKind>, IdentityError>;

    // ===== Email verification (onboarding) =====

    /// Issues an email-verification token bound to the given user.
    ///
    /// Generates 32 random bytes (base64url), stores the SHA-256 hash
    /// with a 24-hour expiry, and returns the plaintext token once for
    /// inclusion in a verification URL. The plaintext is never persisted.
    fn issue_email_verification_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<String, IdentityError>;

    /// Consumes an email-verification token and activates the user.
    ///
    /// Looks up the token by SHA-256 hash, validates expiry and single-use
    /// semantics, then transitions the user from `PendingVerification` to
    /// `Active`. Deletes the token entry on success.
    ///
    /// Returns `Err(VerificationTokenInvalid)` if the token is not found,
    /// expired, or already used. Intentionally vague for enumeration
    /// resistance.
    ///
    /// Completed from no particular browser ([`VerificationOrigin::Elsewhere`]):
    /// a `PendingVerification` account is activated without its federated
    /// links. See [`Self::verify_email_token_from`].
    fn verify_email_token(&self, realm_id: &RealmId, token: &str) -> Result<UserId, IdentityError> {
        self.verify_email_token_from(realm_id, token, VerificationOrigin::Elsewhere)
    }

    /// [`Self::verify_email_token`], completed from `origin`.
    ///
    /// A `PendingVerification` account keeps its federated links only when
    /// `origin` is [`VerificationOrigin::FederatedLoginBrowser`]; otherwise
    /// every link is removed (audited as `federation_account_unlinked`)
    /// before the account is activated, so an upstream identity that named
    /// someone else's address at just-in-time provisioning never reaches the
    /// account its owner activates (GA audit round 3, G-3). An account that
    /// is not pending keeps its links either way.
    fn verify_email_token_from(
        &self,
        realm_id: &RealmId,
        token: &str,
        origin: VerificationOrigin,
    ) -> Result<UserId, IdentityError>;

    // ===== A-19: Email-change re-verification flow =====

    /// Begins an email-address change for `user_id` (A-19).
    ///
    /// Validates `new_email`, checks uniqueness (and the A-20 reservation),
    /// generates a 32-byte random verification token, stores SHA-256(token)
    /// in `email:change:{hash}`, emits `EmailChangeInitiated` audit.
    ///
    /// Returns the plaintext token. The caller is responsible for delivering
    /// it to `new_email` (e.g. via `WebState::email`). The old address is
    /// unchanged until `confirm_email_change` is called.
    fn initiate_email_change(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        new_email: &str,
    ) -> Result<String, IdentityError>;

    /// Completes an email-address change (A-19).
    ///
    /// Validates the token (expiry, single-use), swaps the email indexes,
    /// updates the user record, revokes all sessions, emits
    /// `EmailChangeConfirmed` audit.
    ///
    /// Returns `Err(EmailChangeTokenInvalid)` for any token failure.
    /// The caller MUST send a `security.email_changed` notification to the
    /// returned old address (available from the updated `User` record before
    /// this call or from the engine's old-email field in the stored token).
    fn confirm_email_change(&self, realm_id: &RealmId, token: &str) -> Result<User, IdentityError>;

    /// Checks and records a `prompt=none` probe for the given (realm, sub)
    /// pair (A-37).
    ///
    /// Increments a sliding-window counter stored under
    /// `rl:prompt_none:{user_uuid}`. Returns `Ok(())` while under the cap,
    /// `Err(SilentAuthRateLimited)` when the hourly limit is exceeded.
    /// Emits `OidcSilentAuthProbed` audit on every call (fail-open).
    fn check_silent_auth_probe(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &str,
        outcome: &str,
    ) -> Result<(), IdentityError>;

    // ===== UserInfo (OIDC Core §5.3) =====

    /// Returns user claims for the `UserInfo` endpoint.
    ///
    /// Validates the access token, looks up the user, and returns claims
    /// filtered by the token's granted scopes. Per OIDC Core §5.3, the
    /// `sub` claim is always included; other claims depend on scope:
    /// - `profile`: `name`
    /// - `email`: `email`, `email_verified`
    fn userinfo(
        &self,
        realm_id: &RealmId,
        access_token: &str,
    ) -> Result<UserInfoResponse, IdentityError>;

    // ===== Admin API (Step 27) =====

    /// Lists users with offset-based pagination.
    ///
    /// Returns a window of users plus the capped total count.
    fn list_users(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<User>, IdentityError>;

    /// Walks the users of a realm in user-id order with a key cursor (#644).
    ///
    /// The step reads at most `limit` index entries (capped at
    /// [`MAX_PAGE_LIMIT`](crate::core::MAX_PAGE_LIMIT)) after the user
    /// `after`, or from the start. [`UserWalk::Status`] reads only the users
    /// with that status. A user deleted or changed during a walk does not move
    /// another user past the cursor.
    ///
    /// [`UserWalk::Status`]: crate::identity::search::UserWalk::Status
    fn walk_users(
        &self,
        realm_id: &RealmId,
        walk: crate::identity::search::UserWalk,
        after: Option<&UserId>,
        limit: u32,
    ) -> Result<crate::identity::search::UserWalkPage, IdentityError>;

    /// One page of the user list in the order of `field` and `dir`, with a
    /// key cursor (#644).
    ///
    /// The page walks the sort index of `field` and `dir` (email ascending
    /// is the email index) from the cursor user, and reads only the users of
    /// the page and one more. [`UserPageCursor::Before`] walks the index of
    /// the other direction, so a page has a previous page without a reverse
    /// scan. A cursor user that no longer exists gives the first page.
    /// `limit` is capped at [`MAX_PAGE_LIMIT`](crate::core::MAX_PAGE_LIMIT).
    ///
    /// [`UserPageCursor::Before`]: crate::identity::search::UserPageCursor::Before
    fn user_page_by_cursor(
        &self,
        realm_id: &RealmId,
        field: crate::identity::search::UserSortField,
        dir: crate::identity::search::SortDir,
        cursor: &crate::identity::search::UserPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::UserCursorPage, IdentityError>;

    /// Lists one page of users in user-id order for SCIM `startIndex` paging
    /// (#644). `position` is zero-based. `total` is the exact user count.
    ///
    /// When an earlier page of this realm ended at `position` on this node,
    /// the page starts after the last user of that page. A client that pages
    /// in sequence then reads only its page, and a user deleted from an
    /// earlier page does not move a user past the client. Any other position
    /// walks the user keys up to it. `limit` is capped at
    /// [`MAX_PAGE_LIMIT`](crate::core::MAX_PAGE_LIMIT); `0` returns only the
    /// total.
    fn list_users_at_position(
        &self,
        realm_id: &RealmId,
        position: u64,
        limit: u32,
    ) -> Result<PagedResult<User>, IdentityError>;

    /// Searches and/or sorts users.
    ///
    /// When `query` is non-trivial (≥ 2 characters or glob/exact syntax),
    /// filters results using the [`SearchQuery`] grammar over email +
    /// display name.  When `sort_field` is `Some`, the full matching set is
    /// sorted before the offset slice so page navigation is stable. The
    /// order is the column (a name without case), then the user id.
    ///
    /// A sort with a trivial `query` walks the sort index of the column and
    /// reads only the page (#644).
    ///
    /// When both `query` is trivial (`MatchAll`) **and** `sort_field` is
    /// `None`, callers should prefer [`Self::list_users`] for its fast
    /// key-order scan path.
    fn search_users(
        &self,
        realm_id: &RealmId,
        query: &str,
        page: &PageRequest,
        sort_field: Option<crate::identity::search::UserSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<PagedResult<User>, IdentityError>;

    /// Lists realms with offset-based pagination.
    ///
    /// Realms are stored under the system realm namespace, so no
    /// `realm_id` parameter is needed for scoping.
    fn list_realms(&self, page: &PageRequest) -> Result<PagedResult<Realm>, IdentityError>;

    /// Searches and/or sorts the realm list.
    ///
    /// Filters realms by name using the [`crate::identity::search::SearchQuery`]
    /// grammar. When `sort_field` is `Some`, the full matching set is sorted
    /// before the offset slice. Prefer [`Self::list_realms`] when both query is
    /// trivial and `sort_field` is `None`.
    fn search_realms(
        &self,
        query: &str,
        page: &PageRequest,
        sort_field: Option<crate::identity::search::RealmSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<PagedResult<Realm>, IdentityError>;

    /// Lists OAuth clients with offset-based pagination.
    fn list_clients(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<OAuthClient>, IdentityError>;

    /// Retrieves a single OAuth client by ID.
    fn get_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<Option<OAuthClient>, IdentityError>;

    /// Authenticates a caller for protected OAuth endpoints (revocation,
    /// introspection).
    ///
    /// `client_id` must identify an existing client in the realm.
    /// Confidential clients (those with a stored secret hash) additionally
    /// require a matching `client_secret`. Public clients (no stored secret)
    /// are accepted with `client_id` alone.
    ///
    /// Returns `Err(IdentityError::InvalidClientSecret)` for all authentication
    /// failures (unknown client, wrong or missing secret). Using a single error
    /// variant prevents client enumeration by timing or error differentiation.
    fn authenticate_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError>;

    /// Authenticates a caller that MUST be a confidential client — the
    /// token-introspection endpoint (RFC 7662 §2.1, task 26.43).
    ///
    /// Unlike [`authenticate_client`](Self::authenticate_client), a public
    /// client is refused: its `client_id` is public by construction, so
    /// accepting it alone would let anyone read token metadata. Only a client
    /// with a stored secret hash that `client_secret` matches is accepted.
    /// `private_key_jwt` clients authenticate through
    /// [`verify_client_assertion`](Self::verify_client_assertion) instead.
    ///
    /// Returns `Err(IdentityError::InvalidClientSecret)` for every failure
    /// (unknown, public, missing or wrong secret). The work done depends only
    /// on the caller's input: a presented secret costs exactly one
    /// verification on every arm, and no secret costs none, so response time
    /// does not reveal whether a client exists or which type it is.
    fn authenticate_confidential_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError>;

    /// Updates an existing OAuth client's fields — the runtime surfaces
    /// (REST, admin console).
    ///
    /// Only non-`None` fields in the request are applied. A change to the
    /// credentials or security profile (`jwks`, `assertion_public_key`,
    /// `dpop_bound_access_tokens`, a different `access_token_authorization`)
    /// of a `hearth.yaml`-managed client is refused with
    /// [`IdentityError::YamlManagedResource`]: YAML is authoritative for those
    /// fields, so the next reconcile would silently undo it — and undoing
    /// runtime-added keys on a secretless client would make it public.
    fn update_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    /// Applies a `hearth.yaml` reconcile to an existing client. Only
    /// configuration reconciliation calls this: it is [`Self::update_client`]
    /// without the YAML-managed gate (the YAML is the source of the change).
    fn update_client_from_config(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    /// Regenerates the client secret for a confidential OAuth client.
    ///
    /// Generates a new random secret, hashes it with Argon2id, updates the
    /// stored client, and returns the plaintext secret exactly once. The
    /// old secret is permanently invalidated.
    ///
    /// Returns `Err(ClientNotFound)` if the client does not exist.
    /// Returns `Err(InvalidInput)` if the client is a public client (no secret).
    fn regenerate_client_secret(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<String, IdentityError>;

    /// Deletes an OAuth client by ID.
    fn delete_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError>;

    /// Creates multiple users in a single batch operation.
    ///
    /// Each item is processed independently — individual failures do not
    /// abort the batch. Returns a `BulkResult` for each input item.
    fn bulk_create_users(
        &self,
        realm_id: &RealmId,
        requests: &[CreateUserRequest],
    ) -> Result<Vec<BulkResult<User>>, IdentityError>;

    /// Disables multiple users in a single batch operation.
    ///
    /// Each item is processed independently — individual failures do not
    /// abort the batch. Returns a `BulkResult` for each input item.
    fn bulk_disable_users(
        &self,
        realm_id: &RealmId,
        user_ids: &[UserId],
    ) -> Result<Vec<BulkResult<()>>, IdentityError>;

    // ===== Organizations =====

    /// Creates an organization on behalf of SCIM: as
    /// [`IdentityEngine::create_organization`], and the organization carries
    /// the durable "provisioned by SCIM" marker
    /// ([`Organization::scim_provisioned`]). Only SCIM's `POST /Groups` calls
    /// it; a realm's provisioning token may modify or delete only marked
    /// organizations.
    ///
    /// # Errors
    ///
    /// As [`IdentityEngine::create_organization`].
    fn create_scim_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError>;

    /// Creates a new organization within a realm.
    ///
    /// Validates the slug, checks uniqueness, and persists the org record
    /// with primary and slug index entries.
    fn create_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError>;

    /// Retrieves an organization by ID. Returns `None` if not found.
    fn get_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<Organization>, IdentityError>;

    /// Retrieves an organization by slug. Returns `None` if not found.
    fn get_organization_by_slug(
        &self,
        realm_id: &RealmId,
        slug: &str,
    ) -> Result<Option<Organization>, IdentityError>;

    /// Updates an existing organization's fields.
    ///
    /// Only non-`None` fields in the request are applied.
    fn update_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        request: &UpdateOrganizationRequest,
    ) -> Result<Organization, IdentityError>;

    /// Deletes an organization and all associated data.
    ///
    /// Cascading deletion removes all memberships (forward + reverse indexes),
    /// invitations (primary + token + email dedup + list indexes), RBAC
    /// role assignments, slug index, and the org record. Idempotent.
    fn delete_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError>;

    /// Lists all organizations in a realm with offset-based pagination.
    fn list_organizations(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Organization>, IdentityError>;

    /// Restores an organization verbatim from a backup archive, preserving its
    /// ID, slug index, and every field (HEA-2160).
    ///
    /// Unlike [`create_organization`](Self::create_organization) this does not
    /// generate a new ID, validate quotas, or check slug cooldowns — it writes
    /// the record and slug index exactly as exported so a backup round-trip is
    /// faithful. When an org with the same ID already exists, `overwrite`
    /// selects replace (`true`) or skip (`false`).
    fn import_organization(
        &self,
        realm_id: &RealmId,
        org: &Organization,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Adds a user as a member of an organization.
    ///
    /// Creates bidirectional membership indexes (org→user and user→org).
    /// If an authorization engine is configured, writes the corresponding
    /// RBAC role assignments atomically.
    fn add_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError>;

    /// Removes a user from an organization.
    ///
    /// Enforces last-owner protection: if the user is the sole Owner,
    /// returns `Err(LastOwner)`. Deletes both membership indexes and
    /// any RBAC role assignments.
    fn remove_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    /// Updates a member's role within an organization.
    ///
    /// Enforces last-owner protection when downgrading from Owner.
    /// Updates both membership indexes and RBAC role assignments atomically.
    fn update_member_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        new_role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError>;

    /// Retrieves a specific membership. Returns `None` if not a member.
    fn get_membership(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Option<OrganizationMembership>, IdentityError>;

    /// Lists all members of an organization with cursor-based pagination.
    fn list_members(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError>;

    /// Lists all organizations a user belongs to with cursor-based pagination.
    fn list_user_organizations(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError>;

    /// Creates an invitation to join an organization.
    ///
    /// Generates a 32-byte random token, stores the SHA-256 hash, and
    /// returns the invitation record plus the plaintext token (for email
    /// delivery). The plaintext token is never stored.
    fn create_invitation(
        &self,
        realm_id: &RealmId,
        request: &CreateInvitationRequest,
    ) -> Result<(OrganizationInvitation, String), IdentityError>;

    /// Accepts an invitation using the plaintext token.
    ///
    /// Hashes the token, looks up the invitation, validates status and
    /// expiry, creates the membership, marks the invitation as accepted,
    /// and returns the new membership.
    fn accept_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<OrganizationMembership, IdentityError>;

    /// Revokes a pending invitation.
    fn revoke_invitation(
        &self,
        realm_id: &RealmId,
        invitation_id: &InvitationId,
    ) -> Result<(), IdentityError>;

    /// Lists invitations for an organization with cursor-based pagination.
    fn list_invitations(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationInvitation>, IdentityError>;

    // ===== OAuth Consent =====

    /// Returns the consent row stored under `key`, if any. Exact match only:
    /// no fallback to the realm-context row.
    fn get_consent(
        &self,
        realm_id: &RealmId,
        key: &ConsentKey,
    ) -> Result<Option<ConsentRecord>, IdentityError>;

    /// Lists the user's consents in this realm, one entry per client.
    ///
    /// A client with rows in several organizations or for several resources
    /// is one entry: its `record` carries the union of their scopes. Each
    /// entry is joined with the current client name and logo URL. Clients
    /// that no longer exist (orphaned consents) are filtered out.
    fn list_consents_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<ConsentListEntry>, IdentityError>;

    /// Records the signed-in user's consent under `grant.key`, merging the
    /// approved scopes and their disclosure into an existing row. The engine
    /// computes the disclosure from the current registry and claim profile.
    fn grant_consent(
        &self,
        realm_id: &RealmId,
        grant: &ConsentGrant,
    ) -> Result<ConsentRecord, IdentityError>;

    /// Revokes the application: deletes every consent row of the user for
    /// `client_id` (every organization, every resource) and revokes the
    /// grant families issued to it. Writes one `ClientConsentRevoked` per
    /// row, naming `actor`. Returns the number of rows deleted;
    /// `ConsentNotFound` when there were none.
    fn revoke_consent(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        actor: &crate::audit::Actor,
    ) -> Result<usize, IdentityError>;

    /// Revokes every consent granted by the user in this realm. Returns
    /// the number of records deleted.
    fn revoke_all_consents_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<usize, IdentityError>;

    /// Stores an in-flight pending authorization request awaiting consent.
    ///
    /// The ticket is an opaque, single-use identifier. The engine generates
    /// it and persists the request under `oauth:pending_auth:{ticket}` with
    /// a short TTL (typically 10 minutes). Returns the ticket.
    fn put_pending_authorization(
        &self,
        realm_id: &RealmId,
        request: &PendingAuthorizationRequest,
    ) -> Result<String, IdentityError>;

    /// Retrieves and deletes the pending authorization request for `ticket`.
    ///
    /// Single-use: the record is deleted whether or not the caller
    /// succeeds in using it. Returns `ConsentTicketNotFound` if the ticket
    /// doesn't exist or was already consumed; `ConsentTicketExpired` if
    /// past `expires_at`.
    fn take_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<PendingAuthorizationRequest, IdentityError>;

    /// Non-destructive read of a pending authorization ticket. Used by
    /// the consent page to render client name + scope list without
    /// consuming the ticket. Returns `Ok(None)` when the ticket does not
    /// exist or has been consumed. Returns `Err(ConsentTicketExpired)`
    /// when the ticket exists but is past its `expires_at` — in that
    /// case the caller should treat it as invalid (the POST path will
    /// delete the stale record on next take).
    fn get_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<Option<PendingAuthorizationRequest>, IdentityError>;

    /// Issues an authorization code for a previously-approved authorization
    /// request. Unlike [`IdentityEngine::authorize`], this variant skips
    /// the consent gating and is called only after consent has been
    /// recorded (or explicitly bypassed for a trusted client). Returns
    /// the authorization code response.
    /// `jar_request`: when `Some`, the signed request object (RFC 9101) is
    /// verified against the client's JWKS and its claims override the other
    /// parameters. Pass `None` for non-JAR flows.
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

    // ===== External IdP federation (Phase 2: Gap #5) =====

    /// Persists (or updates) an external IdP connector for a realm.
    fn register_idp(&self, config: &federation::IdpConfig) -> Result<(), IdentityError>;

    /// Retrieves a connector by id.
    fn get_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<Option<federation::IdpConfig>, IdentityError>;

    /// Retrieves a connector by operator-assigned name (e.g., `"google"`).
    fn get_idp_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<federation::IdpConfig>, IdentityError>;

    /// Lists all connectors registered in a realm.
    fn list_idps(&self, realm_id: &RealmId) -> Result<Vec<federation::IdpConfig>, IdentityError>;

    /// Deletes a connector and all its external-identity links.
    fn delete_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError>;

    /// Persists a state bag under its `state_token` for a federation
    /// login round trip. 10-minute TTL enforced by `take_federation_state`.
    fn put_federation_state(&self, bag: &federation::StateBag) -> Result<(), IdentityError>;

    /// Retrieves and deletes a state bag (single-use). Returns
    /// `FederationInvalidState` on miss or expiry.
    fn take_federation_state(
        &self,
        realm_id: &RealmId,
        state_token: &str,
    ) -> Result<federation::StateBag, IdentityError>;

    /// Persists a pending confirm-to-link ticket.
    fn put_confirm_link_ticket(
        &self,
        ticket: &federation::ConfirmLinkTicket,
    ) -> Result<(), IdentityError>;

    /// Retrieves and deletes a confirm-to-link ticket (single-use).
    ///
    /// The single use is claimed with one replicated put-if-absent, so a
    /// ticket taken once can never be taken again — not even after it is
    /// re-put. A caller that only needs to read it uses
    /// [`Self::get_confirm_link_ticket`].
    fn take_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<federation::ConfirmLinkTicket, IdentityError>;

    /// Reads a confirm-to-link ticket without consuming it. Returns
    /// `FederationInvalidState` for an unknown or expired ticket.
    fn get_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<federation::ConfirmLinkTicket, IdentityError>;

    /// Attaches an external identity to a Hearth user. Idempotent on
    /// `(user, idp)` — re-linking the same tuple replaces the external
    /// sub. Returns `FederationAlreadyLinked` if the external identity
    /// is currently owned by a *different* user in the realm.
    fn link_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<(), IdentityError>;

    /// Severs a user's link to a specific connector. `FederationNotLinked`
    /// when no such link exists.
    fn unlink_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError>;

    /// Resolves an external identity to its Hearth `UserId`. `None` when
    /// no Hearth user has linked this upstream subject in this realm.
    fn find_user_by_external_identity(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<Option<UserId>, IdentityError>;

    /// Enumerates a user's linked external identities for the
    /// `/ui/account/linked-accounts` page. Returns `(idp_id, external_sub)`
    /// pairs.
    fn list_external_identities_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<(crate::core::IdpId, String)>, IdentityError>;

    // ===== SAML 2.0 =====

    /// Returns (or lazily creates) this realm's RSA signing key used for
    /// the realm's SAML SP metadata (its certificate is published there).
    ///
    /// Off the hot path: RSA keygen is slow and happens once per realm.
    fn get_or_create_saml_signing_key(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<std::sync::Arc<crate::identity::tokens::RsaSigningKey>, IdentityError>;

    /// Persists a SAML state bag (SP-initiated login; 10-minute TTL).
    ///
    /// The `saml:state:` key space is written by an unauthenticated GET, so
    /// implementations MUST bound it: reclaim expired bags and refuse with
    /// [`IdentityError::RateLimited`] once the realm holds
    /// [`federation::saml::SAML_STATE_MAX_PER_REALM`] live bags
    /// (audit 2026-08-28 §4.10#9).
    fn put_saml_state(&self, bag: &federation::saml::SamlStateBag) -> Result<(), IdentityError>;

    /// Retrieves and deletes a SAML state bag (single-use).
    fn take_saml_state(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<federation::saml::SamlStateBag, IdentityError>;

    /// Marks an assertion ID consumed for this IdP (replay guard).
    /// Returns `SamlReplay` if the ID has already been seen.
    ///
    /// `expires_at_secs` is the Unix-seconds instant past which the guarded
    /// assertion can no longer validate (its `NotOnOrAfter` plus the SP clock
    /// skew). The sentinel is reclaimable from then on, which is what keeps
    /// the `saml:asn:` key space bounded (audit 2026-08-28 §4.10#9).
    fn mark_saml_assertion_consumed(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        assertion_id: &str,
        expires_at_secs: i64,
    ) -> Result<(), IdentityError>;

    // ===== Migration / import (Phase 1 Step 30) =====

    /// Imports a realm, optionally with a caller-supplied `RealmId`.
    ///
    /// Unlike `create_realm`, this allows preserving an external system's
    /// realm/organization UUID. Returns `DuplicateRealmName` or a
    /// realm-id-conflict error if one already exists with the same id.
    ///
    /// When `signing_key_pkcs8` is `Some`, the bytes are installed as the
    /// realm's signing key instead of generating a fresh one. The realm
    /// record and signing key are written atomically in a single batch,
    /// preserving the invariant that a realm always has a usable key. This
    /// is the disaster-recovery restore path: any token issued under the
    /// original key must still validate after restore. Pass `None` for
    /// new realms imported from external providers (Keycloak, Auth0,
    /// migrations) where token continuity is not a requirement.
    fn import_realm(
        &self,
        request: &CreateRealmRequest,
        requested_id: Option<RealmId>,
        signing_key_pkcs8: Option<&[u8]>,
    ) -> Result<Realm, IdentityError>;

    /// Imports a user with a pre-hashed credential from an external system.
    ///
    /// Preserves the source-system hash verbatim so users can authenticate
    /// with their existing passwords. New hashes produced by Hearth
    /// (via `change_password`) are always Argon2id; successful verification
    /// against the imported hash auto-upgrades it in place on first login.
    fn import_user(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<User, IdentityError>;

    /// Imports a list of users, as [`import_user`](Self::import_user) imports
    /// one: the same validation, and one result per request, in order.
    ///
    /// A request whose email is already stored fails with
    /// [`IdentityError::DuplicateEmail`], also when an earlier request in the
    /// same list holds that email. One failed request does not stop the others.
    fn import_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>>;

    /// Imports a list of users for a backup restore: the same validation and
    /// results as [`import_users`](Self::import_users), but each durable write
    /// is shared among as many users as a restore shares it among the records
    /// of its other members (#903).
    ///
    /// `import_users` serves the live `POST /admin/users/import` API and
    /// shares each durable write among fewer users: while one call stages its
    /// users, it can hold the group commit that every other write waits for
    /// (#536).
    fn restore_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>>;

    /// Imports a user into the reserved system realm — the restore twin of
    /// [`create_admin_user`](Self::create_admin_user).
    ///
    /// Applies exactly `import_user`'s validation; only the system-realm
    /// guard is bypassed. This is the sole path by which a backup restore
    /// writes an operator account. It performs no authorization: the caller
    /// (the backup importer, driven by the CLI or by a system-realm HTTP
    /// caller) is responsible for having established system-realm authority.
    /// It does not grant any role; restored role assignments do.
    fn import_admin_user(&self, request: &ImportUserRequest) -> Result<User, IdentityError>;

    /// Installs a restored system-realm Ed25519 signing key, re-sealed under
    /// **this** node's KEK.
    ///
    /// The system realm always exists — engine construction seeds it with a
    /// fresh key — so its key cannot travel with an `import_realm` call the
    /// way a tenant realm's does. Outcome:
    ///
    /// - [`ImportOutcome::Skipped`] when the archived key is already the
    ///   active one, or when the system realm holds operator accounts and
    ///   `overwrite` is `false`: a live system realm keeps the key its live
    ///   tokens are signed with.
    /// - [`ImportOutcome::Created`] when the system realm holds no user (the
    ///   seeded state, whose key has signed nothing): the archived key
    ///   replaces the seeded one, so tokens issued before the backup verify.
    /// - [`ImportOutcome::Overwritten`] when `overwrite` replaced a live key.
    ///   Tokens signed by the replaced key stop verifying at once.
    ///
    /// A replacement bumps the persisted key epoch and evicts every key cache,
    /// as a rotation does. Material that does not load is refused.
    fn import_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Predicts, without writing anything, what
    /// [`import_system_realm_signing_key`](Self::import_system_realm_signing_key)
    /// would do with `pkcs8` and `overwrite` — the same outcome, or the same
    /// refusal. A dry-run restore reports this rather than assuming the key
    /// would be installed.
    fn preview_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Refuses, without writing anything, archived key material that a restore
    /// would install as `realm_id`'s ACTIVE keys when the realm rotated away
    /// from it: its kid is recorded retired (by a rotation, a revoking
    /// rotation, or a restore that displaced it — the record outlives the
    /// realm), or it is one of the realm's retiring keys. `signing_key_pkcs8`
    /// is the Ed25519 key, `id_token_rsa_pkcs8` the RS256 ID-token key.
    ///
    /// A restore runs this before its first write, so a refusal leaves the
    /// target untouched; the installing calls ([`import_realm`](Self::import_realm),
    /// [`import_realm_id_token_rsa_key`](Self::import_realm_id_token_rsa_key))
    /// refuse the same keys themselves.
    ///
    /// # Errors
    /// [`IdentityError::InvalidInput`] for a rotated-away key; a decode error
    /// for material that does not load.
    fn check_archived_realm_keys(
        &self,
        realm_id: &RealmId,
        signing_key_pkcs8: Option<&[u8]>,
        id_token_rsa_pkcs8: Option<&[u8]>,
    ) -> Result<(), IdentityError>;

    /// Imports an OAuth 2.0 client: from an external system, a Hearth
    /// backup, or `hearth.yaml` reconciliation.
    ///
    /// Preserves the source-system client identifier if provided. A supplied
    /// plaintext `client_secret` is hashed with Argon2id; a supplied
    /// `client_secret_hash` (a Hearth backup) is validated and stored
    /// verbatim. Every credential and security field (secret, assertion key,
    /// JWKS, profile, …) is validated as a registration validates it and
    /// written in the single write that creates the client.
    fn import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    /// Runs every validation [`import_client`](Self::import_client) applies
    /// to `request`, without writing anything and without checking whether a
    /// client with its id already exists.
    ///
    /// A backup restore calls it before an overwrite deletes the live client
    /// (so a record that would be refused never costs the live one) and in a
    /// dry run (so the report lists what the real restore would refuse).
    /// `import_client` builds its client with the same code, so the two can
    /// never disagree. For an RS256 client it also loads the realm's RSA
    /// ID-token key, so a stored key that will not unwrap or decode is refused
    /// here rather than after an overwrite deleted the live client (a realm
    /// with no key yet is not provisioned by the validation).
    fn validate_import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<(), IdentityError>;

    /// Bulk-seeds synthetic demo users for the large-scale demo seeder.
    ///
    /// Generates `spec.target_count` accounts named `user0000001@<domain>`, …,
    /// all pre-activated and all sharing `password`. The password is hashed
    /// **once** and the resulting hash is reused for every account, so there is
    /// no per-user Argon2id cost. Writes are batched per chunk to minimize WAL
    /// fsync amplification.
    ///
    /// Idempotent and resumable: a per-realm sentinel records how many users
    /// have been seeded, so re-running creates only the delta above that count
    /// and never modifies existing accounts. Raising `target_count` between
    /// runs seeds the additional users.
    ///
    /// This is a demo-only fast path — it skips per-user email-uniqueness
    /// checks (generated emails are unique by construction) and records a single
    /// summary audit event rather than one per user. It refuses to run against
    /// the system realm. Callers must gate invocation on the operator having
    /// explicitly enabled demo mode (`demo.enabled = true`).
    fn seed_demo_users(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        spec: &DemoSeedSpec,
    ) -> Result<DemoSeedOutcome, IdentityError>;

    // ===== SCIM externalId management =====

    /// Sets the SCIM `externalId` for a user. Replaces any prior value.
    ///
    /// Returns `DuplicateScimExternalId` when the `external_id` is already
    /// associated with a different user in this realm.
    fn set_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        external_id: &str,
    ) -> Result<(), IdentityError>;

    /// Clears the SCIM `externalId` for a user, if one was set.
    /// Idempotent — no error when none is present.
    fn clear_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    /// Returns the SCIM `externalId` associated with the user, if any.
    fn get_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError>;

    /// Resolves a SCIM `externalId` to the Hearth user that owns it.
    fn find_user_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<User>, IdentityError>;

    /// Sets the SCIM `externalId` for an organization (group).
    fn set_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        external_id: &str,
    ) -> Result<(), IdentityError>;

    /// Clears the SCIM `externalId` for an organization. Idempotent.
    fn clear_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError>;

    /// Returns the SCIM `externalId` associated with the organization, if any.
    fn get_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<String>, IdentityError>;

    /// Resolves a SCIM `externalId` to the Hearth organization that owns it.
    fn find_group_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<Organization>, IdentityError>;

    // =========================================================================
    // Webhooks
    // =========================================================================

    /// Registers a new webhook endpoint for the given realm.
    fn create_webhook(
        &self,
        realm_id: &RealmId,
        req: &CreateWebhookRequest,
    ) -> Result<Webhook, IdentityError>;

    /// Returns a single webhook by ID, or `None` if not found.
    fn get_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<Option<Webhook>, IdentityError>;

    /// Lists webhooks registered in a realm, sorted by insertion order.
    fn list_webhooks(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Webhook>, IdentityError>;

    /// Updates an existing webhook's configuration.
    ///
    /// Returns `WebhookNotFound` when no webhook with that ID exists in the realm.
    fn update_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
        req: &UpdateWebhookRequest,
    ) -> Result<Webhook, IdentityError>;

    /// Deletes a webhook from the realm.
    fn delete_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<(), IdentityError>;

    // =========================================================================
    // Agents (openspec/specs/agent-identity/spec.md Phase A, HEA-1325)
    // =========================================================================

    /// Creates a new agent in the given realm.
    ///
    /// Validates `display_name` (1–256 chars), `max_delegation_depth` (1 to the act-chain ceiling),
    /// and verifies that the owning user/organization exists in the realm.
    /// Persists the agent record and owner index atomically.
    fn create_agent(
        &self,
        realm_id: &RealmId,
        request: &types::CreateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    /// Retrieves an agent by ID. Returns `None` if not found.
    fn get_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Option<types::Agent>, IdentityError>;

    /// Updates mutable fields on an agent.
    ///
    /// Only non-`None` fields in the request are applied. Returns the
    /// updated agent. Validates `max_delegation_depth` (1 to the act-chain ceiling) when supplied.
    fn update_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &types::UpdateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    /// Permanently deletes an agent and cascades: removes all credentials,
    /// RBAC role assignments, and the owner index entry. Emits `AgentDeleted` audit.
    fn delete_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError>;

    /// Lists agents in a realm with optional filtering and cursor-based pagination.
    ///
    /// Supports filtering by owner, status, and declared capability URI.
    fn list_agents(
        &self,
        realm_id: &RealmId,
        query: &types::ListAgentsQuery,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<types::Page<types::Agent>, IdentityError>;

    /// Transitions an agent from `Active` to `Suspended`.
    ///
    /// Returns `AgentRevoked` if the agent is already revoked (terminal).
    fn suspend_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    /// Transitions an agent from `Suspended` back to `Active`.
    ///
    /// Returns `AgentRevoked` if the agent is revoked (terminal).
    fn reactivate_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    /// Permanently revokes an agent (`Active | Suspended → Revoked`).
    ///
    /// Revocation is terminal — a revoked agent cannot be reactivated.
    /// Emits `AgentRevoked` audit event.
    fn revoke_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    // ── A.3 Agent credentials ────────────────────────────────────────────────

    /// Issues a new API-key credential for an agent.
    ///
    /// Generates 256 bits of entropy, returns the hex-encoded plaintext once
    /// (show-once contract), and stores only the SHA-256 hash.
    fn create_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &types::CreateAgentApiKeyRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::CreateAgentApiKeyResponse, IdentityError>;

    /// Returns all credentials (active and revoked) for the given agent.
    fn list_agent_credentials(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Vec<types::AgentCredential>, IdentityError>;

    /// Marks a credential as revoked. Revoked credentials cannot authenticate.
    ///
    /// Returns `AgentCredentialNotFound` if the credential does not exist or
    /// belongs to a different agent.
    fn revoke_agent_credential(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        cred_id: &crate::core::AgentCredentialId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError>;

    /// Verifies a plaintext API key against all active credentials for an agent.
    ///
    /// Returns `true` if any active credential's hash matches. Uses
    /// constant-time comparison to prevent timing attacks.
    ///
    /// Only an `Active` agent's keys verify: returns `AgentRevoked` when the
    /// agent is revoked or suspended, and `AgentNotFound` when it does not
    /// exist.
    fn verify_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        plaintext_key_hex: &str,
    ) -> Result<bool, IdentityError>;

    /// Narrows a caller-supplied organisation context to `None` unless that
    /// organisation exists and is `Active`.
    ///
    /// Suspension is a kill switch, not a label (task 26.16). Every surface
    /// that accepts an organisation id from its caller must run it through
    /// here before it grants anything, or a frozen tenant keeps its org-scoped
    /// authority on whichever surface was forgotten — which is what happened
    /// to the gRPC RBAC admin path (task 26.34). Realm-scoped authority is
    /// untouched: the control kills the organisation, not the member's
    /// account.
    ///
    /// Fails closed on an unknown organisation or a storage error.
    fn active_org_context(
        &self,
        realm_id: &RealmId,
        org_id: Option<OrganizationId>,
    ) -> Option<OrganizationId>;

    /// Sweeps expired entities (authorization codes, device codes,
    /// pending authorization tickets, grant families) from storage.
    ///
    /// Called periodically by a background task. Returns deletion counts
    /// per entity type. Errors from individual sweeps are logged and
    /// counted; the function always returns stats (best-effort).
    fn sweep_expired(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::identity::cleanup::CleanupStats, IdentityError>;

    /// Applies up to `max_entries` pending writes (outbox entries) of
    /// `realm_id` to its trigram search index (#644), and returns the number
    /// applied: `0` when none is pending.
    ///
    /// A background task calls it. It does nothing and returns `0` on a node
    /// that does not take writes (a cluster follower), because only one
    /// merger may assign the docids of a realm.
    fn merge_search_index(
        &self,
        realm_id: &RealmId,
        max_entries: usize,
    ) -> Result<usize, IdentityError>;

    /// Redelivers every approval webhook still sitting in `realm_id`'s outbox.
    ///
    /// An approval request writes its outbox row BEFORE the delivery attempt
    /// and deletes it only once the endpoint has answered 2xx, so a row that
    /// survives is a notification nobody received. This is the retry half of
    /// the "durable at-least-once" guarantee `openspec/specs/agent-identity/spec.md` states: without a
    /// caller the delivery is at-MOST-once, and the row leaks permanently
    /// (task 26.13).
    ///
    /// Returns `(delivered, remaining)`. Best-effort: a realm with no webhook
    /// configured, or a storage error, returns `(0, 0)` rather than failing —
    /// this runs on a background tick and must not take the task down.
    fn flush_approval_webhook_outbox(&self, realm_id: &RealmId) -> (u64, u64);

    /// Probes the underlying storage engine for basic liveness.
    ///
    /// Performs a minimal read (`get` on a probe key) and returns `true`
    /// when the storage layer responds without error. Used by the `/readyz`
    /// endpoint to gate inbound traffic until storage is confirmed healthy.
    ///
    /// The default implementation returns `true` (suitable for in-memory or
    /// mock engines used in tests).
    fn is_storage_healthy(&self) -> bool {
        true
    }

    /// Reports whether the storage layer has fenced writes after a write fault
    /// (audit 2026-08-28 §4.11#8).
    ///
    /// A fenced node serves reads but refuses every write for the life of the
    /// process. `/readyz` reports not-ready while this is `true`, so the node
    /// stops receiving traffic it cannot accept; restart it to clear the fence.
    ///
    /// The default returns `false` (suitable for in-memory or mock engines).
    fn is_write_fenced(&self) -> bool {
        false
    }

    // ===== Backup export helpers =====

    /// Passes every user record in a realm to `visit`, for backup export, in
    /// one walk of the user keys.
    ///
    /// Paging with [`list_users`](Self::list_users) walks every user key once
    /// per page to count the total. The walk holds one record at a time, so a
    /// backup of a large realm does not hold the realm in memory (#866).
    fn export_all_users(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, User>,
    ) -> Result<(), IdentityError>;

    /// Passes every stored credential in a realm to `visit`, for backup
    /// export.
    ///
    /// Each entry pairs a `UserId` with the PHC-formatted hash and its
    /// creation timestamp. Credentials are stored per-user, so this method
    /// walks all `cred:user:*` keys, one at a time.
    fn export_all_credentials(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, CredentialExport>,
    ) -> Result<(), IdentityError>;

    /// Passes every second-factor record in a realm to `visit`, for backup
    /// export (audit 2026-08-28 §4.18#5).
    ///
    /// Covers TOTP/recovery-code state (decrypted — the archive encrypts it)
    /// and `WebAuthn` passkeys. The email-OTP factor has no
    /// separate durable record: it rides on the user record's email fields,
    /// which the user export already carries.
    fn export_all_mfa_factors(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, MfaFactorExport>,
    ) -> Result<(), IdentityError>;

    /// Writes one second-factor record from a backup archive into the realm.
    ///
    /// TOTP state is re-encrypted under this realm's MFA DEK before it is
    /// stored. When the factor already exists, `overwrite` decides between
    /// replacing it and skipping it.
    fn import_mfa_factor(
        &self,
        realm_id: &RealmId,
        factor: &MfaFactorExport,
        overwrite: bool,
    ) -> Result<crate::core::ImportOutcome, IdentityError>;

    /// Restores many records of one backup member, and returns one result per
    /// record, in order (#896).
    ///
    /// Each record is validated and written exactly as the one-record import
    /// of its member does it (`import_organization`, `import_mfa_factor`,
    /// `import_organization_membership`, `import_consent`, `import_agent`,
    /// `import_federation_link`, `import_scim_mapping`, `import_invitation`,
    /// `import_revocation`), each as one atomic write, but many records share
    /// each durable write: one by one, a restore wrote 175–300 records/s on a
    /// cloud disk. A record's result is `Ok` only once its write is durable.
    fn import_records(
        &self,
        realm_id: &RealmId,
        records: ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>>;

    /// Passes every organization-membership record in a realm to `visit`,
    /// for backup export (OpenSpec 26.40).
    ///
    /// Organizations already round-tripped; their members did not, so a
    /// restored realm held every org with nobody in it.
    fn export_all_organization_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationMembership>,
    ) -> Result<(), IdentityError>;

    /// Restores one organization membership, writing **both** index entries
    /// (org->user and user->org) exactly as `add_member` writes them.
    ///
    /// Unlike [`add_member`](Self::add_member) this performs no org-status,
    /// user-existence or member-limit checks: the archive is the authority and
    /// its records are written verbatim.
    fn import_organization_membership(
        &self,
        realm_id: &RealmId,
        membership: &OrganizationMembership,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Passes every OAuth consent record in a realm to `visit`, for backup
    /// export, paired with the exact storage key it was read from (OpenSpec
    /// 26.40).
    fn export_all_consents(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ConsentExport>,
    ) -> Result<(), IdentityError>;

    /// Restores one OAuth consent record at its original storage key.
    ///
    /// Rejects any key outside the `oauth:consent:` key space.
    fn import_consent(
        &self,
        realm_id: &RealmId,
        consent: &ConsentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Returns every agent in a realm with all of its credentials, for backup
    /// export (OpenSpec 26.40).
    fn export_all_agents(&self, realm_id: &RealmId) -> Result<Vec<AgentExport>, IdentityError>;

    /// Restores one agent and its credentials, rebuilding the owner index the
    /// agent listing scans.
    ///
    /// Performs none of `create_agent`'s validation: the archive is the
    /// authority and its records are written verbatim, revocations included.
    fn import_agent(
        &self,
        realm_id: &RealmId,
        export: &AgentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Returns every external IdP connector registered in a realm, for backup
    /// export (OpenSpec 26.40).
    fn export_all_identity_providers(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError>;

    /// Restores one IdP connector under its original [`IdpId`].
    ///
    /// The id must be preserved: every federation account link is keyed by it,
    /// so a connector that comes back under a fresh id orphans every link.
    fn import_identity_provider(
        &self,
        realm_id: &RealmId,
        idp: &crate::identity::federation::IdpConfig,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Passes every federation account link in a realm to `visit`, for
    /// backup export.
    fn export_all_federation_links(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, FederationLinkExport>,
    ) -> Result<(), IdentityError>;

    /// Restores one federation account link, writing **both** index entries.
    fn import_federation_link(
        &self,
        realm_id: &RealmId,
        link: &FederationLinkExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Returns every webhook registered in a realm, for backup export.
    fn export_all_webhooks(&self, realm_id: &RealmId) -> Result<Vec<Webhook>, IdentityError>;

    /// Restores one webhook, signing secret included, so deliveries resume
    /// with signatures the receiver already trusts.
    fn import_webhook(
        &self,
        realm_id: &RealmId,
        webhook: &Webhook,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Returns the realm's SAML signing key as plaintext JSON
    /// (`{"pkcs8":…,"cert":…}`), or `None` when the realm has none yet — the
    /// key is created the first time the realm's SAML SP metadata is served.
    ///
    /// At rest the key is sealed under the node's KEK. The bytes returned here
    /// are **unsealed**, because the destination's KEK is a different key: an
    /// archive carrying the sealed form would restore ciphertext nothing at the
    /// destination can open, and the failure would not surface until the first
    /// SAML login. The caller MUST encrypt them before they leave the process.
    fn export_realm_saml_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, IdentityError>;

    /// Installs a realm's SAML signing key from the plaintext JSON produced by
    /// [`export_realm_saml_key`](Self::export_realm_saml_key), re-sealing it
    /// under **this** node's KEK.
    ///
    /// Validates that the material actually loads as an RSA signing key before
    /// writing, so an unusable key fails the restore instead of the first
    /// federated login after it.
    fn import_realm_saml_key(
        &self,
        realm_id: &RealmId,
        plaintext_json: &[u8],
    ) -> Result<(), IdentityError>;

    /// Passes every SCIM `externalId` mapping in a realm to `visit`, for
    /// backup export.
    fn export_all_scim_mappings(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ScimMappingExport>,
    ) -> Result<(), IdentityError>;

    /// Restores one SCIM `externalId` mapping, writing both index directions.
    fn import_scim_mapping(
        &self,
        realm_id: &RealmId,
        mapping: &ScimMappingExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Passes every organization invitation in a realm to `visit`, for
    /// backup export.
    fn export_all_invitations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationInvitation>,
    ) -> Result<(), IdentityError>;

    /// Restores one organization invitation with all four of its index entries
    /// (primary, token hash, org+email dedup, org listing), so an outstanding
    /// invitation link still redeems after the restore.
    fn import_invitation(
        &self,
        realm_id: &RealmId,
        invitation: &OrganizationInvitation,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Returns the realm's retiring signing keys that are still inside their
    /// rotation grace window, as plaintext PKCS#8 (OpenSpec 26.40).
    ///
    /// Keys whose deadline has already elapsed are omitted: they can no longer
    /// verify anything at the origin either.
    fn export_retiring_signing_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError>;

    /// Re-installs one retiring signing key under its original `kid` and its
    /// original **absolute** deadline, re-sealed under this node's KEK.
    ///
    /// Returns [`ImportOutcome::Skipped`] when the deadline has already passed:
    /// a restore resumes a grace window, it does not restart one.
    fn import_retiring_signing_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Returns the raw PKCS#8 DER bytes for a realm's Ed25519 signing key.
    ///
    /// The caller is responsible for encrypting the bytes before writing
    /// them to an archive. Used exclusively by the backup exporter.
    fn export_realm_signing_key_pkcs8(&self, realm_id: &RealmId) -> Result<Vec<u8>, IdentityError>;

    /// Returns the realm's RS256 ID-token signing key as plaintext PKCS#8, or
    /// `None` when no client in the realm has ever selected RS256 (task 26.55).
    ///
    /// Unsealed for the same reason as
    /// [`export_realm_saml_key`](Self::export_realm_saml_key): the destination's
    /// KEK is a different key. The caller MUST encrypt the bytes before they
    /// leave the process. Used exclusively by the backup exporter.
    fn export_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, IdentityError>;

    /// Installs a restored RS256 ID-token signing key, re-sealed under **this**
    /// node's KEK, so every ID token it signed before the backup still verifies
    /// against the restored realm's JWKS.
    ///
    /// Refuses material that is not an RSA private key of at least 2048 bits,
    /// so an unusable key fails the restore instead of the first RS256 login
    /// after it. An existing key is kept unless `overwrite`.
    fn import_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Returns the realm's retiring RS256 ID-token keys still inside their
    /// rotation grace window, as plaintext PKCS#8 — the RS256 twin of
    /// [`export_retiring_signing_keys`](Self::export_retiring_signing_keys).
    fn export_retiring_id_token_rsa_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError>;

    /// Re-installs one retiring RS256 ID-token key under its original `kid`
    /// and **absolute** deadline, re-sealed under this node's KEK. Returns
    /// [`ImportOutcome::Skipped`] when the deadline has already passed.
    fn import_retiring_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// Passes to `visit` the realm's live token revocations — revoked access-token
    /// JTIs, blocked DPoP key thumbprints and revoked AAT JTIs — for backup
    /// export (audit GA 2026-09-28 M3) — and every non-zero user
    /// required-action generation and every live spent required-action
    /// marker (GA sweep 4). JTIs already past their
    /// `exp` are omitted: the token they name can no longer validate
    /// anywhere.
    ///
    /// Read-only: the exporter calls it on a read-only snapshot view (#643).
    fn export_revocations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RevocationExport>,
    ) -> Result<(), IdentityError>;

    /// Restores one revocation and applies it to this node's in-memory
    /// blocklists, so a token revoked before the backup stays dead after the
    /// restore. A JTI whose `exp` has passed is [`ImportOutcome::Skipped`].
    /// A required-action generation only ever raises the node's counter; one
    /// at or below it is [`ImportOutcome::Skipped`] in either restore mode. A
    /// spent required-action marker is written if absent; an expired or
    /// present one is [`ImportOutcome::Skipped`].
    fn import_revocation(
        &self,
        realm_id: &RealmId,
        revocation: &RevocationExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    /// A read-only snapshot of this engine's storage, or `None` if the
    /// storage cannot make one (#643).
    ///
    /// A backup export reads the snapshot, so the archive is one point in
    /// time (no group membership names a user the archive omits) and no write
    /// waits for the export. See
    /// [`StorageEngine::read_snapshot`](crate::storage::StorageEngine::read_snapshot).
    ///
    /// The default returns `None`: correct for test doubles. The embedded
    /// engine forwards the call to its storage.
    ///
    /// # Errors
    ///
    /// The storage error making the snapshot.
    fn read_snapshot(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn crate::storage::StorageEngine>>, IdentityError> {
        Ok(None)
    }

    /// A read-only copy of this engine that reads `storage`, a snapshot from
    /// [`Self::read_snapshot`], or `None` if this engine cannot make one
    /// (#643). `rbac` and `audit` MUST read the same snapshot.
    ///
    /// The default returns `None`: correct for test doubles.
    ///
    /// # Errors
    ///
    /// The error reading the copy's start state from the snapshot.
    fn read_view(
        &self,
        _storage: std::sync::Arc<dyn crate::storage::StorageEngine>,
        _rbac: std::sync::Arc<dyn crate::rbac::RbacEngine>,
        _audit: std::sync::Arc<dyn crate::audit::AuditEngine>,
    ) -> Result<Option<std::sync::Arc<dyn IdentityEngine>>, IdentityError> {
        Ok(None)
    }

    // =========================================================================
    // Email OTP (HEA-1329)
    // =========================================================================

    /// Issues a 6-digit Email OTP to `email` and returns the opaque nonce.
    ///
    /// Generates a CSPRNG nonce and code via rejection sampling, stores
    /// HMAC-SHA256(key, digits) under `email:pending_otp:{nonce}`, and sends
    /// the OTP email via `email_service`.
    fn issue_email_otp(
        &self,
        realm_id: &RealmId,
        email: &str,
        otp_hmac_key_bytes: &[u8],
        email_service: &email::EmailService,
        realm_branding: Option<&email::EmailBranding>,
        now_unix_ts: u64,
    ) -> Result<String, IdentityError>;

    /// Verifies an Email OTP previously issued by `issue_email_otp`.
    ///
    /// `email` is the address the caller expects the code to have been sent
    /// to (the challenged user's own address). The code verifies only if it
    /// was issued to that same address — see [`Self::verify_sms_otp`].
    ///
    /// Loads the pending record, checks expiry and attempt count, increments
    /// attempts, verifies HMAC in constant time via `ring::hmac::verify`.
    /// On success deletes the record (replay prevention). Returns
    /// `InvalidEmailOtp` for any failure (not-found, expired, wrong code,
    /// wrong recipient, exhausted).
    fn verify_email_otp(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        email: &str,
        candidate_code: &str,
        otp_hmac_key_bytes: &[u8],
        now_unix_ts: u64,
    ) -> Result<(), IdentityError>;

    // ------- Session-version feed -------

    /// Returns delta entries with `seq > since` (up to `limit`).
    ///
    /// Returns `None` when `since` is older than the retention window;
    /// callers must fall back to [`Self::sv_snapshot`].
    fn sv_list_deltas(
        &self,
        realm_id: &RealmId,
        since: u64,
        limit: usize,
    ) -> Result<Option<SvDeltaResponse>, IdentityError>;

    /// Returns a point-in-time snapshot of `{session_id → min_sv}` for the realm.
    fn sv_snapshot(&self, realm_id: &RealmId) -> Result<SvSnapshotResponse, IdentityError>;

    /// Manually bumps the session version for a single session.
    ///
    /// Returns `IdentityError::SessionVersionDisabled` when the feature is
    /// off for the realm.
    fn sv_bump_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<u64, IdentityError>;

    /// Bumps all active sessions in the realm (admin operation).
    ///
    /// Returns `IdentityError::SessionVersionDisabled` when the feature is
    /// off for the realm.
    fn sv_bump_all(&self, realm_id: &RealmId) -> Result<usize, IdentityError>;

    // ===== DPoP storage operations (https://github.com/hearth-auth/hearth/blob/4d9dda1f5b514891e90dadeffb03d1a026af4e51/docs/specs/AGENT_AUTH.md §13.2) =====

    /// Checks a DPoP proof `jti` for replay and records it in persistent storage.
    ///
    /// Stores `jti` under `agt:dpop:jti:{jti}` in the realm's storage namespace
    /// with an 8-byte little-endian i64 expiry of `now_secs + DPOP_MAX_AGE_SECS`.
    /// Returns `Err(DPopProofReplay)` if the key already exists. The background
    /// cleanup sweeper evicts expired entries on each tick.
    ///
    /// Unlike the in-memory `DPopJtiCache`, this survives server restarts and
    /// is consistent across Raft nodes (both read from the same storage).
    fn check_and_record_dpop_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        now_secs: i64,
    ) -> Result<(), IdentityError>;

    /// Returns the per-realm DPoP nonce HMAC secret, creating it if absent.
    ///
    /// On first call for a realm, generates a 32-byte CSPRNG secret, persists
    /// it under `agt:dpop:nonce-secret` in the realm's storage namespace, and
    /// caches it in memory. Subsequent calls return the cached value without
    /// touching storage. The stored value survives server restarts.
    ///
    /// The returned secret is used with `current_dpop_nonce` / `is_valid_dpop_nonce`
    /// to generate and validate per-realm DPoP nonces.
    fn get_realm_dpop_nonce_secret(&self, realm_id: &RealmId) -> Result<[u8; 32], IdentityError>;

    // ── B.1 Protected Resource Registration (openspec/specs/mcp-authorization/spec.md) ─────────────

    /// Registers a new protected resource (MCP server) within a realm.
    ///
    /// The `resource_uri` MUST be unique within the realm. In `--dev` mode HTTP
    /// is permitted; in production HTTPS is required.
    /// Emits `ProtectedResourceRegistered` audit event.
    fn register_protected_resource(
        &self,
        realm_id: &RealmId,
        request: &types::RegisterProtectedResourceRequest,
    ) -> Result<types::ProtectedResource, IdentityError>;

    /// Retrieves a protected resource by its ID.
    fn get_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &ResourceServerId,
    ) -> Result<Option<types::ProtectedResource>, IdentityError>;

    /// Lists all protected resources within a realm.
    fn list_protected_resources(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<types::ProtectedResource>, IdentityError>;

    /// Updates a protected resource.
    ///
    /// Only the fields present in `request` are updated.
    /// Emits `ProtectedResourceUpdated` audit event.
    fn update_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &ResourceServerId,
        request: &types::UpdateProtectedResourceRequest,
    ) -> Result<types::ProtectedResource, IdentityError>;

    /// Deletes a protected resource and stops its tokens (openspec/specs/mcp-authorization/spec.md).
    ///
    /// Before the registry rows go, an audience cutoff for the canonical
    /// `resource_uri` is written into the revoked-JTI projection — every
    /// access token whose `aud` names the resource stops validating and
    /// introspects inactive — and every grant family bound to the resource is
    /// revoked, so its refresh tokens stop rotating. Emits
    /// `ProtectedResourceDeleted` audit event.
    fn delete_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &ResourceServerId,
    ) -> Result<(), IdentityError>;

    /// Makes the realm's protected-resource registry equal `declared`.
    ///
    /// The registry is keyed by the canonical `resource_uri` (`core::Uri`), so
    /// two spellings of one URI are one entry. A declared URI that is not
    /// registered is registered; a registered one whose display name, scopes
    /// or required claims differ is updated in place (its id is kept); a
    /// registered URI that is not declared is deleted — which, like
    /// [`Self::delete_protected_resource`], stops every token minted for it
    /// (openspec/specs/mcp-authorization/spec.md). The declared
    /// set is the realm's YAML `protected_resources` and is the registry's only
    /// source of truth: this is what `audience` / `resource` of an RFC 8693
    /// token exchange are checked against (openspec/specs/dpop/spec.md).
    ///
    /// Every declared entry is validated before anything is written, so an
    /// invalid set changes nothing.
    ///
    /// # Errors
    ///
    /// - [`IdentityError::InvalidInput`] — an entry has an invalid
    ///   `resource_uri` or MCP scope, or two entries share a `resource_uri`.
    /// - Realm-status and storage errors from the underlying writes.
    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        declared: &[types::RegisterProtectedResourceRequest],
    ) -> Result<types::ProtectedResourceReconcileReport, IdentityError>;

    /// Resolves an authorization request's RFC 8707 `resource` to the
    /// canonical URI of a protected resource registered in the realm.
    ///
    /// [`IdentityError::InvalidTarget`] when the value is not a resource
    /// indicator or names no registered resource — the protocol layer answers
    /// `invalid_target`. `authorize` and `push_authorization_request` apply the
    /// same rule themselves; this lets the browser entry point refuse before
    /// running its interstitials.
    fn canonical_protected_resource(
        &self,
        realm_id: &RealmId,
        resource: &str,
    ) -> Result<String, IdentityError>;

    // ── B.4 RFC 8693 Token Exchange ───────────────────────────────────────────

    /// Processes an RFC 8693 `urn:ietf:params:oauth:grant-type:token-exchange` request.
    ///
    /// Validates:
    /// 1. `subject_token` is a valid, non-expired access token for this realm.
    /// 2. `actor_token` (when present) is a signed JWT assertion from the agent,
    ///    with `sub` = agent identifier, `aud` = token endpoint, and a fresh `jti`
    ///    (replay prevention; stored for `≤5 min`).
    /// 3. The agent's `max_delegation_depth` is not exceeded.
    /// 4. Effective scope = `subject_scope ∩ actor_permitted ∩ requested_scope`
    ///    (rejects with `InvalidScope` when the intersection is empty).
    /// 5. Resulting token lifetime ≤ remaining subject token lifetime.
    ///
    /// Emits `AgentDelegation` audit event on success.
    fn rfc8693_token_exchange(
        &self,
        realm_id: &RealmId,
        request: &types::Rfc8693Request,
    ) -> Result<types::Rfc8693Response, IdentityError>;

    /// Checks whether an actor-token `jti` has already been used and records it.
    ///
    /// Actor tokens are short-lived JWT assertions (`exp - iat ≤ 5 min`).
    /// Their `jti` is stored for the remaining lifetime to prevent replay.
    /// Returns `Err(DPopProofReplay)` (reusing the replay guard) if already seen.
    fn check_and_record_actor_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        now_secs: i64,
        exp_secs: i64,
    ) -> Result<(), IdentityError>;

    /// Lists active (non-revoked, non-expired) RFC 8693 delegation grants for
    /// the given subject user. Used by `GET /ui/consent/delegations`.
    fn list_delegation_grants(
        &self,
        realm_id: &RealmId,
        user_sub: &str,
    ) -> Result<Vec<types::DelegationGrantEntry>, IdentityError>;

    /// Revokes the delegation grant with the given `delegation_id`, if it
    /// belongs to `user_sub`. Immediately adds the bound JTI to the revoked-JTI
    /// blocklist so the issued access token becomes invalid.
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

    /// Validates a capability token for a tool invocation (Phase C — Complete Mediation).
    ///
    /// Verifies signature, token type, audience, expiry, tool/action match,
    /// single-use JTI, and that the token's `sub` matches `caller_sub` (M5 —
    /// prevents confused-deputy attacks where agent A presents a token minted
    /// for agent B). Returns the calling `AgentId` on success.
    /// All failure modes return `ToolApprovalRequired { tool }`.
    fn validate_capability_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        tool_name: &str,
        action: &str,
        caller_sub: &str,
    ) -> Result<crate::core::AgentId, IdentityError>;

    // ── Phase D.1: Attenuating Authorization Tokens ──────────────────────────

    /// Issues a root Attenuating Authorization Token for an agent.
    ///
    /// The AAT is signed by the realm's Ed25519 key (typ: `"aat+jwt"`).
    /// Returns `AgentNotFound` if the agent does not exist or is not Active.
    fn issue_aat(
        &self,
        realm_id: &RealmId,
        request: &types::IssueAatRequest,
    ) -> Result<types::AatResponse, IdentityError>;

    /// Derives a child AAT by narrowing the permissions of an existing parent AAT.
    ///
    /// Validates that:
    /// - The parent AAT has a valid Hearth Ed25519 signature.
    /// - The parent has not expired and is not revoked.
    /// - The child's `tools` and `scope` are subsets of the parent's.
    /// - The child's `exp` is ≤ the parent's `exp`.
    /// Returns `AatScopeEscalation` if the child attempts to widen permissions.
    fn derive_aat(
        &self,
        realm_id: &RealmId,
        request: &types::DeriveAatRequest,
    ) -> Result<types::AatResponse, IdentityError>;

    /// Validates the full attenuation chain of a presented AAT.
    ///
    /// Returns the decoded `AatClaims` on success.
    /// Returns `AatChainBroken` / `AatRevoked` / `AatExpired` / `AatAudienceMismatch` on failure.
    ///
    /// When `expected_aud` is `Some`, the `aud` claim must exactly match; otherwise
    /// `AatAudienceMismatch` is returned. Pass `None` to skip audience checking.
    fn validate_aat(
        &self,
        realm_id: &RealmId,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<types::AatClaims, IdentityError>;

    /// Revokes an AAT by JTI. Any descendant chain validation will also fail.
    fn revoke_aat(&self, realm_id: &RealmId, jti: &str) -> Result<(), IdentityError>;

    // ── Phase D.3: Transaction Tokens ────────────────────────────────────────

    /// Issues a single-use transaction token binding two agents to one operation.
    ///
    /// The token carries a `txn` claim (the provided `txn_id`) and expires in 60 s.
    /// Returns `TransactionTokenReplayed` if `txn_id` has already been used.
    fn issue_transaction_token(
        &self,
        realm_id: &RealmId,
        request: &types::CreateTransactionTokenRequest,
    ) -> Result<types::TransactionTokenResponse, IdentityError>;

    /// Validates a transaction token and marks it consumed (replay prevention).
    ///
    /// Returns the decoded `TransactionTokenClaims` on success.
    /// Returns `TransactionTokenReplayed` if the token has already been used.
    fn consume_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<types::TransactionTokenClaims, IdentityError>;

    // ── Phase D: DPoP JKT blocklist (§10.4) ──────────────────────────────────

    /// Adds a DPoP JWK thumbprint to the server-side blocklist (§10.4).
    ///
    /// After this call, every access token whose `cnf.jkt` matches `jkt`
    /// will be rejected at `validate_token` time without a storage lookup.
    fn block_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError>;

    /// Removes a DPoP JWK thumbprint from the server-side blocklist (§10.4).
    fn unblock_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError>;

    // ── Phase D.4: Cross-Realm Trust Policies ────────────────────────────────

    /// Creates a cross-realm trust policy in the given realm.
    ///
    /// The policy allows agents from `source_realm_id` to interact with
    /// resources in this realm, limited to `allowed_capabilities`.
    fn create_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        request: &types::CreateCrossRealmPolicyRequest,
    ) -> Result<types::CrossRealmTrustPolicy, IdentityError>;

    /// Retrieves a cross-realm trust policy by ID.
    fn get_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<Option<types::CrossRealmTrustPolicy>, IdentityError>;

    /// Lists all cross-realm trust policies in the given realm.
    fn list_cross_realm_policies(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<types::CrossRealmTrustPolicy>, IdentityError>;

    /// Deletes a cross-realm trust policy.
    ///
    /// Returns `CrossRealmPolicyNotFound` if the policy does not exist.
    fn delete_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<(), IdentityError>;

    /// Checks whether a capability is permitted under the active cross-realm
    /// trust policy between `source_realm` and `target_realm`.
    fn check_cross_realm_policy(
        &self,
        target_realm: &RealmId,
        source_realm: &RealmId,
        capability: &str,
    ) -> Result<bool, IdentityError>;

    // ── Phase D.7: SPIFFE / Workload Identity ────────────────────────────────

    /// Registers a SPIFFE ID → `AgentId` mapping for mTLS workload authentication.
    ///
    /// Returns `SpiffeIdInvalid` if the SPIFFE ID format is wrong.
    /// Returns `SpiffeMappingConflict` if the agent already has a mapping.
    fn register_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        request: &types::RegisterSpiffeIdRequest,
    ) -> Result<types::SpiffeIdentityMapping, IdentityError>;

    /// Looks up an `AgentId` by SPIFFE ID.
    fn lookup_agent_by_spiffe_id(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> Result<Option<AgentId>, IdentityError>;

    /// Removes the SPIFFE mapping for the given agent.
    fn delete_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError>;

    /// Validates an X.509 client certificate presented via mTLS against the
    /// realm's SPIFFE trust bundle and returns the mapped `AgentId`.
    ///
    /// This is called by the TLS termination layer when a workload presents a
    /// client certificate. The DER-encoded leaf certificate is passed in
    /// `der_cert`; the chain is not passed here (validated at TLS layer).
    ///
    /// Returns `SpiffeCertInvalid` if the certificate is malformed or expired.
    /// Returns `SpiffeMappingNotFound` if the SPIFFE ID is not registered.
    fn validate_spiffe_svid(
        &self,
        realm_id: &RealmId,
        der_cert: &[u8],
    ) -> Result<AgentId, IdentityError>;
}
