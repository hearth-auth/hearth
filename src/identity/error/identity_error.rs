use super::display;
use crate::identity::federation::saml::SamlError;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityError {
    #[error("realm not found")]
    RealmNotFound,
    #[error("realm is suspended")]
    RealmSuspended,
    #[error(
        "a restore of this realm is running; wait until it ends, or two minutes after its node \
         stopped"
    )]
    RealmRestoreRunning,
    #[error(
        "this restore no longer holds the realm: another one took it over, or the realm is being \
         deleted"
    )]
    RealmRestoreLost,
    #[error(
        "an import into this realm did not finish; run the same import again, or take the realm \
         out of hearth.yaml, reload Hearth and delete the realm"
    )]
    RealmImportUnfinished,
    #[error("a realm with this name already exists")]
    DuplicateRealmName,
    #[error("user not found")]
    UserNotFound,
    #[error("a user with this email already exists")]
    DuplicateEmail,
    #[error("invalid input: {reason}")]
    InvalidInput { reason: String },
    #[error("no credential found for this user")]
    CredentialNotFound,
    #[error("invalid credential: {reason}")]
    InvalidCredential { reason: String },
    #[error("session not found")]
    SessionNotFound,
    #[error("invalid token")]
    InvalidToken,
    #[error("token expired")]
    TokenExpired,
    #[error("signing error: {reason}")]
    SigningError { reason: String },
    #[error("invalid client")]
    InvalidClient,
    #[error("invalid redirect URI")]
    InvalidRedirectUri,
    #[error("invalid authorization code")]
    InvalidAuthorizationCode,
    #[error("invalid grant: {reason}")]
    InvalidGrant { reason: String },
    #[error("invalid client secret")]
    InvalidClientSecret,
    #[error("invalid client assertion: {reason}")]
    InvalidClientAssertion { reason: String },
    #[error("invalid request object (JAR): {reason}")]
    InvalidJar { reason: String },
    #[error("authorization pending")]
    AuthorizationPending,
    #[error("polling too frequently")]
    SlowDown,
    #[error("device code expired")]
    DeviceCodeExpired,
    #[error("device authorization denied")]
    DeviceCodeDenied,
    #[error("token has been revoked")]
    TokenRevoked,
    #[error("unsupported grant type")]
    UnsupportedGrantType,
    #[error("MFA verification required")]
    MfaRequired,
    #[error("invalid MFA code")]
    InvalidMfaCode,
    #[error("MFA is not enabled for this user")]
    MfaNotEnabled,
    #[error("MFA is already enabled")]
    MfaAlreadyEnabled,
    #[error("this is the last way to sign in; add another one first")]
    LastSignInMethod,
    #[error("WebAuthn registration failed: {reason}")]
    WebAuthnRegistrationFailed { reason: String },
    #[error("WebAuthn authentication failed: {reason}")]
    WebAuthnAuthenticationFailed { reason: String },
    #[error("WebAuthn credential not found")]
    WebAuthnCredentialNotFound,
    #[error("invalid attestation: {reason}")]
    InvalidAttestation { reason: String },
    #[error("invalid assertion: {reason}")]
    InvalidAssertion { reason: String },
    #[error("forbidden")]
    Unauthorized,
    #[error("client not found")]
    ClientNotFound,
    #[error("invalid or expired magic link")]
    MagicLinkTokenInvalid,
    #[error("invalid or expired verification link")]
    VerificationTokenInvalid,
    #[error("the verification link needs the password chosen at registration")]
    RegistrationPasswordRequired,
    #[error("invalid or expired password reset link")]
    PasswordResetTokenInvalid,
    #[error("user email not verified")]
    UserNotVerified,
    #[error("too many failed attempts")]
    RateLimited,
    #[error("organization not found")]
    OrganizationNotFound,
    #[error("an organization with this slug already exists")]
    DuplicateOrgSlug,
    #[error("organization is suspended")]
    OrganizationSuspended,
    #[error("user is already a member of this organization")]
    AlreadyMember,
    #[error("user is not a member of this organization")]
    NotAMember,
    #[error("cannot remove the last owner of an organization")]
    LastOwner,
    #[error(
        "member {} is an owner or administrator of this organization and cannot be removed \
         through SCIM; change the role in Hearth first",
        .user_id.as_uuid()
    )]
    OrganizationAdministrator { user_id: crate::core::UserId },
    #[error("organization member limit reached")]
    MemberLimitReached,
    #[error("invalid or expired invitation")]
    InvitationInvalid,
    #[error("the invited address has an account; sign in to it to accept the invitation")]
    InvitationRequiresSignIn,
    #[error("an invitation for this email already exists")]
    DuplicateInvitation,
    #[error("name or slug '{slug}' is reserved and cannot be used")]
    ReservedSlug { slug: String },
    #[error("name or slug '{slug}' is in a post-delete cooldown and cannot be reused yet")]
    SlugInCooldown { slug: String },
    #[error("operation not permitted on the system realm: {operation}")]
    SystemRealmProtected { operation: &'static str },
    #[error(
        "only archived realms can be permanently deleted; remove the realm \
         from hearth.yaml and restart to archive it first"
    )]
    RealmNotArchived,
    #[error(
        "the realm is archived or being deleted; only an active or suspended \
         realm can be suspended or reinstated"
    )]
    RealmArchived,
    #[error(
        "this {kind} is managed by hearth.yaml: it cannot be deleted, and its \
         credentials and security profile cannot be changed, at runtime; change or \
         remove its declaration and restart"
    )]
    YamlManagedResource { kind: &'static str },
    #[error("self-service registration is disabled")]
    RegistrationDisabled,
    #[error("email domain is not permitted for self-service registration: {domain}")]
    RegistrationDomainNotAllowed { domain: String },
    #[error("self-service registration requires a valid invitation")]
    RegistrationRequiresInvitation,
    #[error("user consent is required")]
    ConsentRequired,
    #[error("the stored consent no longer covers this grant")]
    RefreshConsentRequired,
    #[error("the organization is not available to this user")]
    OrganizationAccessDenied,
    #[error("the bearer token was not issued to the requested client")]
    ClientMismatch,
    #[error("consent ticket not found")]
    ConsentTicketNotFound,
    #[error("consent ticket expired")]
    ConsentTicketExpired,
    #[error("approved scope was not in the original request")]
    ConsentScopeNotRequested,
    #[error("no consent record for this client")]
    ConsentNotFound,
    #[error("no delegation grant record found")]
    DelegationGrantNotFound,
    #[error("unknown federation connector")]
    FederationUnknownConnector,
    #[error("invalid federation state")]
    FederationInvalidState,
    #[error("federation upstream error ({provider}): {reason}")]
    FederationUpstreamError { provider: String, reason: String },
    #[error("federation token verification failed ({reason}): {detail}")]
    FederationTokenVerificationFailed {
        reason: &'static str,
        detail: String,
    },
    #[error("federation IdP-mixup: iss parameter mismatch")]
    FederationIdpMixup,
    #[error("upstream email is not verified")]
    FederationEmailNotVerified,
    #[error("federation login requires confirm-to-link")]
    FederationLinkConfirmationRequired { ticket: String },
    #[error("the provider did not confirm a new sign-in")]
    FederationSignInNotFresh,
    #[error("external identity is not linked")]
    FederationNotLinked,
    #[error("external identity is already linked")]
    FederationAlreadyLinked,
    #[error("SCIM externalId is already associated with another user")]
    DuplicateScimExternalId,
    #[error("the resource changed since the version the request names")]
    VersionMismatch,
    #[error("session limit exceeded: {active} active sessions, limit is {limit}")]
    SessionLimitExceeded { limit: u32, active: u32 },
    #[error("realm '{realm_name}' config is invalid ({} error(s)): {}", .errors.len(), display::join_registry_errors(.errors))]
    ConfigInvalid {
        realm_name: String,
        errors: Vec<crate::rbac::RegistryError>,
    },
    #[error("{}", .parts.join("; "))]
    ConfigNotApplied { parts: Vec<String> },
    #[error("{reason}")]
    RealmMoveRefused { reason: String },
    #[error("storage error: {0}")]
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("serialization error: {reason}")]
    Serialization { reason: String },
    #[error("internal error: {reason}")]
    Internal { reason: String },
    #[error("resolved claim set exceeds size limit {limit} ({actual} > {limit_value})")]
    TokenTooLarge {
        limit: String,
        limit_value: usize,
        actual: usize,
    },
    #[error("invalid attribute: {reason}")]
    InvalidAttribute { reason: String },
    #[error("audit append failed for destructive action '{action}': {reason}")]
    AuditFailure {
        action: String,
        reason: String,
        change_is_done: bool,
    },
    #[error("password has expired and must be reset")]
    PasswordExpired,
    #[error("password was recently used and cannot be reused")]
    PasswordReused,
    #[error("authentication method '{method}' is not permitted by realm policy")]
    AuthMethodNotAllowed { method: &'static str },
    #[error("MFA method '{method}' is not offered by this realm")]
    MfaMethodNotAllowed { method: &'static str },
    #[error(
        "MFA cannot be required here: no method in the mfa_methods of this realm satisfies it. \
         Allow totp or webauthn first, or webauthn when webauthn_required is set"
    )]
    MfaCannotBeMet,
    #[error("webhook not found")]
    WebhookNotFound,
    #[error("password has appeared in a known data breach")]
    PasswordCompromised,
    #[error("token blocked: pending required actions: {actions:?}")]
    RequiredActionsBlocking {
        actions: Vec<crate::identity::types::RequiredAction>,
    },
    #[error("invalid or expired email OTP")]
    InvalidEmailOtp,
    #[error("invalid or expired email OTP")]
    EmailOtpSpent,
    #[error("invalid, expired, or already used request_uri")]
    InvalidPushedAuthorizationRequest,
    #[error("invalid DPoP proof: {reason}")]
    InvalidDPopProof { reason: String },
    #[error("DPoP proof JTI already used")]
    DPopProofReplay,
    #[error("DPoP proof key does not match token cnf.jkt binding")]
    DPopBindingMismatch,
    #[error("DPoP proof nonce invalid or expired")]
    DPopNonceInvalid,
    #[error("DPoP JWK thumbprint is server-blocked (§10.4)")]
    DPopJktBlocked,
    #[error("invalid JWT bearer assertion: {reason}")]
    JwtBearerAssertionInvalid { reason: String },
    #[error("a user with this email already exists")]
    EmailReserved,
    #[error("email change token is invalid or has expired")]
    EmailChangeTokenInvalid,
    #[error("too many silent-auth requests; slow down")]
    SilentAuthRateLimited,
    #[error("server is busy verifying credentials; retry shortly")]
    KdfOverloaded { retry_after: std::time::Duration },
    #[error("realm quota exceeded: {resource} count is {current}, limit is {limit}")]
    QuotaExceeded {
        resource: &'static str,
        limit: u64,
        current: u64,
    },
    #[error("attestation policy violation: {reason}")]
    AttestationPolicyViolation { reason: String },
    #[error("agent not found")]
    AgentNotFound,
    #[error("agent has been permanently revoked")]
    AgentRevoked,
    #[error("the owner of the agent is not active")]
    AgentOwnerInactive,
    #[error("agent request rate limit exceeded; agent has been suspended")]
    AgentRateLimitExceeded,
    #[error("the agent was reactivated a moment ago; retry in {} seconds", retry_after.as_secs())]
    AgentNotReady { retry_after: std::time::Duration },
    #[error(transparent)]
    Saml(SamlError),
    #[error("protected resource not found")]
    ProtectedResourceNotFound,
    #[error("a protected resource with this URI already exists in this realm")]
    DuplicateResourceUri,
    #[error("token exchange rejected: {oauth_error}")]
    TokenExchangeRejected {
        reason: String,
        oauth_error: &'static str,
    },
    #[error("invalid_target: the resource is not a registered protected resource")]
    InvalidTarget { reason: String },
    #[error("delegation depth {attempted} exceeds agent maximum {max}")]
    DelegationDepthExceeded { max: u8, attempted: u8 },
    #[error("scope intersection is empty — exchange rejected")]
    EmptyScopeIntersection,
    #[error("invalid_scope: a requested scope is not available to this client")]
    InvalidScope { reason: String },
    #[error("actor token jti has already been used")]
    ActorTokenReplayed,

    #[error("access to tool `{tool}` is explicitly denied")]
    ToolAccessDenied { tool: String },
    #[error("tool `{tool}` requires human approval")]
    ToolApprovalRequired { tool: String },
    #[error("approval request not found")]
    ApprovalRequestNotFound,
    #[error("approval request is not pending (current status: {current_status})")]
    ApprovalRequestNotPending { current_status: String },
    #[error("approval request has expired")]
    ApprovalRequestExpired,

    #[error("the administrators changed at the same moment; try again")]
    OperatorTurnTaken,
    #[error("the caller is no longer an administrator of this server; nothing was changed")]
    NoLongerOperator,

    #[error("AAT derivation rejected: child scope exceeds parent")]
    AatScopeEscalation,
    #[error("AAT chain invalid: {reason}")]
    AatChainBroken { reason: String },
    #[error("AAT or an ancestor in the chain has been revoked")]
    AatRevoked,
    #[error("AAT has expired")]
    AatExpired,
    #[error("AAT audience claim does not match the expected service identity")]
    AatAudienceMismatch,

    #[error("transaction token has already been consumed")]
    TransactionTokenReplayed,

    #[error("cross-realm trust policy not found")]
    CrossRealmPolicyNotFound,
    #[error("a cross-realm trust policy already exists for this pair")]
    CrossRealmPolicyConflict,
    #[error("capability `{capability}` is not permitted by the cross-realm trust policy")]
    CrossRealmCapabilityNotAllowed { capability: String },
}
