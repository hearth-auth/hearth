use crate::identity::federation::saml::SamlError;

mod convert;
mod display;
mod source;
mod wire_codes;

#[cfg(test)]
mod tests;

#[derive(Debug)]
#[non_exhaustive]
pub enum IdentityError {
    RealmNotFound,
    RealmSuspended,
    DuplicateRealmName,
    UserNotFound,
    DuplicateEmail,
    InvalidInput {
        reason: String,
    },
    CredentialNotFound,
    InvalidCredential {
        reason: String,
    },
    SessionNotFound,
    SessionVersionDisabled,
    InvalidToken,
    TokenExpired,
    SigningError {
        reason: String,
    },
    InvalidClient,
    InvalidRedirectUri,
    InvalidAuthorizationCode,
    InvalidGrant {
        reason: String,
    },
    InvalidClientSecret,
    InvalidClientAssertion {
        reason: String,
    },
    InvalidJar {
        reason: String,
    },
    AuthorizationPending,
    SlowDown,
    DeviceCodeExpired,
    DeviceCodeDenied,
    TokenRevoked,
    UnsupportedGrantType,
    MfaRequired,
    InvalidMfaCode,
    MfaNotEnabled,
    MfaAlreadyEnabled,
    WebAuthnRegistrationFailed {
        reason: String,
    },
    WebAuthnAuthenticationFailed {
        reason: String,
    },
    WebAuthnCredentialNotFound,
    InvalidAttestation {
        reason: String,
    },
    InvalidAssertion {
        reason: String,
    },
    Unauthorized,
    ClientNotFound,
    MagicLinkTokenInvalid,
    VerificationTokenInvalid,
    PasswordResetTokenInvalid,
    UserNotVerified,
    RateLimited,
    OrganizationNotFound,
    DuplicateOrgSlug,
    OrganizationSuspended,
    AlreadyMember,
    NotAMember,
    LastOwner,
    MemberLimitReached,
    InvitationInvalid,
    DuplicateInvitation,
    ReservedSlug {
        slug: String,
    },
    SlugInCooldown {
        slug: String,
    },
    SystemRealmProtected {
        operation: &'static str,
    },
    RealmNotArchived,
    RealmArchived,
    YamlManagedResource {
        kind: &'static str,
    },
    RegistrationDisabled,
    RegistrationDomainNotAllowed {
        domain: String,
    },
    RegistrationRequiresInvitation,
    ConsentRequired,
    RefreshConsentRequired,
    OrganizationAccessDenied,
    ClientMismatch,
    ConsentTicketNotFound,
    ConsentTicketExpired,
    ConsentScopeNotRequested,
    ConsentNotFound,
    DelegationGrantNotFound,
    FederationUnknownConnector,
    FederationInvalidState,
    FederationUpstreamError {
        provider: String,
        reason: String,
    },
    FederationTokenVerificationFailed,
    FederationIdpMixup,
    FederationEmailNotVerified,
    FederationLinkConfirmationRequired {
        ticket: String,
    },
    FederationNotLinked,
    FederationAlreadyLinked,
    DuplicateScimExternalId,
    SessionLimitExceeded {
        limit: u32,
        active: u32,
    },
    ConfigInvalid {
        realm_name: String,
        errors: Vec<crate::rbac::RegistryError>,
    },
    Storage(Box<dyn std::error::Error + Send + Sync>),
    Serialization {
        reason: String,
    },
    Internal {
        reason: String,
    },
    TokenTooLarge {
        limit: String,
        limit_value: usize,
        actual: usize,
    },
    InvalidAttribute {
        reason: String,
    },
    AuditFailure {
        action: String,
        reason: String,
    },
    PasswordExpired,
    PasswordReused,
    AuthMethodNotAllowed {
        method: &'static str,
    },
    MfaMethodNotAllowed {
        method: &'static str,
    },
    WebhookNotFound,
    PasswordCompromised,
    RequiredActionsBlocking {
        actions: Vec<crate::identity::types::RequiredAction>,
    },
    InvalidEmailOtp,
    InvalidPushedAuthorizationRequest,
    InvalidDPopProof {
        reason: String,
    },
    DPopProofReplay,
    DPopBindingMismatch,
    DPopNonceInvalid,
    DPopJktBlocked,
    JwtBearerAssertionInvalid {
        reason: String,
    },
    EmailReserved,
    EmailChangeTokenInvalid,
    SilentAuthRateLimited,
    KdfOverloaded {
        retry_after: std::time::Duration,
    },
    QuotaExceeded {
        resource: &'static str,
        limit: u64,
        current: u64,
    },
    AttestationPolicyViolation {
        reason: String,
    },
    AgentNotFound,
    AgentRevoked,
    AgentRateLimitExceeded,
    AgentCredentialNotFound,
    PreTokenWebhookFailed {
        reason: String,
    },
    Saml(SamlError),
    ProtectedResourceNotFound,
    DuplicateResourceUri,
    TokenExchangeRejected {
        reason: String,
        oauth_error: &'static str,
    },
    InvalidTarget {
        reason: String,
    },
    DelegationDepthExceeded {
        max: u8,
        attempted: u8,
    },
    EmptyScopeIntersection,
    InvalidScope {
        reason: String,
    },
    ActorTokenReplayed,

    ToolAccessDenied {
        tool: String,
    },
    ToolApprovalRequired {
        tool: String,
    },
    ApprovalRequestNotFound,
    ApprovalRequestNotPending {
        current_status: String,
    },
    ApprovalRequestExpired,

    AatScopeEscalation,
    AatChainBroken {
        reason: String,
    },
    AatRevoked,
    AatExpired,
    AatAudienceMismatch,

    TransactionTokenReplayed,

    CrossRealmPolicyNotFound,
    CrossRealmPolicyConflict,
    CrossRealmCapabilityNotAllowed {
        capability: String,
    },

    SpiffeIdInvalid {
        reason: String,
    },
    SpiffeMappingNotFound,
    SpiffeMappingConflict,
    SpiffeCertInvalid {
        reason: String,
    },
    SpiffeCertExpired,
}

impl From<SamlError> for IdentityError {
    fn from(e: SamlError) -> Self {
        Self::Saml(e)
    }
}
