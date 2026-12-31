use super::IdentityError;

impl IdentityError {
    #[allow(clippy::too_many_lines)]
    pub fn wire_error_code(&self) -> Option<&'static str> {
        match self {
            Self::TokenExpired => Some("HEARTH_TOKEN_EXPIRED"),
            Self::TokenRevoked => Some("HEARTH_TOKEN_REVOKED"),
            Self::InvalidToken => Some("HEARTH_TOKEN_INVALID"),
            Self::TokenTooLarge { .. } => Some("HEARTH_TOKEN_TOO_LARGE"),

            Self::InvalidCredential { .. } | Self::CredentialNotFound => {
                Some("HEARTH_INVALID_CREDENTIAL")
            }
            Self::InvalidClient | Self::InvalidClientSecret => Some("HEARTH_INVALID_CLIENT"),
            Self::InvalidClientAssertion { .. } => Some("HEARTH_INVALID_CLIENT_ASSERTION"),
            Self::InvalidAuthorizationCode | Self::InvalidGrant { .. } => {
                Some("HEARTH_INVALID_GRANT")
            }
            Self::DeviceCodeExpired => Some("HEARTH_DEVICE_CODE_EXPIRED"),
            Self::InvalidRedirectUri => Some("HEARTH_INVALID_REDIRECT_URI"),
            Self::UnsupportedGrantType => Some("HEARTH_UNSUPPORTED_GRANT_TYPE"),

            Self::MfaRequired => Some("HEARTH_MFA_REQUIRED"),
            Self::InvalidMfaCode => Some("HEARTH_MFA_INVALID_CODE"),
            Self::MfaNotEnabled => Some("HEARTH_MFA_NOT_ENABLED"),
            Self::MfaAlreadyEnabled => Some("HEARTH_MFA_ALREADY_ENABLED"),
            Self::LastSignInMethod => Some("HEARTH_LAST_SIGN_IN_METHOD"),

            Self::WebAuthnRegistrationFailed { .. } => Some("HEARTH_WEBAUTHN_REGISTRATION_FAILED"),
            Self::WebAuthnAuthenticationFailed { .. } => {
                Some("HEARTH_WEBAUTHN_AUTHENTICATION_FAILED")
            }
            Self::WebAuthnCredentialNotFound => Some("HEARTH_WEBAUTHN_CREDENTIAL_NOT_FOUND"),
            Self::InvalidAttestation { .. } => Some("HEARTH_INVALID_ATTESTATION"),
            Self::InvalidAssertion { .. } => Some("HEARTH_INVALID_ASSERTION"),
            Self::JwtBearerAssertionInvalid { .. } => Some("HEARTH_JWT_BEARER_ASSERTION_INVALID"),

            Self::AuthorizationPending => Some("HEARTH_AUTHORIZATION_PENDING"),
            Self::SlowDown => Some("HEARTH_SLOW_DOWN"),
            Self::DeviceCodeDenied => Some("HEARTH_DEVICE_CODE_DENIED"),

            Self::RateLimited => Some("HEARTH_RATE_LIMITED"),
            Self::SessionLimitExceeded { .. } => Some("HEARTH_SESSION_LIMIT_EXCEEDED"),
            Self::QuotaExceeded { .. } => Some("HEARTH_QUOTA_EXCEEDED"),

            Self::UserNotVerified => Some("HEARTH_EMAIL_UNVERIFIED"),
            Self::PasswordExpired => Some("HEARTH_PASSWORD_EXPIRED"),
            Self::PasswordReused => Some("HEARTH_PASSWORD_REUSED"),
            Self::PasswordCompromised => Some("HEARTH_PASSWORD_COMPROMISED"),
            Self::AuthMethodNotAllowed { .. } => Some("HEARTH_AUTH_METHOD_NOT_ALLOWED"),
            Self::MfaMethodNotAllowed { .. } => Some("HEARTH_MFA_METHOD_NOT_ALLOWED"),
            Self::RequiredActionsBlocking { .. } => Some("HEARTH_REQUIRED_ACTIONS_PENDING"),
            Self::InvalidEmailOtp | Self::EmailOtpSpent => Some("HEARTH_INVALID_EMAIL_OTP"),

            Self::RealmNotFound
            | Self::UserNotFound
            | Self::ClientNotFound
            | Self::WebhookNotFound
            | Self::ConsentNotFound
            | Self::DelegationGrantNotFound => Some("HEARTH_NOT_FOUND"),
            Self::SessionNotFound => Some("HEARTH_SESSION_NOT_FOUND"),

            Self::RealmSuspended => Some("HEARTH_REALM_SUSPENDED"),
            Self::RealmRestoreRunning | Self::RealmRestoreLost => {
                Some("HEARTH_REALM_RESTORE_RUNNING")
            }
            Self::RealmImportUnfinished => Some("HEARTH_REALM_IMPORT_UNFINISHED"),

            Self::InvalidInput { .. } | Self::InvalidAttribute { .. } | Self::MfaCannotBeMet => {
                Some("HEARTH_INVALID_INPUT")
            }

            Self::DuplicateEmail | Self::EmailReserved => Some("HEARTH_DUPLICATE_EMAIL"),
            Self::DuplicateRealmName => Some("HEARTH_DUPLICATE_REALM_NAME"),

            Self::OrganizationNotFound => Some("HEARTH_ORG_NOT_FOUND"),
            Self::OrganizationSuspended => Some("HEARTH_ORG_SUSPENDED"),
            Self::AlreadyMember => Some("HEARTH_ORG_ALREADY_MEMBER"),
            Self::NotAMember => Some("HEARTH_ORG_NOT_MEMBER"),
            Self::LastOwner | Self::OrganizationAdministrator { .. } => {
                Some("HEARTH_ORG_LAST_OWNER")
            }
            Self::MemberLimitReached => Some("HEARTH_ORG_MEMBER_LIMIT"),
            Self::DuplicateOrgSlug => Some("HEARTH_ORG_DUPLICATE_SLUG"),

            Self::InvitationInvalid => Some("HEARTH_INVITATION_INVALID"),
            Self::InvitationRequiresSignIn => Some("HEARTH_INVITATION_REQUIRES_SIGN_IN"),
            Self::DuplicateInvitation => Some("HEARTH_INVITATION_DUPLICATE"),

            Self::ReservedSlug { .. } => Some("HEARTH_RESERVED_SLUG"),
            Self::SlugInCooldown { .. } => Some("HEARTH_SLUG_IN_COOLDOWN"),

            Self::RegistrationDisabled => Some("HEARTH_REGISTRATION_DISABLED"),
            Self::RegistrationDomainNotAllowed { .. } => {
                Some("HEARTH_REGISTRATION_DOMAIN_NOT_ALLOWED")
            }
            Self::RegistrationRequiresInvitation => Some("HEARTH_REGISTRATION_REQUIRES_INVITATION"),

            Self::MagicLinkTokenInvalid => Some("HEARTH_MAGIC_LINK_INVALID"),
            Self::VerificationTokenInvalid | Self::RegistrationPasswordRequired => {
                Some("HEARTH_VERIFICATION_TOKEN_INVALID")
            }
            Self::PasswordResetTokenInvalid => Some("HEARTH_PASSWORD_RESET_TOKEN_INVALID"),
            Self::EmailChangeTokenInvalid => Some("HEARTH_EMAIL_CHANGE_TOKEN_INVALID"),
            Self::SilentAuthRateLimited => Some("HEARTH_SILENT_AUTH_RATE_LIMITED"),
            Self::KdfOverloaded { .. } => Some("HEARTH_RATE_LIMITED"),

            Self::ConsentRequired | Self::RefreshConsentRequired => Some("HEARTH_CONSENT_REQUIRED"),
            Self::OrganizationAccessDenied => Some("HEARTH_ORG_ACCESS_DENIED"),
            Self::ClientMismatch => Some("HEARTH_CLIENT_MISMATCH"),
            Self::ConsentTicketNotFound | Self::ConsentTicketExpired => {
                Some("HEARTH_CONSENT_TICKET_INVALID")
            }
            Self::ConsentScopeNotRequested => Some("HEARTH_CONSENT_SCOPE_NOT_REQUESTED"),

            Self::FederationUnknownConnector => Some("HEARTH_FEDERATION_UNKNOWN_CONNECTOR"),
            Self::FederationInvalidState => Some("HEARTH_FEDERATION_INVALID_STATE"),
            Self::FederationUpstreamError { .. } => Some("HEARTH_FEDERATION_UPSTREAM_ERROR"),
            Self::FederationTokenVerificationFailed { .. } => {
                Some("HEARTH_FEDERATION_TOKEN_VERIFICATION_FAILED")
            }
            Self::FederationIdpMixup => Some("HEARTH_FEDERATION_IDP_MIXUP"),
            Self::FederationEmailNotVerified => Some("HEARTH_FEDERATION_EMAIL_NOT_VERIFIED"),
            Self::FederationLinkConfirmationRequired { .. } => {
                Some("HEARTH_FEDERATION_LINK_CONFIRMATION_REQUIRED")
            }
            Self::FederationSignInNotFresh => Some("HEARTH_FEDERATION_SIGN_IN_NOT_FRESH"),
            Self::FederationNotLinked => Some("HEARTH_FEDERATION_NOT_LINKED"),
            Self::FederationAlreadyLinked => Some("HEARTH_FEDERATION_ALREADY_LINKED"),

            Self::DuplicateScimExternalId => Some("HEARTH_DUPLICATE_SCIM_EXTERNAL_ID"),
            Self::VersionMismatch => Some("HEARTH_VERSION_MISMATCH"),

            Self::Unauthorized => Some("HEARTH_FORBIDDEN"),
            Self::SystemRealmProtected { .. } => Some("HEARTH_SYSTEM_REALM_PROTECTED"),
            Self::RealmNotArchived => Some("HEARTH_REALM_NOT_ARCHIVED"),
            Self::RealmArchived => Some("HEARTH_REALM_ARCHIVED"),
            Self::YamlManagedResource { .. } => Some("HEARTH_YAML_MANAGED_RESOURCE"),

            Self::InvalidPushedAuthorizationRequest => Some("invalid_request"),
            Self::InvalidJar { .. } => Some("invalid_request_object"),

            Self::InvalidDPopProof { .. } => Some("invalid_dpop_proof"),
            Self::DPopProofReplay | Self::DPopNonceInvalid => Some("use_dpop_nonce"),
            Self::DPopBindingMismatch => Some("invalid_token"),
            Self::DPopJktBlocked => Some("invalid_token"),

            Self::AttestationPolicyViolation { .. } => Some("HEARTH_ATTESTATION_POLICY_VIOLATION"),

            Self::AgentNotFound => Some("agent_not_found"),
            Self::AgentRevoked => Some("agent_revoked"),
            Self::AgentOwnerInactive => Some("agent_owner_inactive"),
            Self::AgentRateLimitExceeded => Some("agent_rate_limit_exceeded"),
            Self::AgentNotReady { .. } => Some("agent_not_ready"),

            Self::Saml(e) => e.wire_error_code(),

            Self::ProtectedResourceNotFound => Some("protected_resource_not_found"),
            Self::DuplicateResourceUri => Some("duplicate_resource_uri"),
            Self::TokenExchangeRejected { oauth_error, .. } => Some(oauth_error),
            Self::InvalidTarget { .. } => Some("invalid_target"),
            Self::DelegationDepthExceeded { .. } => Some("invalid_grant"),
            Self::EmptyScopeIntersection | Self::InvalidScope { .. } => Some("invalid_scope"),
            Self::ActorTokenReplayed => Some("invalid_grant"),
            Self::ToolAccessDenied { .. } => Some("HEARTH_TOOL_ACCESS_DENIED"),
            Self::ToolApprovalRequired { .. } => Some("HEARTH_TOOL_APPROVAL_REQUIRED"),
            Self::ApprovalRequestNotFound => Some("HEARTH_APPROVAL_REQUEST_NOT_FOUND"),
            Self::ApprovalRequestNotPending { .. } => Some("HEARTH_APPROVAL_REQUEST_NOT_PENDING"),
            Self::ApprovalRequestExpired => Some("HEARTH_APPROVAL_REQUEST_EXPIRED"),
            Self::OperatorTurnTaken => Some("HEARTH_OPERATOR_CHANGE_CONFLICT"),
            Self::NoLongerOperator => Some("HEARTH_NOT_AN_OPERATOR"),
            Self::AatScopeEscalation => Some("HEARTH_AAT_SCOPE_ESCALATION"),
            Self::AatChainBroken { .. } => Some("HEARTH_AAT_CHAIN_BROKEN"),
            Self::AatRevoked => Some("HEARTH_AAT_REVOKED"),
            Self::AatExpired => Some("HEARTH_AAT_EXPIRED"),
            Self::AatAudienceMismatch => Some("HEARTH_AAT_AUDIENCE_MISMATCH"),
            Self::TransactionTokenReplayed => Some("HEARTH_TXN_TOKEN_REPLAYED"),
            Self::CrossRealmPolicyNotFound => Some("HEARTH_CROSS_REALM_POLICY_NOT_FOUND"),
            Self::CrossRealmPolicyConflict => Some("HEARTH_CROSS_REALM_POLICY_CONFLICT"),
            Self::CrossRealmCapabilityNotAllowed { .. } => {
                Some("HEARTH_CROSS_REALM_CAPABILITY_NOT_ALLOWED")
            }

            Self::Storage(e) => match crate::storage::StorageError::retry_class_of(&**e) {
                Some(crate::storage::RetryClass::Unavailable) => Some("HEARTH_CLUSTER_UNAVAILABLE"),
                Some(crate::storage::RetryClass::OutcomeUnknown) => {
                    Some("HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN")
                }
                Some(crate::storage::RetryClass::DiskFull) => Some("HEARTH_DISK_FULL"),
                Some(crate::storage::RetryClass::Repeated) => Some("HEARTH_REQUEST_REPEATED"),
                None => None,
            },

            Self::SigningError { .. }
            | Self::Serialization { .. }
            | Self::Internal { .. }
            | Self::ConfigInvalid { .. }
            | Self::ConfigNotApplied { .. }
            | Self::RealmMoveRefused { .. }
            | Self::AuditFailure { .. } => None,
        }
    }
}
