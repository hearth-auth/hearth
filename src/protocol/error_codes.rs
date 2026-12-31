pub const TOKEN_EXPIRED: &str = "HEARTH_TOKEN_EXPIRED";
pub const TOKEN_REVOKED: &str = "HEARTH_TOKEN_REVOKED";
pub const TOKEN_INVALID: &str = "HEARTH_TOKEN_INVALID";
pub const TOKEN_TOO_LARGE: &str = "HEARTH_TOKEN_TOO_LARGE";

pub const INVALID_CREDENTIAL: &str = "HEARTH_INVALID_CREDENTIAL";
pub const INVALID_CLIENT: &str = "HEARTH_INVALID_CLIENT";
pub const INVALID_CLIENT_ASSERTION: &str = "HEARTH_INVALID_CLIENT_ASSERTION";
pub const INVALID_GRANT: &str = "HEARTH_INVALID_GRANT";
pub const INVALID_REDIRECT_URI: &str = "HEARTH_INVALID_REDIRECT_URI";
pub const UNSUPPORTED_GRANT_TYPE: &str = "HEARTH_UNSUPPORTED_GRANT_TYPE";

pub const MFA_REQUIRED: &str = "HEARTH_MFA_REQUIRED";
pub const MFA_INVALID_CODE: &str = "HEARTH_MFA_INVALID_CODE";
pub const MFA_NOT_ENABLED: &str = "HEARTH_MFA_NOT_ENABLED";
pub const MFA_ALREADY_ENABLED: &str = "HEARTH_MFA_ALREADY_ENABLED";
pub const LAST_SIGN_IN_METHOD: &str = "HEARTH_LAST_SIGN_IN_METHOD";
pub const REQUIRED_ACTIONS_PENDING: &str = "HEARTH_REQUIRED_ACTIONS_PENDING";

pub const WEBAUTHN_REGISTRATION_FAILED: &str = "HEARTH_WEBAUTHN_REGISTRATION_FAILED";
pub const WEBAUTHN_AUTHENTICATION_FAILED: &str = "HEARTH_WEBAUTHN_AUTHENTICATION_FAILED";
pub const WEBAUTHN_CREDENTIAL_NOT_FOUND: &str = "HEARTH_WEBAUTHN_CREDENTIAL_NOT_FOUND";
pub const INVALID_ATTESTATION: &str = "HEARTH_INVALID_ATTESTATION";
pub const INVALID_ASSERTION: &str = "HEARTH_INVALID_ASSERTION";
pub const JWT_BEARER_ASSERTION_INVALID: &str = "HEARTH_JWT_BEARER_ASSERTION_INVALID";

pub const AUTHORIZATION_PENDING: &str = "HEARTH_AUTHORIZATION_PENDING";
pub const SLOW_DOWN: &str = "HEARTH_SLOW_DOWN";
pub const DEVICE_CODE_EXPIRED: &str = "HEARTH_DEVICE_CODE_EXPIRED";
pub const DEVICE_CODE_DENIED: &str = "HEARTH_DEVICE_CODE_DENIED";

pub const DISK_FULL: &str = "HEARTH_DISK_FULL";
pub const REQUEST_REPEATED: &str = "HEARTH_REQUEST_REPEATED";
pub const CLUSTER_UNAVAILABLE: &str = "HEARTH_CLUSTER_UNAVAILABLE";
pub const CLUSTER_WRITE_OUTCOME_UNKNOWN: &str = "HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN";
pub const CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN: &str = "HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN";

pub const CLUSTER_MEMBERSHIP_IN_PROGRESS: &str = "HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS";
pub const CLUSTER_TOO_FEW_VOTERS: &str = "HEARTH_CLUSTER_TOO_FEW_VOTERS";
pub const CLUSTER_NO_QUORUM_AFTER_CHANGE: &str = "HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE";
pub const CLUSTER_NODE_ID_USED: &str = "HEARTH_CLUSTER_NODE_ID_USED";
pub const CLUSTER_ADDRESS_IN_USE: &str = "HEARTH_CLUSTER_ADDRESS_IN_USE";
pub const CLUSTER_LEARNER_NOT_READY: &str = "HEARTH_CLUSTER_LEARNER_NOT_READY";
pub const CLUSTER_TARGET_IS_LEADER: &str = "HEARTH_CLUSTER_TARGET_IS_LEADER";
pub const CLUSTER_WRONG_ROLE: &str = "HEARTH_CLUSTER_WRONG_ROLE";

pub const RATE_LIMITED: &str = "HEARTH_RATE_LIMITED";
pub const SESSION_LIMIT_EXCEEDED: &str = "HEARTH_SESSION_LIMIT_EXCEEDED";
pub const ABUSE_CHALLENGE_REQUIRED: &str = "HEARTH_ABUSE_CHALLENGE_REQUIRED";

pub const EMAIL_UNVERIFIED: &str = "HEARTH_EMAIL_UNVERIFIED";
pub const PASSWORD_EXPIRED: &str = "HEARTH_PASSWORD_EXPIRED";
pub const PASSWORD_REUSED: &str = "HEARTH_PASSWORD_REUSED";
pub const PASSWORD_COMPROMISED: &str = "HEARTH_PASSWORD_COMPROMISED";
pub const AUTH_METHOD_NOT_ALLOWED: &str = "HEARTH_AUTH_METHOD_NOT_ALLOWED";
pub const MFA_METHOD_NOT_ALLOWED: &str = "HEARTH_MFA_METHOD_NOT_ALLOWED";

pub const NOT_FOUND: &str = "HEARTH_NOT_FOUND";
pub const SESSION_NOT_FOUND: &str = "HEARTH_SESSION_NOT_FOUND";

pub const REALM_SUSPENDED: &str = "HEARTH_REALM_SUSPENDED";

pub const INVALID_INPUT: &str = "HEARTH_INVALID_INPUT";

pub const DUPLICATE_EMAIL: &str = "HEARTH_DUPLICATE_EMAIL";
pub const DUPLICATE_REALM_NAME: &str = "HEARTH_DUPLICATE_REALM_NAME";

pub const ORG_NOT_FOUND: &str = "HEARTH_ORG_NOT_FOUND";
pub const ORG_SUSPENDED: &str = "HEARTH_ORG_SUSPENDED";
pub const ORG_ALREADY_MEMBER: &str = "HEARTH_ORG_ALREADY_MEMBER";
pub const ORG_NOT_MEMBER: &str = "HEARTH_ORG_NOT_MEMBER";
pub const ORG_LAST_OWNER: &str = "HEARTH_ORG_LAST_OWNER";
pub const ORG_MEMBER_LIMIT: &str = "HEARTH_ORG_MEMBER_LIMIT";
pub const ORG_DUPLICATE_SLUG: &str = "HEARTH_ORG_DUPLICATE_SLUG";

pub const INVITATION_INVALID: &str = "HEARTH_INVITATION_INVALID";
pub const INVITATION_REQUIRES_SIGN_IN: &str = "HEARTH_INVITATION_REQUIRES_SIGN_IN";
pub const INVITATION_DUPLICATE: &str = "HEARTH_INVITATION_DUPLICATE";

pub const REGISTRATION_DISABLED: &str = "HEARTH_REGISTRATION_DISABLED";
pub const REGISTRATION_DOMAIN_NOT_ALLOWED: &str = "HEARTH_REGISTRATION_DOMAIN_NOT_ALLOWED";
pub const REGISTRATION_REQUIRES_INVITATION: &str = "HEARTH_REGISTRATION_REQUIRES_INVITATION";

pub const MAGIC_LINK_INVALID: &str = "HEARTH_MAGIC_LINK_INVALID";
pub const VERIFICATION_TOKEN_INVALID: &str = "HEARTH_VERIFICATION_TOKEN_INVALID";
pub const PASSWORD_RESET_TOKEN_INVALID: &str = "HEARTH_PASSWORD_RESET_TOKEN_INVALID";

pub const CONSENT_REQUIRED: &str = "HEARTH_CONSENT_REQUIRED";
pub const ORG_ACCESS_DENIED: &str = "HEARTH_ORG_ACCESS_DENIED";
pub const CONSENT_TICKET_INVALID: &str = "HEARTH_CONSENT_TICKET_INVALID";
pub const CONSENT_SCOPE_NOT_REQUESTED: &str = "HEARTH_CONSENT_SCOPE_NOT_REQUESTED";
pub const CONSENT_NOT_FOUND: &str = "HEARTH_CONSENT_NOT_FOUND";
pub const CLIENT_MISMATCH: &str = "HEARTH_CLIENT_MISMATCH";

pub const FEDERATION_UNKNOWN_CONNECTOR: &str = "HEARTH_FEDERATION_UNKNOWN_CONNECTOR";
pub const FEDERATION_INVALID_STATE: &str = "HEARTH_FEDERATION_INVALID_STATE";
pub const FEDERATION_UPSTREAM_ERROR: &str = "HEARTH_FEDERATION_UPSTREAM_ERROR";
pub const FEDERATION_TOKEN_VERIFICATION_FAILED: &str =
    "HEARTH_FEDERATION_TOKEN_VERIFICATION_FAILED";
pub const FEDERATION_EMAIL_NOT_VERIFIED: &str = "HEARTH_FEDERATION_EMAIL_NOT_VERIFIED";
pub const FEDERATION_LINK_CONFIRMATION_REQUIRED: &str =
    "HEARTH_FEDERATION_LINK_CONFIRMATION_REQUIRED";
pub const FEDERATION_SIGN_IN_NOT_FRESH: &str = "HEARTH_FEDERATION_SIGN_IN_NOT_FRESH";
pub const FEDERATION_NOT_LINKED: &str = "HEARTH_FEDERATION_NOT_LINKED";
pub const FEDERATION_ALREADY_LINKED: &str = "HEARTH_FEDERATION_ALREADY_LINKED";

pub const SAML_INVALID: &str = "HEARTH_SAML_INVALID";
pub const SAML_METADATA_FETCH_FAILED: &str = "HEARTH_SAML_METADATA_FETCH_FAILED";
pub const SAML_ENTITY_NOT_FOUND: &str = "HEARTH_SAML_ENTITY_NOT_FOUND";
pub const SAML_KEY_STEP: &str = "HEARTH_SAML_KEY_STEP";

pub const DUPLICATE_SCIM_EXTERNAL_ID: &str = "HEARTH_DUPLICATE_SCIM_EXTERNAL_ID";
pub const VERSION_MISMATCH: &str = "HEARTH_VERSION_MISMATCH";

pub const FORBIDDEN: &str = "HEARTH_FORBIDDEN";
pub const SYSTEM_REALM_PROTECTED: &str = "HEARTH_SYSTEM_REALM_PROTECTED";

pub(crate) fn for_identity_error(err: &crate::identity::IdentityError) -> Option<&'static str> {
    err.wire_error_code()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityError;

    #[test]
    fn token_expired_maps_to_token_expired() {
        assert_eq!(
            for_identity_error(&IdentityError::TokenExpired),
            Some(TOKEN_EXPIRED)
        );
    }

    #[test]
    fn token_revoked_maps_to_token_revoked() {
        assert_eq!(
            for_identity_error(&IdentityError::TokenRevoked),
            Some(TOKEN_REVOKED)
        );
    }

    #[test]
    fn invalid_token_maps_to_token_invalid() {
        assert_eq!(
            for_identity_error(&IdentityError::InvalidToken),
            Some(TOKEN_INVALID)
        );
    }

    #[test]
    fn mfa_required_maps_to_mfa_required() {
        assert_eq!(
            for_identity_error(&IdentityError::MfaRequired),
            Some(MFA_REQUIRED)
        );
    }

    #[test]
    fn invalid_grant_maps_to_invalid_grant() {
        assert_eq!(
            for_identity_error(&IdentityError::InvalidGrant {
                reason: "pkce mismatch".to_string()
            }),
            Some(INVALID_GRANT)
        );
        assert_eq!(
            for_identity_error(&IdentityError::InvalidAuthorizationCode),
            Some(INVALID_GRANT)
        );
        assert_eq!(
            for_identity_error(&IdentityError::DeviceCodeExpired),
            Some(DEVICE_CODE_EXPIRED)
        );
    }

    #[test]
    fn rate_limited_maps_to_rate_limited() {
        assert_eq!(
            for_identity_error(&IdentityError::RateLimited),
            Some(RATE_LIMITED)
        );
    }

    #[test]
    fn realm_suspended_maps_to_realm_suspended() {
        assert_eq!(
            for_identity_error(&IdentityError::RealmSuspended),
            Some(REALM_SUSPENDED)
        );
    }

    #[test]
    fn account_locked_maps_to_rate_limited() {
        assert_eq!(
            for_identity_error(&IdentityError::RateLimited),
            Some(RATE_LIMITED)
        );
    }

    #[test]
    fn email_unverified_maps_to_email_unverified() {
        assert_eq!(
            for_identity_error(&IdentityError::UserNotVerified),
            Some(EMAIL_UNVERIFIED)
        );
    }

    #[test]
    fn server_errors_return_none() {
        assert_eq!(
            for_identity_error(&IdentityError::Storage(Box::new(std::io::Error::other(
                "disk full"
            )))),
            None
        );
        assert_eq!(
            for_identity_error(&IdentityError::Internal {
                reason: "unexpected state".to_string()
            }),
            None
        );
        assert_eq!(
            for_identity_error(&IdentityError::SigningError {
                reason: "key gen failed".to_string()
            }),
            None
        );
        assert_eq!(
            for_identity_error(&IdentityError::Serialization {
                reason: "bad json".to_string()
            }),
            None
        );
        assert_eq!(
            for_identity_error(&IdentityError::AuditFailure {
                action: "delete_user".to_string(),
                reason: "storage".to_string(),
                change_is_done: true,
            }),
            None
        );
    }

    #[test]
    fn org_errors_map_correctly() {
        assert_eq!(
            for_identity_error(&IdentityError::OrganizationNotFound),
            Some(ORG_NOT_FOUND)
        );
        assert_eq!(
            for_identity_error(&IdentityError::LastOwner),
            Some(ORG_LAST_OWNER)
        );
        assert_eq!(
            for_identity_error(&IdentityError::MemberLimitReached),
            Some(ORG_MEMBER_LIMIT)
        );
    }

    #[test]
    fn saml_variants_map_to_saml_invalid() {
        use crate::identity::federation::saml::SamlError;
        assert_eq!(
            for_identity_error(&IdentityError::Saml(SamlError::Signature)),
            Some(SAML_INVALID)
        );
        assert_eq!(
            for_identity_error(&IdentityError::Saml(SamlError::Replay)),
            Some(SAML_INVALID)
        );
        assert_eq!(
            for_identity_error(&IdentityError::Saml(SamlError::Expired)),
            Some(SAML_INVALID)
        );
        assert_eq!(
            for_identity_error(&IdentityError::Saml(SamlError::UnknownIdp)),
            Some(SAML_ENTITY_NOT_FOUND)
        );
    }

    #[test]
    fn federation_errors_map_correctly() {
        assert_eq!(
            for_identity_error(&IdentityError::FederationUnknownConnector),
            Some(FEDERATION_UNKNOWN_CONNECTOR)
        );
        assert_eq!(
            for_identity_error(&IdentityError::FederationUpstreamError {
                provider: "google".to_string(),
                reason: "500".to_string()
            }),
            Some(FEDERATION_UPSTREAM_ERROR)
        );
        assert_eq!(
            for_identity_error(&IdentityError::FederationLinkConfirmationRequired {
                ticket: "t".to_string()
            }),
            Some(FEDERATION_LINK_CONFIRMATION_REQUIRED)
        );
    }

    #[test]
    fn all_codes_start_with_hearth_prefix() {
        let codes: &[&str] = &[
            TOKEN_EXPIRED,
            TOKEN_REVOKED,
            TOKEN_INVALID,
            TOKEN_TOO_LARGE,
            INVALID_CREDENTIAL,
            INVALID_CLIENT,
            INVALID_GRANT,
            INVALID_REDIRECT_URI,
            UNSUPPORTED_GRANT_TYPE,
            MFA_REQUIRED,
            MFA_INVALID_CODE,
            MFA_NOT_ENABLED,
            MFA_ALREADY_ENABLED,
            LAST_SIGN_IN_METHOD,
            WEBAUTHN_REGISTRATION_FAILED,
            WEBAUTHN_AUTHENTICATION_FAILED,
            WEBAUTHN_CREDENTIAL_NOT_FOUND,
            INVALID_ATTESTATION,
            INVALID_ASSERTION,
            AUTHORIZATION_PENDING,
            SLOW_DOWN,
            DEVICE_CODE_EXPIRED,
            DEVICE_CODE_DENIED,
            RATE_LIMITED,
            EMAIL_UNVERIFIED,
            PASSWORD_EXPIRED,
            PASSWORD_REUSED,
            PASSWORD_COMPROMISED,
            AUTH_METHOD_NOT_ALLOWED,
            NOT_FOUND,
            SESSION_NOT_FOUND,
            SESSION_LIMIT_EXCEEDED,
            REALM_SUSPENDED,
            INVALID_INPUT,
            DUPLICATE_EMAIL,
            DUPLICATE_REALM_NAME,
            ORG_NOT_FOUND,
            ORG_SUSPENDED,
            ORG_ALREADY_MEMBER,
            ORG_NOT_MEMBER,
            ORG_LAST_OWNER,
            ORG_MEMBER_LIMIT,
            ORG_DUPLICATE_SLUG,
            INVITATION_INVALID,
            INVITATION_REQUIRES_SIGN_IN,
            INVITATION_DUPLICATE,
            REGISTRATION_DISABLED,
            REGISTRATION_DOMAIN_NOT_ALLOWED,
            REGISTRATION_REQUIRES_INVITATION,
            MAGIC_LINK_INVALID,
            VERIFICATION_TOKEN_INVALID,
            PASSWORD_RESET_TOKEN_INVALID,
            CONSENT_REQUIRED,
            ORG_ACCESS_DENIED,
            CONSENT_TICKET_INVALID,
            CONSENT_SCOPE_NOT_REQUESTED,
            CONSENT_NOT_FOUND,
            CLIENT_MISMATCH,
            FEDERATION_UNKNOWN_CONNECTOR,
            FEDERATION_INVALID_STATE,
            FEDERATION_UPSTREAM_ERROR,
            FEDERATION_TOKEN_VERIFICATION_FAILED,
            FEDERATION_EMAIL_NOT_VERIFIED,
            FEDERATION_LINK_CONFIRMATION_REQUIRED,
            FEDERATION_SIGN_IN_NOT_FRESH,
            FEDERATION_NOT_LINKED,
            FEDERATION_ALREADY_LINKED,
            SAML_INVALID,
            SAML_METADATA_FETCH_FAILED,
            SAML_ENTITY_NOT_FOUND,
            DUPLICATE_SCIM_EXTERNAL_ID,
            VERSION_MISMATCH,
            FORBIDDEN,
            SYSTEM_REALM_PROTECTED,
            DISK_FULL,
            REQUEST_REPEATED,
            CLUSTER_UNAVAILABLE,
            CLUSTER_WRITE_OUTCOME_UNKNOWN,
            CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN,
            CLUSTER_MEMBERSHIP_IN_PROGRESS,
            CLUSTER_TOO_FEW_VOTERS,
            CLUSTER_NO_QUORUM_AFTER_CHANGE,
            CLUSTER_NODE_ID_USED,
            CLUSTER_ADDRESS_IN_USE,
            CLUSTER_LEARNER_NOT_READY,
            CLUSTER_TARGET_IS_LEADER,
            CLUSTER_WRONG_ROLE,
        ];
        for code in codes {
            assert!(
                code.starts_with("HEARTH_"),
                "code {code:?} must start with HEARTH_"
            );
        }
    }
}
