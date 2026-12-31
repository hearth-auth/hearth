use std::fmt;

#[derive(Debug)]
#[non_exhaustive]
pub enum SamlError {
    Parse { reason: String },
    Signature,
    Expired,
    Replay,
    AudienceMismatch,
    IssuerMismatch,
    DestinationMismatch,
    UnsupportedAlgorithm,
    MetadataFetch { reason: String },
    UnknownIdp,
    InvalidAuthnRequest { reason: String },
    ProviderRefused { status: String },
    UserIdMissing { attribute: String },
    NoSigningKey,
    NoKeyWaiting,
    KeyWaiting,
}

impl SamlError {
    #[must_use]
    pub fn category(&self) -> &'static str {
        match self {
            Self::Parse { .. } => "parse",
            Self::Signature => "signature",
            Self::Expired => "expired",
            Self::Replay => "replay",
            Self::AudienceMismatch => "audience",
            Self::IssuerMismatch => "issuer",
            Self::DestinationMismatch => "destination",
            Self::UnsupportedAlgorithm => "algorithm",
            Self::MetadataFetch { .. } => "metadata_fetch",
            Self::UnknownIdp => "unknown_idp",
            Self::InvalidAuthnRequest { .. } => "invalid_authn_request",
            Self::ProviderRefused { .. } => "provider_refused",
            Self::UserIdMissing { .. } => "user_id",
            Self::NoSigningKey => "no_signing_key",
            Self::NoKeyWaiting => "no_key_waiting",
            Self::KeyWaiting => "key_waiting",
        }
    }

    #[must_use]
    pub fn wire_error_code(&self) -> Option<&'static str> {
        match self {
            Self::Parse { .. }
            | Self::Signature
            | Self::Expired
            | Self::Replay
            | Self::AudienceMismatch
            | Self::IssuerMismatch
            | Self::DestinationMismatch
            | Self::UnsupportedAlgorithm
            | Self::InvalidAuthnRequest { .. }
            | Self::ProviderRefused { .. }
            | Self::UserIdMissing { .. } => Some("HEARTH_SAML_INVALID"),
            Self::MetadataFetch { .. } => Some("HEARTH_SAML_METADATA_FETCH_FAILED"),
            Self::UnknownIdp => Some("HEARTH_SAML_ENTITY_NOT_FOUND"),
            Self::NoSigningKey | Self::NoKeyWaiting | Self::KeyWaiting => {
                Some("HEARTH_SAML_KEY_STEP")
            }
        }
    }
}

impl fmt::Display for SamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { reason } => write!(f, "SAML parse error: {reason}"),
            Self::Signature => write!(f, "SAML signature verification failed"),
            Self::Expired => write!(f, "SAML assertion expired or not yet valid"),
            Self::Replay => write!(f, "SAML assertion replay detected"),
            Self::AudienceMismatch => write!(f, "SAML audience mismatch"),
            Self::IssuerMismatch => write!(f, "SAML issuer mismatch"),
            Self::DestinationMismatch => write!(f, "SAML destination mismatch"),
            Self::UnsupportedAlgorithm => write!(f, "SAML unsupported algorithm"),
            Self::MetadataFetch { reason } => {
                write!(f, "SAML metadata fetch failed: {reason}")
            }
            Self::UnknownIdp => write!(f, "unknown SAML identity provider"),
            Self::InvalidAuthnRequest { reason } => {
                write!(f, "invalid SAML AuthnRequest: {reason}")
            }
            Self::ProviderRefused { status } => {
                write!(f, "the identity provider refused the sign-in: {status}")
            }
            Self::UserIdMissing { attribute } => write!(
                f,
                "external_sub is mapped to the attribute \"{attribute}\", which the assertion lacks"
            ),
            Self::NoSigningKey => write!(f, "the realm has no SAML signing key yet"),
            Self::NoKeyWaiting => write!(f, "no new SAML signing key waits for the switch"),
            Self::KeyWaiting => write!(f, "a new SAML signing key already waits for the switch"),
        }
    }
}

impl std::error::Error for SamlError {}
