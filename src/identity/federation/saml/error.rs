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
            | Self::InvalidAuthnRequest { .. } => Some("HEARTH_SAML_INVALID"),
            Self::MetadataFetch { .. } => Some("HEARTH_SAML_METADATA_FETCH_FAILED"),
            Self::UnknownIdp => Some("HEARTH_SAML_ENTITY_NOT_FOUND"),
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
        }
    }
}

impl std::error::Error for SamlError {}
