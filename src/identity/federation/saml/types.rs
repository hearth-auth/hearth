use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::core::{IdpId, Timestamp};
use crate::identity::federation::fresh::FreshSignIn;

pub type AttributeMap = BTreeMap<String, String>;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SamlNameIdFormat {
    #[default]
    EmailAddress,
    Persistent,
    Transient,
    Unspecified,
}

impl SamlNameIdFormat {
    pub fn as_uri(&self) -> &'static str {
        match self {
            Self::EmailAddress => "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            Self::Persistent => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            Self::Transient => "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            Self::Unspecified => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        }
    }

    pub fn from_uri(uri: &str) -> Self {
        match uri {
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" => Self::EmailAddress,
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" => Self::Persistent,
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" => Self::Transient,
            _ => Self::Unspecified,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlIdpConfig {
    pub idp_id: IdpId,
    pub name: String,
    pub entity_id: String,
    pub sso_url: String,
    pub slo_url: Option<String>,
    pub idp_certificates_pem: Vec<String>,
    pub sign_authn_requests: bool,
    pub want_assertions_signed: bool,
    pub trust_asserted_email: bool,
    pub attribute_map: AttributeMap,
}

pub const SAML_STATE_TTL_SECS: i64 = 600;

pub const SAML_ASSERTION_SENTINEL_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlStateBag {
    pub token: String,
    pub request_id: String,
    pub realm_id: crate::core::RealmId,
    pub idp_id: IdpId,
    pub return_to: Option<String>,
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh: Option<FreshSignIn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<(crate::core::SessionId, crate::core::RealmId)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nameid_format_roundtrip() {
        for f in [
            SamlNameIdFormat::EmailAddress,
            SamlNameIdFormat::Persistent,
            SamlNameIdFormat::Transient,
            SamlNameIdFormat::Unspecified,
        ] {
            assert_eq!(SamlNameIdFormat::from_uri(f.as_uri()), f);
        }
    }

    #[test]
    fn nameid_format_unknown_uri_defaults_unspecified() {
        assert_eq!(
            SamlNameIdFormat::from_uri("urn:nonsense"),
            SamlNameIdFormat::Unspecified
        );
    }
}
