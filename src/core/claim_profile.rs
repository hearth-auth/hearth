use serde::{Deserialize, Serialize};

use crate::core::{ClaimValue, ClientId, Timestamp};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalUserField {
    Email,
    DisplayName,
    FirstName,
    LastName,
    PreferredUsername,
    Nickname,
    Picture,
    Website,
    Gender,
    Birthdate,
    Locale,
    Zoneinfo,
    PhoneNumber,
    Address,
    UpdatedAt,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClaimSource {
    RolesFromAssignments {},
    GroupsFromMemberships {},
    EffectivePermissions {},
    OrgContext {},
    CanonicalUserField { field: CanonicalUserField },
    UserAttribute { attribute: String },
    RoleSubset { prefix: String },
    Constant { value: ClaimValue },
    Omit {},
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClaimMapping {
    pub claim: String,
    pub source: ClaimSource,
    #[serde(default = "default_true")]
    pub include_in_access_token: bool,
    #[serde(default = "default_true")]
    pub include_in_id_token: bool,
    #[serde(default)]
    pub include_in_userinfo: bool,
    #[serde(default)]
    pub first_party_only: bool,
    #[serde(default)]
    pub required_scopes: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_clients: Option<Vec<ClientId>>,
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClaimProfile {
    #[serde(default)]
    pub mappings: Vec<ClaimMapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mapping_without_flags_reaches_both_tokens_but_not_userinfo() {
        let mapping: ClaimMapping =
            serde_json::from_str(r#"{"claim":"tier","source":{"source":"omit"}}"#)
                .expect("minimal mapping parses");
        assert_eq!(mapping.source, ClaimSource::Omit {});
        assert!(mapping.include_in_access_token);
        assert!(mapping.include_in_id_token);
        assert!(!mapping.include_in_userinfo);
        assert!(!mapping.first_party_only);
        assert_eq!(mapping.required_scopes, None);
        assert_eq!(mapping.allowed_clients, None);
    }

    #[test]
    fn a_claim_source_is_tagged_by_source_in_snake_case() {
        let source = ClaimSource::CanonicalUserField {
            field: CanonicalUserField::PreferredUsername,
        };
        assert_eq!(
            serde_json::to_string(&source).expect("serialize"),
            r#"{"source":"canonical_user_field","field":"preferred_username"}"#
        );
    }

    #[test]
    fn a_profile_without_a_timestamp_omits_updated_at() {
        let profile = ClaimProfile {
            mappings: Vec::new(),
            updated_at: None,
        };
        assert_eq!(
            serde_json::to_string(&profile).expect("serialize"),
            r#"{"mappings":[]}"#
        );
        let parsed: ClaimProfile = serde_json::from_str("{}").expect("empty profile parses");
        assert_eq!(parsed, profile);
    }
}
