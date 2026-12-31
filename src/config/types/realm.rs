use serde::{Deserialize, Deserializer};

use super::RealmWebYaml;
use crate::core::ClaimValue;
use crate::identity::claims_config::{CanonicalUserField, ClaimMapping, ClaimSource};
use crate::identity::email::{branding_from_yaml, EmailBranding, EmailTemplateBody};
use crate::identity::{AccessTokenAuthorization, ClientTrustLevel, PasskeyPrompt, RequiredAction};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub session_ttl: Option<String>,
    #[serde(default)]
    pub password_memory_cost: Option<u32>,
    #[serde(default)]
    pub password_time_cost: Option<u32>,
    #[serde(default)]
    pub mfa_required: Option<bool>,
    #[serde(default)]
    pub mfa_methods: Option<Vec<String>>,
    #[serde(default)]
    pub passkey_requires_mfa: Option<bool>,
    #[serde(default)]
    pub session_max_concurrent: Option<u32>,
    #[serde(default)]
    pub session_over_limit_policy: Option<String>,
    #[serde(default)]
    pub session_idle_timeout_secs: Option<u32>,
    #[serde(default)]
    pub session_absolute_timeout_secs: Option<u32>,
    #[serde(default)]
    pub passkey_prompt: Option<PasskeyPromptYaml>,
    #[serde(default)]
    pub passkey_prompt_interval_days: Option<u32>,
    #[serde(default)]
    pub webauthn_required: Option<bool>,
    #[serde(default)]
    pub webauthn_resident_key: Option<String>,
    #[serde(default)]
    pub webauthn_user_verification: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyPromptYaml {
    EveryLogin,
    Interval,
    Off,
}

const DEFAULT_PASSKEY_PROMPT_INTERVAL_DAYS: u32 = 7;

impl AuthConfig {
    pub fn passkey_prompt(&self) -> PasskeyPrompt {
        passkey_prompt(None, self)
    }
}

pub(super) fn passkey_prompt(realm: Option<&RealmAuthYaml>, global: &AuthConfig) -> PasskeyPrompt {
    let policy = realm
        .and_then(|a| a.passkey_prompt)
        .or(global.passkey_prompt);
    match policy {
        None | Some(PasskeyPromptYaml::EveryLogin) => PasskeyPrompt::EveryLogin,
        Some(PasskeyPromptYaml::Off) => PasskeyPrompt::Off,
        Some(PasskeyPromptYaml::Interval) => PasskeyPrompt::Interval {
            days: realm
                .and_then(|a| a.passkey_prompt_interval_days)
                .or(global.passkey_prompt_interval_days)
                .unwrap_or(DEFAULT_PASSKEY_PROMPT_INTERVAL_DAYS),
        },
    }
}

pub(crate) const VALID_WEBAUTHN_PREFERENCES: &[&str] = &["required", "preferred", "discouraged"];

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAuthYaml {
    #[serde(default)]
    pub mfa_required: Option<bool>,
    #[serde(default)]
    pub mfa_methods: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_auth_methods: Option<Vec<String>>,
    #[serde(default)]
    pub password_policy: Option<PasswordPolicyYaml>,
    #[serde(default)]
    pub token: Option<RealmTokenYaml>,
    #[serde(default)]
    pub passkey_requires_mfa: Option<bool>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitYaml>,
    #[serde(default)]
    pub registration: Option<RegistrationPolicyYaml>,
    #[serde(default)]
    pub dcr: Option<DcrPolicyYaml>,
    #[serde(default)]
    pub webauthn_attestation: Option<WebAuthnAttestationYaml>,
    #[serde(default)]
    pub passkey_prompt: Option<PasskeyPromptYaml>,
    #[serde(default)]
    pub passkey_prompt_interval_days: Option<u32>,
    #[serde(default)]
    pub webauthn_required: Option<bool>,
    #[serde(default)]
    pub webauthn_resident_key: Option<String>,
    #[serde(default)]
    pub webauthn_user_verification: Option<String>,
    #[serde(default)]
    pub mfa_required_roles: Option<Vec<String>>,
    #[serde(default)]
    pub default_required_actions: Vec<RequiredAction>,
    #[serde(default)]
    pub email_code: Option<EmailCodeYaml>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailCodeYaml {
    #[serde(default)]
    pub ttl: Option<String>,
    #[serde(default)]
    pub max_attempts: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnAttestationYaml {
    #[serde(default = "WebAuthnAttestationYaml::default_allow_none")]
    pub allow_none: bool,
    #[serde(default)]
    pub aaguid_allowlist: Vec<String>,
    #[serde(default)]
    pub require_prf: bool,
    #[serde(default)]
    pub require_large_blob: bool,
}

impl WebAuthnAttestationYaml {
    fn default_allow_none() -> bool {
        true
    }

    pub(crate) fn to_domain(&self) -> crate::identity::WebAuthnAttestationPolicy {
        crate::identity::WebAuthnAttestationPolicy {
            allow_none: self.allow_none,
            aaguid_allowlist: self.aaguid_allowlist.clone(),
            require_prf: self.require_prf,
            require_large_blob: self.require_large_blob,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationPolicyYaml {
    #[serde(default)]
    pub mode: RegistrationModeYaml,
    #[serde(default)]
    pub allowed_domains: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationModeYaml {
    #[default]
    Disabled,
    Open,
    InviteOnly,
    DomainRestricted,
}

impl RegistrationPolicyYaml {
    pub(crate) fn to_domain(&self) -> crate::identity::RegistrationPolicy {
        match self.mode {
            RegistrationModeYaml::Disabled => crate::identity::RegistrationPolicy::Disabled,
            RegistrationModeYaml::Open => crate::identity::RegistrationPolicy::Open,
            RegistrationModeYaml::InviteOnly => crate::identity::RegistrationPolicy::InviteOnly,
            RegistrationModeYaml::DomainRestricted => {
                crate::identity::RegistrationPolicy::DomainRestricted(
                    self.allowed_domains.clone().unwrap_or_default(),
                )
            }
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcrPolicyYaml {
    #[serde(default)]
    pub mode: DcrModeYaml,
    #[serde(default)]
    pub client_id_metadata_documents: bool,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DcrModeYaml {
    #[default]
    Disabled,
    Open,
    Authenticated,
}

impl DcrPolicyYaml {
    pub(crate) fn to_domain(&self) -> crate::identity::DcrPolicy {
        match self.mode {
            DcrModeYaml::Disabled => crate::identity::DcrPolicy::Disabled,
            DcrModeYaml::Open => crate::identity::DcrPolicy::Open,
            DcrModeYaml::Authenticated => crate::identity::DcrPolicy::Authenticated,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPolicyYaml {
    #[serde(default)]
    pub min_length: Option<usize>,
    #[serde(default)]
    pub require_uppercase: Option<bool>,
    #[serde(default)]
    pub require_number: Option<bool>,
    #[serde(default)]
    pub require_special: Option<bool>,
    #[serde(default)]
    pub not_username: Option<bool>,
    #[serde(default)]
    pub not_email: Option<bool>,
    #[serde(default)]
    pub history_depth: Option<usize>,
    #[serde(default)]
    pub max_age_days: Option<u32>,
    #[serde(default)]
    pub breach_check: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmTokenYaml {
    #[serde(default)]
    pub access_token_ttl: Option<String>,
    #[serde(default)]
    pub refresh_token_ttl: Option<String>,
    #[serde(default)]
    pub password_reset_token_ttl: Option<String>,
    #[serde(default)]
    pub magic_link_ttl: Option<String>,
    #[serde(default)]
    pub set_password_token_ttl: Option<String>,
    #[serde(default)]
    pub allow_unsafe_ttl: bool,
    #[serde(default)]
    pub device_code_ttl: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitYaml {
    #[serde(default)]
    pub max_failed_logins: Option<u32>,
    #[serde(default)]
    pub lockout_duration: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributeTypeYaml {
    #[default]
    String,
    Number,
    Boolean,
    Enum,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributeDefinitionYaml {
    pub key: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default, rename = "type")]
    pub type_: AttributeTypeYaml,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub ask_user: bool,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub enum_values: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributeDefinitionsYaml {
    #[serde(default)]
    pub users: Vec<AttributeDefinitionYaml>,
    #[serde(default)]
    pub organizations: Vec<AttributeDefinitionYaml>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationYamlConfig {
    pub name: String,
    #[serde(default)]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    pub token_exchange_clients: Option<Vec<String>>,
    #[serde(default)]
    pub confidential: Option<bool>,
    #[serde(default)]
    pub client_secret: Option<crate::core::FormSecret>,
    #[serde(default)]
    pub require_consent: Option<bool>,
    #[serde(default)]
    pub client_logo_url: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub trust_level: Option<ClientTrustLevel>,
    #[serde(default)]
    pub declared_scopes: Option<Vec<String>>,
    #[serde(default)]
    pub consent_spans_orgs: Option<bool>,
    #[serde(default)]
    pub dpop_bound_access_tokens: Option<bool>,
    #[serde(default)]
    pub access_token_authorization: Option<AccessTokenAuthorization>,
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    #[serde(default)]
    pub id_token_signed_response_alg: Option<String>,
    #[serde(default)]
    pub require_pkce: Option<bool>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub mfa_required: Option<bool>,
    #[serde(default)]
    pub cors_origins: Option<Vec<String>>,
}

impl ApplicationYamlConfig {
    pub fn jwks_json(&self) -> Option<String> {
        match self.jwks.as_ref()? {
            serde_json::Value::Null => None,
            serde_json::Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionYamlConfig {
    pub name: String,
    pub display_name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleYamlConfig {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub scope_kind: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeBundleYamlConfig {
    pub name: String,
    pub display_name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedResourceYamlConfig {
    pub resource_uri: String,
    pub display_name: String,
    #[serde(default)]
    pub scopes: Vec<ScopeBundleYamlConfig>,
    #[serde(default)]
    pub introspection_client: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimMappingYaml {
    pub claim: String,
    #[serde(deserialize_with = "claim_source")]
    pub source: ClaimSource,
    #[serde(default)]
    pub include_in_access_token: Option<bool>,
    #[serde(default)]
    pub include_in_id_token: Option<bool>,
    #[serde(default)]
    pub include_in_userinfo: Option<bool>,
    #[serde(default)]
    pub first_party_only: Option<bool>,
    #[serde(default)]
    pub required_scopes: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_clients: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
enum ClaimSourceYaml {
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

fn claim_source<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ClaimSource, D::Error> {
    Ok(match ClaimSourceYaml::deserialize(deserializer)? {
        ClaimSourceYaml::RolesFromAssignments {} => ClaimSource::RolesFromAssignments,
        ClaimSourceYaml::GroupsFromMemberships {} => ClaimSource::GroupsFromMemberships,
        ClaimSourceYaml::EffectivePermissions {} => ClaimSource::EffectivePermissions,
        ClaimSourceYaml::OrgContext {} => ClaimSource::OrgContext,
        ClaimSourceYaml::CanonicalUserField { field } => ClaimSource::CanonicalUserField { field },
        ClaimSourceYaml::UserAttribute { attribute } => ClaimSource::UserAttribute { attribute },
        ClaimSourceYaml::RoleSubset { prefix } => ClaimSource::RoleSubset { prefix },
        ClaimSourceYaml::Constant { value } => ClaimSource::Constant { value },
        ClaimSourceYaml::Omit {} => ClaimSource::Omit,
    })
}

impl ClaimMappingYaml {
    pub fn to_domain(
        &self,
        managed_clients: &std::collections::HashMap<String, crate::core::ClientId>,
    ) -> Result<ClaimMapping, String> {
        let allowed_clients = match &self.allowed_clients {
            None => None,
            Some(slugs) => Some(
                slugs
                    .iter()
                    .map(|slug| {
                        managed_clients
                            .get(slug)
                            .cloned()
                            .ok_or_else(|| slug.clone())
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        };
        Ok(ClaimMapping {
            claim: self.claim.clone(),
            source: self.source.clone(),
            include_in_access_token: self.include_in_access_token.unwrap_or(true),
            include_in_id_token: self.include_in_id_token.unwrap_or(true),
            include_in_userinfo: self.include_in_userinfo.unwrap_or(false),
            first_party_only: self.first_party_only.unwrap_or_else(|| {
                crate::identity::claims_config::default_first_party_only_for(&self.claim)
            }),
            required_scopes: self.required_scopes.clone(),
            allowed_clients,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimsYamlConfig {
    #[serde(default)]
    pub mappings: Vec<ClaimMappingYaml>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmEmailYaml {
    #[serde(default, deserialize_with = "branding_from_yaml")]
    pub branding: Option<EmailBranding>,
    #[serde(default)]
    pub templates: std::collections::HashMap<String, EmailTemplateBody>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAuditYaml {
    #[serde(default)]
    pub retention_days: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupYamlConfig {
    pub name: String,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

impl GroupYamlConfig {
    pub(crate) fn slug(&self) -> String {
        self.slug.clone().unwrap_or_else(|| {
            let mut slug = self.name.to_lowercase().replace(' ', "-");
            let mut end = slug.len().min(63);
            while !slug.is_char_boundary(end) {
                end -= 1;
            }
            slug.truncate(end);
            slug
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedUserYamlConfig {
    pub email: String,
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default = "SeedUserYamlConfig::default_email_verified")]
    pub email_verified: bool,
    #[serde(default)]
    pub attributes: std::collections::BTreeMap<String, String>,
}

impl SeedUserYamlConfig {
    const fn default_email_verified() -> bool {
        true
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemoConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub password: Option<String>,
}

impl DemoConfig {
    pub const DEFAULT_PASSWORD: &'static str = "DemoPassw0rd!";

    #[must_use]
    pub fn password_or_default(&self) -> &str {
        self.password.as_deref().unwrap_or(Self::DEFAULT_PASSWORD)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedingYamlConfig {
    pub users: u64,
    #[serde(default)]
    pub email_domain: Option<String>,
    #[serde(default)]
    pub display_name_prefix: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSecurityYaml {
    #[serde(default)]
    pub cidr_policy: Option<CidrPolicyYaml>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CidrPolicyYaml {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmQuotaYaml {
    #[serde(default, rename = "max_users")]
    pub users: Option<u64>,
    #[serde(default, rename = "max_orgs")]
    pub orgs: Option<u64>,
    #[serde(default, rename = "max_clients")]
    pub clients: Option<u64>,
    #[serde(default, rename = "max_agents")]
    pub agents: Option<u64>,
    #[serde(default, rename = "max_sessions")]
    pub sessions: Option<u64>,
    #[serde(default, rename = "max_audit_rows")]
    pub audit_rows: Option<u64>,
    #[serde(default, rename = "max_disk_bytes")]
    pub disk_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmYamlConfig {
    #[serde(default)]
    pub session_ttl: Option<String>,
    #[serde(default)]
    pub security: Option<RealmSecurityYaml>,
    #[serde(default)]
    pub quotas: Option<RealmQuotaYaml>,
    #[serde(default)]
    pub session_max_concurrent: Option<u32>,
    #[serde(default)]
    pub session_over_limit_policy: Option<String>,
    #[serde(default)]
    pub session_idle_timeout_secs: Option<u32>,
    #[serde(default)]
    pub session_absolute_timeout_secs: Option<u32>,
    #[serde(default)]
    pub password_memory_cost: Option<u32>,
    #[serde(default)]
    pub password_time_cost: Option<u32>,
    #[serde(default)]
    pub email: Option<RealmEmailYaml>,
    #[serde(default)]
    pub web: Option<RealmWebYaml>,
    #[serde(default)]
    pub audit: Option<RealmAuditYaml>,
    #[serde(default)]
    pub auth: Option<RealmAuthYaml>,
    #[serde(default)]
    pub scim: Option<RealmScimYaml>,
    #[serde(default)]
    pub applications: Option<std::collections::HashMap<String, ApplicationYamlConfig>>,
    #[serde(default)]
    pub federation: Option<FederationYamlConfig>,
    #[serde(default)]
    pub permissions: Option<Vec<PermissionYamlConfig>>,
    #[serde(default)]
    pub roles: Option<Vec<RoleYamlConfig>>,
    #[serde(default)]
    pub scopes: Option<Vec<ScopeBundleYamlConfig>>,
    #[serde(default)]
    pub protected_resources: Option<Vec<ProtectedResourceYamlConfig>>,
    #[serde(default)]
    pub claims: Option<ClaimsYamlConfig>,
    #[serde(default)]
    pub oauth_clients: Option<std::collections::HashMap<String, ApplicationYamlConfig>>,
    #[serde(default)]
    pub groups: Option<Vec<GroupYamlConfig>>,
    #[serde(default)]
    pub attribute_definitions: Option<AttributeDefinitionsYaml>,
    #[serde(default)]
    pub seed_users: Option<Vec<SeedUserYamlConfig>>,
    #[serde(default)]
    pub seeding: Option<SeedingYamlConfig>,
    #[serde(default)]
    pub tool_registry: Option<ToolRegistryYamlConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRegistryYamlConfig {
    #[serde(default)]
    pub groups: std::collections::HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmScimYaml {
    #[serde(default)]
    pub bearer_token: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationYamlConfig {
    #[serde(default)]
    pub link_existing_accounts: Option<LinkModeYaml>,
    #[serde(default)]
    pub providers: std::collections::HashMap<String, FederationProviderYaml>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinkModeYaml {
    Disabled,
    Confirm,
    Auto,
}

impl LinkModeYaml {
    pub fn to_domain(self) -> crate::identity::federation::LinkMode {
        match self {
            Self::Disabled => crate::identity::federation::LinkMode::Disabled,
            Self::Confirm => crate::identity::federation::LinkMode::Confirm,
            Self::Auto => crate::identity::federation::LinkMode::Auto,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationProviderYaml {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<crate::core::FormSecret>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub claim_mappings: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    pub leeway_seconds: Option<u32>,
    #[serde(default)]
    pub allow_new_users: bool,

    #[serde(default)]
    pub apple_team_id: Option<String>,
    #[serde(default)]
    pub apple_key_id: Option<String>,
    #[serde(default)]
    pub apple_private_key_pem: Option<String>,

    #[serde(default)]
    pub entity_id: Option<String>,
    #[serde(default)]
    pub sso_url: Option<String>,
    #[serde(default)]
    pub slo_url: Option<String>,
    #[serde(default)]
    pub idp_certificate_pem: Option<String>,
    #[serde(default)]
    pub portal_sign_in: Option<bool>,
    #[serde(default)]
    pub sign_authn_requests: Option<bool>,
    #[serde(default)]
    pub want_assertions_signed: Option<bool>,
    #[serde(default)]
    pub trust_asserted_email: Option<bool>,
    #[serde(default)]
    pub attribute_map: Option<std::collections::BTreeMap<String, String>>,
}

impl FederationProviderYaml {
    pub fn default_oidc() -> Self {
        Self {
            kind: "oidc".to_string(),
            display_name: None,
            issuer: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            jwks_uri: None,
            client_id: None,
            client_secret: None,
            scopes: None,
            claim_mappings: None,
            leeway_seconds: None,
            allow_new_users: false,
            apple_team_id: None,
            apple_key_id: None,
            apple_private_key_pem: None,
            entity_id: None,
            sso_url: None,
            slo_url: None,
            idp_certificate_pem: None,
            portal_sign_in: None,
            sign_authn_requests: None,
            want_assertions_signed: None,
            trust_asserted_email: None,
            attribute_map: None,
        }
    }
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAuthCapabilities {
    #[serde(default)]
    pub identity: Option<bool>,
    #[serde(default)]
    pub approval: Option<bool>,
    #[serde(default)]
    pub advanced: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentCapabilitySwitches {
    pub identity: bool,
    pub approval: bool,
    pub advanced: bool,
}

impl AgentAuthCapabilities {
    pub fn switches(&self, dev_mode: bool) -> AgentCapabilitySwitches {
        let identity = self.identity.unwrap_or(dev_mode);
        let unnamed = dev_mode && identity;
        AgentCapabilitySwitches {
            identity,
            approval: self.approval.unwrap_or(unnamed),
            advanced: self.advanced.unwrap_or(unnamed),
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentAuthConfig {
    pub capabilities: AgentAuthCapabilities,
    pub requests_per_minute: u64,
}

impl Default for AgentAuthConfig {
    fn default() -> Self {
        Self {
            capabilities: AgentAuthCapabilities::default(),
            requests_per_minute: 1_000,
        }
    }
}
