use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

pub use crate::core::CidrPolicy;
use crate::core::{RealmId, Timestamp};
use crate::identity::claims_config::ClaimProfile;
use crate::identity::email::stored_templates::LocalizedEmailTemplate;
use crate::identity::email::EmailBranding;
use crate::identity::federation::LinkMode;
use crate::identity::magic_link::{MAGIC_LINK_EXPIRY_MICROS, PASSWORD_RESET_EXPIRY_MICROS};
use crate::identity::validation;
use crate::rbac::{Group, PermissionDefinition, ProtectedResource, Role, ScopeBundle};

use super::realm_restore::{UnfinishedRestore, IMPORT_MARK};
use super::user::RequiredAction;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RealmStatus {
    Active,
    Suspended,
    Archived,
    DeletingInProgress,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", content = "value")]
pub enum RegistrationPolicy {
    #[default]
    Disabled,
    Open,
    DomainRestricted(Vec<String>),
    InviteOnly,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DcrPolicy {
    #[default]
    Disabled,
    Open,
    Authenticated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyPrompt {
    EveryLogin,
    Interval { days: u32 },
    Off,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    pub min_length: Option<usize>,
    pub require_uppercase: Option<bool>,
    pub require_number: Option<bool>,
    pub require_special: Option<bool>,
    pub not_username: Option<bool>,
    pub not_email: Option<bool>,
    pub history_depth: Option<usize>,
    pub max_age_days: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributeType {
    #[default]
    String,
    Number,
    Boolean,
    Enum,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeDefinition {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub type_: AttributeType,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ask_user: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
}

impl AttributeDefinition {
    pub fn has_value_in(&self, attributes: &BTreeMap<String, String>) -> bool {
        attributes
            .get(&self.key)
            .is_some_and(|value| !validation::is_blank(value))
    }

    pub fn required_of_an_administrator(&self) -> bool {
        self.required && !self.ask_user
    }

    pub fn check_answer(&self, typed: &str) -> Result<String, String> {
        let value = typed.trim().to_string();
        let problem = if validation::is_blank(&value) {
            "enter a value"
        } else if value.chars().any(char::is_control) {
            "remove the line breaks and control characters"
        } else {
            let answer = BTreeMap::from([(self.key.clone(), value.clone())]);
            match validation::validate_attributes(&answer, Some(std::slice::from_ref(self))) {
                Ok(()) => return Ok(value),
                Err(_) => match self.type_ {
                    AttributeType::Number => "enter a number",
                    AttributeType::Boolean | AttributeType::Enum => "choose one of the values",
                    AttributeType::String => "this value cannot be stored; try a shorter one",
                },
            }
        };
        Err(format!("{}: {problem}", self.display_label()))
    }

    pub fn display_label(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.key)
    }

    pub fn is_boolean(&self) -> bool {
        matches!(self.type_, AttributeType::Boolean)
    }

    pub fn is_enum(&self) -> bool {
        matches!(self.type_, AttributeType::Enum)
    }

    pub fn is_number(&self) -> bool {
        matches!(self.type_, AttributeType::Number)
    }

    pub fn find_value<'a>(&self, attrs: &'a [(String, String)]) -> &'a str {
        attrs
            .iter()
            .find(|(k, _)| k == &self.key)
            .map_or("", |(_, v)| v.as_str())
    }

    pub fn description_str(&self) -> Option<&str> {
        self.description.as_deref()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeDefinitions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<AttributeDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub organizations: Vec<AttributeDefinition>,
}

impl AttributeDefinitions {
    pub fn to_ask<'a>(
        &'a self,
        held: &'a BTreeMap<String, String>,
    ) -> impl Iterator<Item = &'a AttributeDefinition> + 'a {
        self.users
            .iter()
            .filter(|def| def.required && def.ask_user && !def.has_value_in(held))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RealmConfig {
    pub session_ttl_micros: Option<i64>,
    pub password_memory_cost: Option<u32>,
    pub password_time_cost: Option<u32>,
    pub email_branding: Option<EmailBranding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_color: Option<String>,
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub email_templates: std::collections::HashMap<String, LocalizedEmailTemplate>,
    pub web_theme_css: Option<String>,
    pub web_theme_name: Option<String>,
    #[serde(default)]
    pub mfa_required: crate::identity::MfaSetting,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_required_roles: Option<Vec<String>>,
    pub mfa_methods: Option<Vec<String>>,
    pub email_otp_expiry_seconds: Option<u64>,
    pub email_otp_max_attempts: Option<u32>,
    pub allowed_auth_methods: Option<Vec<String>>,
    pub password_policy: Option<PasswordPolicy>,
    pub access_token_ttl_micros: Option<i64>,
    pub refresh_token_ttl_micros: Option<i64>,
    pub password_reset_token_ttl_micros: Option<i64>,
    pub max_failed_logins: Option<u32>,
    pub lockout_duration_micros: Option<i64>,
    pub passkey_requires_mfa: Option<bool>,
    pub webauthn_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_prompt: Option<PasskeyPrompt>,
    pub webauthn_resident_key: Option<String>,
    pub webauthn_user_verification: Option<String>,
    pub registration_policy: Option<RegistrationPolicy>,
    pub dcr_policy: Option<DcrPolicy>,
    #[serde(default)]
    pub client_id_metadata_documents: bool,
    pub federation_link_mode: Option<LinkMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<PermissionDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<Role>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<ScopeBundle>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_resources: Vec<ProtectedResource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Group>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_profile: Option<ClaimProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scim_bearer_token_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute_definitions: Option<AttributeDefinitions>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_required_actions: Vec<RequiredAction>,
    #[serde(default)]
    pub breach_check: BreachCheckConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_sessions: Option<u32>,
    #[serde(default)]
    pub session_over_limit_policy: SessionLimitPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absolute_timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr_policy: Option<CidrPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quotas: Option<RealmQuotaConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub magic_link_ttl_micros: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_password_token_ttl_micros: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_code_ttl_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_attestation: Option<WebAuthnAttestationPolicy>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub tool_groups: HashMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_retention_days: Option<u32>,
}

fn lifetime(configured_micros: Option<i64>, default_micros: i64) -> std::time::Duration {
    let micros = configured_micros.unwrap_or(default_micros);
    std::time::Duration::from_micros(u64::try_from(micros).unwrap_or(0))
}

impl RealmConfig {
    pub(crate) fn email_code_ttl_secs(&self) -> u64 {
        self.email_otp_expiry_seconds
            .unwrap_or(crate::identity::otp::OTP_EXPIRY_SECS)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WebAuthnAttestationPolicy {
    pub allow_none: bool,
    pub aaguid_allowlist: Vec<String>,
    pub require_prf: bool,
    pub require_large_blob: bool,
}

impl Default for WebAuthnAttestationPolicy {
    fn default() -> Self {
        Self {
            allow_none: true,
            aaguid_allowlist: Vec::new(),
            require_prf: false,
            require_large_blob: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLimitPolicy {
    #[default]
    RejectNew,
    EvictOldest,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RealmQuotaConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_users: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_orgs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clients: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_agents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_audit_rows: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_bytes: Option<u64>,
}

mod secret_string_serde {
    use secrecy::{ExposeSecret, SecretString};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(secret: &SecretString, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(secret.expose_secret())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<SecretString, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::Deserialize;
        let val = String::deserialize(deserializer)?;
        Ok(SecretString::new(val))
    }
}

fn is_empty_secret(s: &SecretString) -> bool {
    s.expose_secret().is_empty()
}

fn default_secret_string() -> SecretString {
    SecretString::new(String::new())
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BreachCheckConfig {
    pub enabled: bool,
    pub timeout_ms: u64,
    #[serde(
        default = "default_secret_string",
        skip_serializing_if = "is_empty_secret",
        serialize_with = "secret_string_serde::serialize",
        deserialize_with = "secret_string_serde::deserialize"
    )]
    pub hibp_api_key: SecretString,
}

impl fmt::Debug for BreachCheckConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BreachCheckConfig")
            .field("enabled", &self.enabled)
            .field("timeout_ms", &self.timeout_ms)
            .field("hibp_api_key", &"[REDACTED]")
            .finish()
    }
}

impl PartialEq for BreachCheckConfig {
    fn eq(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.timeout_ms == other.timeout_ms
            && self.hibp_api_key.expose_secret() == other.hibp_api_key.expose_secret()
    }
}

impl Default for BreachCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_ms: 3000,
            hibp_api_key: SecretString::new(String::new()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Realm {
    id: RealmId,
    name: String,
    status: RealmStatus,
    config: RealmConfig,
    created_at: Timestamp,
    updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unfinished_restore: Option<UnfinishedRestore>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restored_from: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    suspended_before_archive: bool,
}

impl Realm {
    pub(crate) fn new(
        id: RealmId,
        name: String,
        status: RealmStatus,
        config: RealmConfig,
        created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Self {
        Self {
            id,
            name,
            status,
            config,
            created_at,
            updated_at,
            unfinished_restore: None,
            restored_from: None,
            suspended_before_archive: false,
        }
    }

    pub(crate) fn begin_restore(&mut self, restore: UnfinishedRestore) {
        self.unfinished_restore = Some(restore);
        self.restored_from = None;
        self.status = RealmStatus::Suspended;
        self.suspended_before_archive = false;
    }

    pub(crate) fn finish_restore(&mut self) {
        if let Some(restore) = self.unfinished_restore.take() {
            if self.status == RealmStatus::Suspended {
                self.status = restore.status;
            }
            self.keep_suspension_of(&restore);
            self.restored_from = restore.archive;
        }
    }

    fn keep_suspension_of(&mut self, restore: &UnfinishedRestore) {
        self.suspended_before_archive =
            self.status == RealmStatus::Archived && restore.was_suspended();
    }

    pub(crate) fn unfinished_restore_mut(&mut self) -> Option<&mut UnfinishedRestore> {
        self.unfinished_restore.as_mut()
    }

    pub fn unfinished_restore(&self) -> Option<&UnfinishedRestore> {
        self.unfinished_restore.as_ref()
    }

    pub(crate) fn is_unfinished_import(&self) -> bool {
        let unfinished = self.unfinished_restore.as_ref();
        unfinished.and_then(|import| import.archive.as_deref()) == Some(IMPORT_MARK)
    }

    pub fn restored_from(&self) -> Option<&str> {
        self.restored_from.as_deref()
    }

    #[must_use]
    pub fn without_restore_state(mut self) -> Self {
        if let Some(restore) = self.unfinished_restore.take() {
            self.keep_suspension_of(&restore);
        }
        self.restored_from = None;
        self
    }

    pub fn id(&self) -> &RealmId {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn status(&self) -> RealmStatus {
        self.status
    }

    pub fn config(&self) -> &RealmConfig {
        &self.config
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    pub(crate) fn set_name(&mut self, name: String) {
        self.name = name;
    }

    pub(crate) fn suspended_before_archive(&self) -> bool {
        self.suspended_before_archive
    }

    pub(crate) fn set_status(&mut self, status: RealmStatus) {
        let restore = self.unfinished_restore.as_ref();
        let closed_before_archive = self.suspended_before_archive
            || (self.status == RealmStatus::Archived
                && restore.is_some_and(UnfinishedRestore::was_suspended));
        let status = match status {
            RealmStatus::Active if closed_before_archive => RealmStatus::Suspended,
            status => status,
        };
        if status == RealmStatus::Suspended && self.is_unfinished_import() {
            if let Some(import) = self.unfinished_restore.as_mut() {
                import.status = status;
            }
        } else if matches!(status, RealmStatus::Active | RealmStatus::Suspended) {
            self.unfinished_restore = None;
        }
        self.suspended_before_archive = match status {
            RealmStatus::Active | RealmStatus::Suspended => false,
            RealmStatus::Archived | RealmStatus::DeletingInProgress => {
                self.suspended_before_archive
                    || (self.status == RealmStatus::Suspended && self.unfinished_restore.is_none())
            }
        };
        self.status = status;
    }

    pub(crate) fn set_config(&mut self, config: RealmConfig) {
        self.config = config;
    }

    pub(crate) fn set_created_at(&mut self, ts: Timestamp) {
        self.created_at = ts;
    }

    pub(crate) fn set_updated_at(&mut self, ts: Timestamp) {
        self.updated_at = ts;
    }
}

#[derive(Clone, Debug)]
pub struct CreateRealmRequest {
    pub name: String,
    pub config: Option<RealmConfig>,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateRealmRequest {
    pub name: Option<String>,
    pub status: Option<RealmStatus>,
    pub only_from_status: Option<RealmStatus>,
    pub config: Option<RealmConfig>,
}

impl RealmConfig {
    #[must_use]
    pub fn password_reset_lifetime(&self) -> std::time::Duration {
        lifetime(
            self.password_reset_token_ttl_micros,
            PASSWORD_RESET_EXPIRY_MICROS,
        )
    }

    #[must_use]
    pub fn magic_link_lifetime(&self) -> std::time::Duration {
        lifetime(self.magic_link_ttl_micros, MAGIC_LINK_EXPIRY_MICROS)
    }

    #[must_use]
    pub fn requires_a_user_attribute(&self) -> bool {
        self.attribute_definitions
            .iter()
            .flat_map(|definitions| &definitions.users)
            .any(AttributeDefinition::required_of_an_administrator)
    }

    #[must_use]
    pub fn allows_auth_method(&self, method: &str) -> bool {
        self.allowed_auth_methods
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|m| m == method))
    }

    #[must_use]
    pub fn first_sign_in_is_by_mail(&self) -> bool {
        !self.allows_auth_method("password")
            && (self.allows_auth_method("magic_link") || self.allows_auth_method("passkey"))
    }

    #[must_use]
    pub fn asks_everyone_for_email_codes(&self) -> bool {
        self.mfa_methods
            .as_ref()
            .is_some_and(|methods| methods.iter().any(|m| m == "email_otp"))
    }

    #[must_use]
    pub fn asks_everyone_for_a_passkey(&self) -> bool {
        self.first_sign_in_is_by_mail() && !self.allows_auth_method("magic_link")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SamlKeyStep {
    Publish,
    Switch,
    Now,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_realm_stored_with_the_old_approval_webhook_still_reads() {
        let stored = serde_json::to_string(&RealmConfig::default()).unwrap();
        let old = stored.replacen(
            '{',
            r#"{"approval_webhook":{"url":"https://a.example.com","timeout_ms":5000},"#,
            1,
        );
        let read: RealmConfig = serde_json::from_str(&old).unwrap();
        assert_eq!(read, RealmConfig::default());
    }

    #[test]
    fn breach_check_config_debug_redacts_the_api_key() {
        let cfg = BreachCheckConfig {
            hibp_api_key: SecretString::new("hibp-key-value".to_string()),
            ..BreachCheckConfig::default()
        };
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("hibp-key-value"), "got: {debug}");
        assert!(debug.contains("[REDACTED]"), "got: {debug}");
    }

    #[test]
    fn breach_check_config_round_trips_the_api_key_and_omits_an_empty_one() {
        let with_key = BreachCheckConfig {
            hibp_api_key: SecretString::new("hibp-key-value".to_string()),
            ..BreachCheckConfig::default()
        };
        let json = serde_json::to_string(&with_key).expect("serialize");
        let back: BreachCheckConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, with_key);

        let json = serde_json::to_string(&BreachCheckConfig::default()).expect("serialize");
        assert!(!json.contains("hibp_api_key"), "got: {json}");
        let back: BreachCheckConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, BreachCheckConfig::default());
    }

    fn attribute(key: &str, type_: AttributeType) -> AttributeDefinition {
        AttributeDefinition {
            key: key.to_string(),
            label: None,
            type_,
            required: false,
            ask_user: false,
            description: None,
            enum_values: Vec::new(),
        }
    }

    #[test]
    fn attribute_definition_template_helpers() {
        let mut def = attribute("tier", AttributeType::Enum);
        assert_eq!(
            def.display_label(),
            "tier",
            "no label falls back to the key"
        );
        assert_eq!(def.description_str(), None);
        def.label = Some("Tier".to_string());
        def.description = Some("Billing tier".to_string());
        assert_eq!(def.display_label(), "Tier");
        assert_eq!(def.description_str(), Some("Billing tier"));

        assert!(def.is_enum() && !def.is_boolean() && !def.is_number());
        assert!(attribute("vip", AttributeType::Boolean).is_boolean());
        assert!(attribute("seats", AttributeType::Number).is_number());
        let text = attribute("note", AttributeType::String);
        assert!(!text.is_enum() && !text.is_boolean() && !text.is_number());

        let attrs = vec![
            ("other".to_string(), "x".to_string()),
            ("tier".to_string(), "gold".to_string()),
            ("tier".to_string(), "silver".to_string()),
        ];
        assert_eq!(def.find_value(&attrs), "gold", "the first match wins");
        assert_eq!(text.find_value(&attrs), "", "a missing key gives \"\"");
    }
}
