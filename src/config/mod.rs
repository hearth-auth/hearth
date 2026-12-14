mod abuse;
mod custom_css;
pub mod diff;
mod env;
pub mod error;
pub mod reconcile;
pub mod removed;
mod security_keys;
mod types;
pub mod validate;

pub use crate::cluster::{ClusterConfig, PeerConfig};
pub use crate::identity::email::transport::{
    EmailConfig, EmailTransport, MailgunConfig, MailgunRegion, MailtrapConfig, PostmarkConfig,
    SendgridConfig, SmtpConfig, SmtpEncryption,
};
pub use crate::identity::migration::MigrateConflictPolicy;
pub use crate::telemetry::{ObservabilityConfig, OtlpConfig, OtlpProtocol};
pub use abuse::{build_abuse_guards, build_device_approval_guard};
pub use custom_css::{load_custom_css, CustomCssError, MAX_CUSTOM_CSS_BYTES};
pub use diff::{compute_diff, ConfigDiff, ConfigSnapshot};
pub use env::{EnvVarWarning, EnvVarWarningKind};
pub use error::ConfigError;

#[must_use]
pub fn security_key_liveness_issues(yaml: &str) -> Vec<types::ValidationIssue> {
    security_keys::liveness_issues(yaml)
}

pub fn registered_security_key_paths() -> impl Iterator<Item = &'static str> {
    security_keys::registered_paths()
}
pub use types::parse_duration_to_micros;
pub use types::BackupSecurityYaml;
pub use types::{
    AccountRateLimitYaml, ApplicationYamlConfig, AuthConfig, BrandingConfig, CaptchaProviderKind,
    CaptchaYaml, ClaimMappingYaml, ClaimsYamlConfig, CompactionSection, DemoConfig,
    FederationProviderYaml, FederationYamlConfig, GlobalRateLimitYaml, GroupYamlConfig,
    IpRateLimitYaml, LinkModeYaml, MetricsConfig, OidcYamlConfig, OnboardingConfig,
    OperationalConfig, OrgConfigYaml, OrganizationYamlConfig, PasswordPolicyYaml,
    PasswordSecurityYaml, PepperYaml, PermissionYamlConfig, ProtectedResourceYamlConfig,
    RateLimitYaml, RealmAuthYaml, RealmEmailYaml, RealmMigrateYaml, RealmScimYaml,
    RealmSecurityYaml, RealmTokenYaml, RealmWebYaml, RealmYamlConfig, RoleYamlConfig,
    ScopeBundleYamlConfig, SecurityYaml, SeedUserYamlConfig, SeedingYamlConfig, ServerConfig,
    StorageSection, TlsMinVersionYaml, TokenYamlConfig, TurnstileYaml, UserCreateAdmissionConfig,
};
pub use types::{
    AdaptiveBackoffYaml, CidrPolicyYaml, CrossRealmAggCapYaml, DistributedAttackDetectorYaml,
    OutboundVolumeShieldYaml,
};
pub use types::{AgentAuthCapabilities, AgentAuthConfig};
pub use types::{Config, ValidationIssue};
pub use validate::{check_mfa_methods, cluster_join_existing_warning, deferred_server_warnings};
