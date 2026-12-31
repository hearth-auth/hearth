use std::collections::BTreeSet;

use crate::identity::credentials::CredentialConfig;
use crate::identity::oidc::OidcConfig;
use crate::identity::tokens::TokenConfig;
use crate::identity::types::UserStatus;

#[derive(Clone, Debug, Default)]
pub struct TokenIssuanceContext {
    pub client_id: Option<crate::core::ClientId>,
    pub granted_scopes: BTreeSet<String>,
    pub oid: Option<String>,
    pub resource: Option<crate::core::Uri>,
    pub dpop_jkt: Option<String>,
    pub amr: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub max_failed_attempts: u32,
    pub lockout_duration_micros: i64,
    pub ip_max_attempts: u32,
    pub ip_window_micros: i64,
    pub registrations_per_hour: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_failed_attempts: 5,
            lockout_duration_micros: 5 * 60 * 1_000_000,
            ip_max_attempts: 10,
            ip_window_micros: 60 * 1_000_000,
            registrations_per_hour: 10,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub ttl_micros: i64,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            ttl_micros: 24 * 60 * 60 * 1_000_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct IdentityConfig {
    pub default_status: UserStatus,
    pub credential: CredentialConfig,
    pub session: SessionConfig,
    pub token: TokenConfig,
    pub oidc: OidcConfig,
    pub rate_limit: RateLimitConfig,
    pub cleanup: crate::identity::cleanup::CleanupConfig,
    pub cascade_chunk_size: usize,
    pub cascade_background_threshold: usize,
    pub reserved_slugs: Vec<String>,
    pub cluster_node_id: Option<u64>,
    pub slug_cooldown_secs: u64,
    pub key_encryption_key: Option<crate::identity::key_encryption::StorageKek>,
    pub leave_clear_records: bool,
    pub max_act_chain_depth: u8,
    pub agents_enabled: bool,
    pub agent_requests_per_minute: u64,
    pub backchannel_logout: crate::identity::backchannel_logout::BackchannelLogoutDispatcher,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            default_status: UserStatus::Active,
            credential: CredentialConfig::default(),
            session: SessionConfig::default(),
            token: TokenConfig::default(),
            oidc: OidcConfig::default(),
            rate_limit: RateLimitConfig::default(),
            cleanup: crate::identity::cleanup::CleanupConfig::default(),
            cascade_chunk_size: 200,
            cascade_background_threshold: 1_000,
            reserved_slugs: Vec::new(),
            cluster_node_id: None,
            slug_cooldown_secs: 30 * 86_400,
            key_encryption_key: None,
            leave_clear_records: false,
            max_act_chain_depth: 3,
            agents_enabled: true,
            agent_requests_per_minute: 1_000,
            backchannel_logout:
                crate::identity::backchannel_logout::BackchannelLogoutDispatcher::default(),
        }
    }
}
