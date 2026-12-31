use std::sync::Arc;

use crate::abuse::shaper::RequestShaper;
use crate::audit::AuditEngine;
use crate::cluster::ClusterEngine;
use crate::core::Clock;
use crate::identity::IdentityFacade;
use crate::protocol::admin_auth::{
    AdminRateLimiter, ExportRateLimiter, JwksRateLimiter, TokenRateLimiter,
};
use crate::rbac::RbacEngine;
use crate::webhook::WebhookEngine;

pub struct AppState {
    pub identity: IdentityFacade,
    pub backup: crate::backup::OnlineBackup,
    pub rbac: Arc<dyn RbacEngine>,
    pub audit: Arc<dyn AuditEngine>,
    pub clock: Arc<dyn Clock>,
    pub webhook: Option<Arc<dyn WebhookEngine>>,
    pub dev_mode: bool,
    pub metrics_enabled: bool,
    pub metrics_bearer_token: Option<String>,
    pub admin_rate_limiter: Arc<AdminRateLimiter>,
    pub token_rate_limiter: Arc<TokenRateLimiter>,
    pub par_rate_limiter: Arc<TokenRateLimiter>,
    pub export_rate_limiter: Arc<ExportRateLimiter>,
    pub backup_verify_key_bytes: Option<[u8; 32]>,
    pub backup_tokens: Arc<crate::backup::BackupTokens>,
    pub backup_marker_dir: Option<std::path::PathBuf>,
    pub trusted_proxies: crate::core::TrustedProxies,
    pub cluster: Option<Arc<ClusterEngine>>,
    pub is_cluster_store: bool,
    pub config_status: Arc<crate::config::reconcile::ConfigStatus>,
    pub dpop: Arc<crate::identity::dpop::DPopProcessor>,
    pub jwks_rate_limiter: Arc<JwksRateLimiter>,
    pub agent_identity_enabled: bool,
    pub agent_approval_enabled: bool,
    pub agent_advanced_enabled: bool,
    pub allowed_hosts: Vec<String>,
    pub request_shaper: Arc<RequestShaper>,

    pub email: Option<Arc<crate::identity::email::EmailService>>,

    pub public_base_url: String,
    pub default_realm: Option<String>,

    pub abuse_guards: Arc<crate::abuse::runtime::AbuseGuards>,
}

impl AppState {
    pub fn new<I>(
        identity: I,
        rbac: Arc<dyn RbacEngine>,
        audit: Arc<dyn AuditEngine>,
        clock: Arc<dyn Clock>,
    ) -> Self
    where
        I: Into<IdentityFacade> + Into<crate::backup::OnlineBackup> + Clone,
    {
        Self {
            backup: identity.clone().into(),
            identity: identity.into(),
            rbac,
            audit,
            clock,
            webhook: None,
            dev_mode: false,
            metrics_enabled: true,
            metrics_bearer_token: None,
            admin_rate_limiter: Arc::new(AdminRateLimiter::new()),
            token_rate_limiter: Arc::new(TokenRateLimiter::new()),
            par_rate_limiter: Arc::new(TokenRateLimiter::new()),
            export_rate_limiter: Arc::new(ExportRateLimiter::new()),
            backup_verify_key_bytes: None,
            backup_tokens: Arc::default(),
            backup_marker_dir: None,
            trusted_proxies: crate::core::TrustedProxies::default(),
            cluster: None,
            is_cluster_store: false,
            config_status: Arc::default(),
            dpop: Arc::new(crate::identity::dpop::DPopProcessor::new([0u8; 32])),
            jwks_rate_limiter: Arc::new(JwksRateLimiter::new()),
            agent_identity_enabled: false,
            agent_approval_enabled: false,
            agent_advanced_enabled: false,
            allowed_hosts: Vec::new(),
            request_shaper: Arc::new(RequestShaper::new()),
            email: None,
            public_base_url: "http://localhost:8420".to_string(),
            default_realm: None,
            abuse_guards: Arc::new(crate::abuse::runtime::AbuseGuards::disabled()),
        }
    }

    pub fn new_dev<I>(
        identity: I,
        rbac: Arc<dyn RbacEngine>,
        audit: Arc<dyn AuditEngine>,
        clock: Arc<dyn Clock>,
    ) -> Self
    where
        I: Into<IdentityFacade> + Into<crate::backup::OnlineBackup> + Clone,
    {
        Self {
            backup: identity.clone().into(),
            identity: identity.into(),
            rbac,
            audit,
            clock,
            webhook: None,
            dev_mode: true,
            metrics_enabled: true,
            metrics_bearer_token: None,
            admin_rate_limiter: Arc::new(AdminRateLimiter::new()),
            token_rate_limiter: Arc::new(TokenRateLimiter::new()),
            par_rate_limiter: Arc::new(TokenRateLimiter::new()),
            export_rate_limiter: Arc::new(ExportRateLimiter::new()),
            backup_verify_key_bytes: None,
            backup_tokens: Arc::default(),
            backup_marker_dir: None,
            trusted_proxies: crate::core::TrustedProxies::default(),
            cluster: None,
            is_cluster_store: false,
            config_status: Arc::default(),
            dpop: Arc::new(crate::identity::dpop::DPopProcessor::new([0u8; 32])),
            jwks_rate_limiter: Arc::new(JwksRateLimiter::with_rps_limit(u32::MAX)),
            agent_identity_enabled: false,
            agent_approval_enabled: false,
            agent_advanced_enabled: false,
            allowed_hosts: Vec::new(),
            request_shaper: Arc::new(RequestShaper::new()),
            email: None,
            public_base_url: "http://localhost:8420".to_string(),
            default_realm: None,
            abuse_guards: Arc::new(crate::abuse::runtime::AbuseGuards::disabled()),
        }
    }

    #[must_use]
    pub fn with_abuse_guards(mut self, guards: Arc<crate::abuse::runtime::AbuseGuards>) -> Self {
        self.abuse_guards = guards;
        self
    }

    #[must_use]
    pub fn with_agent_identity(mut self, enabled: bool) -> Self {
        self.agent_identity_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_agent_approval(mut self, enabled: bool) -> Self {
        self.agent_approval_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_agent_advanced(mut self, enabled: bool) -> Self {
        self.agent_advanced_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_trusted_proxies(mut self, proxies: crate::core::TrustedProxies) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    #[must_use]
    pub fn with_webhook(mut self, webhook: Arc<dyn WebhookEngine>) -> Self {
        self.webhook = Some(webhook);
        self
    }

    #[must_use]
    pub fn with_backup_verify_key(mut self, key_bytes: Option<[u8; 32]>) -> Self {
        self.backup_verify_key_bytes = key_bytes;
        self
    }

    #[must_use]
    pub fn with_backup_tokens(mut self, tokens: Arc<crate::backup::BackupTokens>) -> Self {
        self.backup_tokens = tokens;
        self
    }

    #[must_use]
    pub fn with_backup_marker_dir(mut self, data_dir: Option<std::path::PathBuf>) -> Self {
        self.backup_marker_dir = data_dir;
        self
    }

    #[must_use]
    pub fn with_metrics_enabled(mut self, enabled: bool) -> Self {
        self.metrics_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_metrics_bearer_token(mut self, token: Option<String>) -> Self {
        self.metrics_bearer_token = token;
        self
    }

    #[must_use]
    pub fn with_cluster_store(mut self, is_cluster_store: bool) -> Self {
        self.is_cluster_store = is_cluster_store;
        self
    }

    #[must_use]
    pub fn with_cluster(mut self, engine: Arc<ClusterEngine>) -> Self {
        engine.set_membership_auditor(Arc::new(
            crate::protocol::cluster_admin::ClusterMemberAudit::new(Arc::clone(&self.audit)),
        ));
        self.cluster = Some(engine);
        self
    }

    #[must_use]
    pub fn with_config_status(
        mut self,
        status: Arc<crate::config::reconcile::ConfigStatus>,
    ) -> Self {
        self.config_status = status;
        self
    }

    #[must_use]
    pub fn with_dpop_nonce_secret(mut self, secret: [u8; 32]) -> Self {
        self.dpop = Arc::new(crate::identity::dpop::DPopProcessor::new(secret));
        self
    }

    #[must_use]
    pub fn with_jwks_rate_limiter(mut self, limiter: Arc<JwksRateLimiter>) -> Self {
        self.jwks_rate_limiter = limiter;
        self
    }

    #[must_use]
    pub fn with_allowed_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = hosts;
        self
    }

    #[must_use]
    pub fn with_request_shaper(mut self, shaper: Arc<RequestShaper>) -> Self {
        self.request_shaper = shaper;
        self
    }

    #[must_use]
    pub fn with_email(mut self, email: Option<Arc<crate::identity::email::EmailService>>) -> Self {
        self.email = email;
        self
    }

    #[must_use]
    pub fn with_default_realm(mut self, name: Option<String>) -> Self {
        self.default_realm = name;
        self
    }

    #[must_use]
    pub fn with_public_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.public_base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    #[must_use]
    pub fn with_rate_limits(
        mut self,
        admin_per_minute: Option<u32>,
        token_per_minute: Option<u32>,
        export_per_hour: Option<u32>,
    ) -> Self {
        if let Some(limit) = admin_per_minute {
            self.admin_rate_limiter = Arc::new(AdminRateLimiter::with_limit(limit));
        }
        if let Some(limit) = token_per_minute {
            self.token_rate_limiter = Arc::new(TokenRateLimiter::with_limit(limit));
            self.par_rate_limiter = Arc::new(TokenRateLimiter::with_limit(limit));
        }
        if let Some(limit) = export_per_hour {
            self.export_rate_limiter = Arc::new(ExportRateLimiter::with_limit(limit));
        }
        self
    }

    #[must_use]
    pub fn with_rate_limiters_disabled(mut self, disabled: bool) -> Self {
        if disabled {
            self.admin_rate_limiter = Arc::new(AdminRateLimiter::disabled());
            self.token_rate_limiter = Arc::new(TokenRateLimiter::disabled());
            self.par_rate_limiter = Arc::new(TokenRateLimiter::disabled());
            self.export_rate_limiter = Arc::new(ExportRateLimiter::disabled());
        }
        self
    }
}
