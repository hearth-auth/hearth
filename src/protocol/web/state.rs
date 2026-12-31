use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use super::device_cookie::DeviceCookies;
use super::{etag_for, etag_for_bytes, secret_reveal, CookieSecret, APP_CSS_FALLBACK};
use crate::audit::{Actor, AuditEngine};
use crate::config::{Config, DeviceCookiesYaml, EnvVarWarning};
use crate::core::RealmId;
use crate::identity::onboarding::OnboardingService;
use crate::identity::{EmailService, IdentityFacade, SessionContext};
use crate::protocol::admin_auth::ExportRateLimiter;
use crate::protocol::audit_log::signing_in;
use crate::rbac::RbacEngine;

pub const DEFAULT_LOGO_URL: &str = "/ui/static/img/hearth-wide-web.svg";

#[derive(Clone)]
pub struct WebState {
    pub identity: IdentityFacade,
    pub rbac: Arc<dyn RbacEngine>,
    pub audit: Arc<dyn AuditEngine>,
    pub clock: Arc<dyn crate::core::Clock>,
    pub onboarding: Arc<OnboardingService>,
    pub email: Option<Arc<EmailService>>,
    pub cookie_secret: CookieSecret,
    pub config_warnings: Vec<EnvVarWarning>,
    pub orphaned_realms: Vec<crate::config::reconcile::OrphanRecord>,
    pub email_is_log_transport: bool,
    pub product_name: String,
    pub logo_url: String,
    pub custom_logo: Option<CustomLogo>,
    pub config: Option<Arc<Config>>,
    pub theme_css: String,
    pub realm_themes: HashMap<String, String>,
    pub realm_product_names: HashMap<String, String>,
    pub realm_logos: HashMap<String, CustomLogo>,
    pub theme_css_etag: String,
    pub realm_theme_etags: HashMap<String, String>,
    pub trusted_proxies: crate::core::TrustedProxies,
    pub reload_notify: Option<Arc<tokio::sync::Notify>>,
    pub config_status: Option<Arc<crate::config::reconcile::ConfigStatus>>,
    pub default_realm_name: Option<String>,
    pub config_path: Option<PathBuf>,
    pub federation_http: Option<Arc<dyn crate::identity::federation::FederationHttpTransport>>,
    pub app_css: Arc<Vec<u8>>,
    pub app_css_etag: String,
    pub tls_enabled: bool,
    pub trust_forwarded_proto: bool,
    pub captcha_provider: Arc<dyn crate::abuse::challenge::CaptchaProvider>,
    pub dev_mode: bool,
    pub agent_identity_enabled: bool,
    pub agent_approval_enabled: bool,
    pub abuse_guards: Arc<crate::abuse::runtime::AbuseGuards>,
    pub device_approval_guard: Arc<crate::abuse::device_approval::DeviceApprovalGuard>,
    pub device_cookies: Arc<DeviceCookies>,
    pub secret_reveals: Arc<secret_reveal::SecretReveals>,
    pub webhook: Option<Arc<dyn crate::webhook::WebhookEngine>>,
    pub export_rate_limiter: Arc<ExportRateLimiter>,
}

#[derive(Clone)]
pub struct CustomLogo {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
}

pub(super) fn resolve_public_origin(issuer: Option<&str>, is_secure: bool, host: &str) -> String {
    if let Some(issuer) = issuer {
        if let Some(after_scheme) = issuer.find("://").map(|i| i + 3) {
            let authority_end = issuer[after_scheme..]
                .find('/')
                .map_or(issuer.len(), |i| i + after_scheme);
            return issuer[..authority_end].to_string();
        }
        return issuer.to_string();
    }
    format!("{}://{}", if is_secure { "https" } else { "http" }, host)
}

impl WebState {
    #[must_use]
    pub(crate) fn identity_for(&self, client: &SessionContext) -> IdentityFacade {
        self.identity.acting_as(signing_in(
            Actor::Anonymous,
            client.limit_address.as_deref(),
        ))
    }

    pub(crate) fn operators<'a>(
        &'a self,
        identity: &'a IdentityFacade,
        realm_id: &'a crate::core::RealmId,
        admin: &'a super::auth::UiSession,
    ) -> crate::protocol::operator_turn::Operators<'a> {
        crate::protocol::operator_turn::Operators {
            identity,
            rbac: self.rbac.as_ref(),
            realm_id,
            actor: Some(&admin.user_id),
            audit: None,
        }
    }

    #[must_use]
    pub fn identity_as(&self, admin: &super::auth::UiSession) -> IdentityFacade {
        self.identity.acting_as(admin.as_admin())
    }

    #[must_use]
    pub fn allowed_return_to_origins(&self) -> &[String] {
        self.config
            .as_ref()
            .map_or(&[], |c| c.security.allowed_return_to_origins.as_slice())
    }

    #[must_use]
    pub fn new(
        identity: impl Into<IdentityFacade>,
        rbac: Arc<dyn RbacEngine>,
        audit: Arc<dyn AuditEngine>,
        onboarding: Arc<OnboardingService>,
        cookie_secret: CookieSecret,
        email: Option<Arc<EmailService>>,
        clock: Arc<dyn crate::core::Clock>,
    ) -> Self {
        Self {
            identity: identity.into(),
            rbac,
            audit,
            clock,
            onboarding,
            email,
            cookie_secret,
            config_warnings: Vec::new(),
            orphaned_realms: Vec::new(),
            email_is_log_transport: false,
            product_name: "Hearth".to_string(),
            logo_url: DEFAULT_LOGO_URL.to_string(),
            custom_logo: None,
            config: None,
            theme_css: String::new(),
            realm_themes: HashMap::new(),
            realm_product_names: HashMap::new(),
            realm_logos: HashMap::new(),
            theme_css_etag: etag_for(""),
            realm_theme_etags: HashMap::new(),
            trusted_proxies: crate::core::TrustedProxies::default(),
            reload_notify: None,
            config_status: None,
            default_realm_name: None,
            config_path: None,
            federation_http: None,
            app_css: Arc::new(APP_CSS_FALLBACK.to_vec()),
            app_css_etag: etag_for_bytes(APP_CSS_FALLBACK),
            tls_enabled: false,
            trust_forwarded_proto: false,
            captcha_provider: Arc::new(crate::abuse::challenge::NoopCaptchaProvider),
            dev_mode: false,
            agent_identity_enabled: false,
            agent_approval_enabled: false,
            abuse_guards: Arc::new(crate::abuse::runtime::AbuseGuards::disabled()),
            device_approval_guard: Arc::new(
                crate::abuse::device_approval::DeviceApprovalGuard::new(),
            ),
            device_cookies: Arc::new(DeviceCookies::new(DeviceCookiesYaml::default())),
            secret_reveals: Arc::new(secret_reveal::SecretReveals::default()),
            webhook: None,
            export_rate_limiter: Arc::new(ExportRateLimiter::new()),
        }
    }

    #[must_use]
    pub fn with_export_rate_limiter(mut self, limiter: Arc<ExportRateLimiter>) -> Self {
        self.export_rate_limiter = limiter;
        self
    }

    #[must_use]
    pub fn with_device_approval_guard(
        mut self,
        guard: Arc<crate::abuse::device_approval::DeviceApprovalGuard>,
    ) -> Self {
        self.device_approval_guard = guard;
        self
    }

    #[must_use]
    pub fn with_device_cookies(mut self, config: &DeviceCookiesYaml) -> Self {
        self.device_cookies = Arc::new(DeviceCookies::new(config.clone()));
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
    pub fn with_app_css(mut self, bytes: Vec<u8>) -> Self {
        self.app_css_etag = etag_for_bytes(&bytes);
        self.app_css = Arc::new(bytes);
        self
    }

    #[must_use]
    pub(super) fn provider_http(
        &self,
    ) -> Arc<dyn crate::identity::federation::FederationHttpTransport> {
        self.federation_http.clone().unwrap_or_else(|| {
            Arc::new(crate::identity::federation::UreqFederationTransport::to_providers())
        })
    }

    #[must_use]
    pub(super) fn public_http(
        &self,
    ) -> Arc<dyn crate::identity::federation::FederationHttpTransport> {
        self.federation_http.clone().unwrap_or_else(|| {
            Arc::new(crate::identity::federation::UreqFederationTransport::to_public_hosts())
        })
    }

    #[must_use]
    pub fn with_federation_http(
        mut self,
        transport: Arc<dyn crate::identity::federation::FederationHttpTransport>,
    ) -> Self {
        self.federation_http = Some(transport);
        self
    }

    #[must_use]
    pub fn with_config_warnings(mut self, warnings: Vec<EnvVarWarning>) -> Self {
        self.config_warnings = warnings;
        self
    }

    #[must_use]
    pub fn with_orphaned_realms(
        mut self,
        records: Vec<crate::config::reconcile::OrphanRecord>,
    ) -> Self {
        self.orphaned_realms = records;
        self
    }

    #[must_use]
    pub fn with_email_log_transport(mut self, val: bool) -> Self {
        self.email_is_log_transport = val;
        self
    }

    #[must_use]
    pub fn with_product_name(mut self, name: String) -> Self {
        self.product_name = name;
        self
    }

    #[must_use]
    pub fn with_logo_url(mut self, url: String) -> Self {
        self.logo_url = url;
        self
    }

    #[must_use]
    pub fn with_config(mut self, config: Arc<Config>) -> Self {
        self.config = Some(config);
        self
    }

    #[must_use]
    pub fn with_custom_logo(mut self, bytes: Vec<u8>, content_type: &'static str) -> Self {
        self.custom_logo = Some(CustomLogo {
            bytes,
            content_type,
        });
        self
    }

    #[must_use]
    pub fn with_trusted_proxies(mut self, proxies: crate::core::TrustedProxies) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    pub fn inline_theme_css(&self) -> Option<String> {
        None
    }

    #[must_use]
    pub fn with_theme_css(mut self, css: String) -> Self {
        self.theme_css_etag = etag_for(&css);
        self.theme_css = css;
        self
    }

    #[must_use]
    pub fn with_realm_themes(mut self, map: HashMap<String, String>) -> Self {
        self.realm_theme_etags = map.iter().map(|(k, v)| (k.clone(), etag_for(v))).collect();
        self.realm_themes = map;
        self
    }

    #[must_use]
    pub fn with_realm_product_names(mut self, map: HashMap<String, String>) -> Self {
        self.realm_product_names = map;
        self
    }

    #[must_use]
    pub fn with_realm_logos(mut self, map: HashMap<String, CustomLogo>) -> Self {
        self.realm_logos = map;
        self
    }

    #[must_use]
    pub fn with_reload_notify(mut self, notify: Arc<tokio::sync::Notify>) -> Self {
        self.reload_notify = Some(notify);
        self
    }

    #[must_use]
    pub fn with_config_status(
        mut self,
        status: Arc<crate::config::reconcile::ConfigStatus>,
    ) -> Self {
        self.config_status = Some(status);
        self
    }

    #[must_use]
    pub fn with_config_path(mut self, path: PathBuf) -> Self {
        self.config_path = Some(path);
        self
    }

    #[must_use]
    pub fn with_default_realm(mut self, name: Option<String>) -> Self {
        self.default_realm_name = name;
        self
    }

    #[must_use]
    pub fn with_tls_enabled(mut self, enabled: bool) -> Self {
        self.tls_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_trust_forwarded_proto(mut self, trust: bool) -> Self {
        self.trust_forwarded_proto = trust;
        self
    }

    #[must_use]
    pub fn with_captcha_provider(
        mut self,
        provider: Arc<dyn crate::abuse::challenge::CaptchaProvider>,
    ) -> Self {
        self.captcha_provider = provider;
        self
    }

    #[must_use]
    pub fn with_abuse_guards(mut self, guards: Arc<crate::abuse::runtime::AbuseGuards>) -> Self {
        self.abuse_guards = guards;
        self
    }

    #[must_use]
    pub fn with_dev_mode(mut self, val: bool) -> Self {
        self.dev_mode = val;
        self
    }

    #[must_use]
    pub fn with_webhook(mut self, webhook: Arc<dyn crate::webhook::WebhookEngine>) -> Self {
        self.webhook = Some(webhook);
        self
    }

    #[must_use]
    pub fn is_secure_request(&self, headers: &axum::http::HeaderMap) -> bool {
        if self.tls_enabled {
            return true;
        }
        if self.trust_forwarded_proto {
            return super::security::forwarded_proto_is_https(headers);
        }
        false
    }

    #[must_use]
    pub fn public_origin_str(&self, headers: &axum::http::HeaderMap) -> String {
        let issuer = self.config.as_ref().and_then(|c| c.oidc.issuer.as_deref());
        let is_secure = self.is_secure_request(headers);
        let host = headers
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("localhost");
        resolve_public_origin(issuer, is_secure, host)
    }

    #[must_use]
    pub fn realm_theme_url_for(&self, realm_id: &RealmId) -> Option<String> {
        let id = realm_id.as_uuid().to_string();
        self.realm_themes
            .contains_key(&id)
            .then(|| format!("/ui/static/realm-theme/{id}"))
    }

    #[must_use]
    pub fn product_name_for(&self, realm_id: &RealmId) -> String {
        let id = realm_id.as_uuid().to_string();
        self.realm_product_names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| self.product_name.clone())
    }

    #[must_use]
    pub fn public_base_url(&self) -> String {
        self.config.as_ref().map_or_else(
            || "http://localhost".to_string(),
            |config| config.public_base_url(),
        )
    }

    #[must_use]
    pub fn federation_callback_url(&self, realm_name: &str) -> String {
        format!(
            "{}/ui/realms/{realm_name}/federation/callback",
            self.public_base_url()
        )
    }

    pub fn set_current_realm(&self, realm_id: RealmId) {
        let _ = REALM_OF_THE_PAGE.try_with(|current| current.replace(Some(realm_id)));
    }

    #[must_use]
    pub fn current_realm(&self) -> Option<RealmId> {
        REALM_OF_THE_PAGE
            .try_with(|current| current.borrow().clone())
            .ok()
            .flatten()
    }

    #[must_use]
    pub fn realm_theme_url(&self) -> Option<String> {
        self.realm_theme_url_for(&self.current_realm()?)
    }
}

tokio::task_local! {
    static REALM_OF_THE_PAGE: RefCell<Option<RealmId>>;
}

pub(super) async fn with_realm_of_the_page(
    axum::extract::State(state): axum::extract::State<Arc<WebState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let signed_in = super::auth::session_in_cookie(request.headers(), &state.cookie_secret);
    let realm = RefCell::new(signed_in.map(|(_, realm_id)| realm_id));
    REALM_OF_THE_PAGE.scope(realm, next.run(request)).await
}
