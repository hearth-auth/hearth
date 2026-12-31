use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;

use crate::identity::{IdentityError, Realm};
use crate::protocol::client_info::{build_session_context, PeerAddr};

use super::super::auth::sanitize_return_to;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::dashboard::append_cookie;
use super::passkey_login::guard_ip_of;
use super::realm_resolution::{resolve_for_source, PreAuthRealm, RealmSource};
use super::register::registration_enabled;

#[derive(Clone)]
pub(in crate::protocol::web) struct FederationButton {
    pub(super) begin_url: String,
    pub(super) display_name: String,
}

#[derive(Template)]
#[template(path = "ui/login.html")]
pub(super) struct LoginTemplate {
    error: Option<String>,
    return_to: Option<String>,
    pub(super) email: String,
    form_action: String,
    forgot_url: String,
    register_url: String,
    show_register: bool,
    password: bool,
    magic_link: bool,
    passkey: bool,
    magic_link_url: String,
    passkey_begin_url: String,
    passkey_complete_url: String,
    locale: String,
    heading_text: &'static str,
    email_label: &'static str,
    password_label: &'static str,
    submit_label: &'static str,
    or_continue_with_label: &'static str,
    or_label: &'static str,
    sign_in_with_label: &'static str,
    forgot_password_label: &'static str,
    magic_link_label: &'static str,
    no_method_label: &'static str,
    create_account_label: &'static str,
    passkey_sign_in_label: &'static str,
    passkey_authenticating_label: &'static str,
    passkey_unavailable_error: &'static str,
    passkey_cancelled_error: &'static str,
    passkey_failed_error: &'static str,
    pub(super) show_totp: bool,
    pub(super) passkey_instead: bool,
    totp_action: String,
    recovery_code_url: String,
    pub(super) new_magic_link_url: Option<String>,
    reload_url: Option<String>,
    federation_buttons: Vec<FederationButton>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    pub(super) csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    captcha_widget_html: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub return_to: Option<String>,
    pub locale: Option<String>,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub login_hint: Option<String>,
}

fn sign_in_error_text(code: &str) -> Option<String> {
    let text = match code {
        "federation_denied" => "The sign-in was cancelled, or your provider refused it.",
        "federation_failed" => "The sign-in with your provider did not finish. Try again.",
        "federation_no_user_id" => {
            "Your provider did not send the user ID that this service needs. Ask an administrator."
        }
        "federation_not_fresh" => {
            "Your provider did not confirm a new sign-in. Sign out at the provider and try again, \
             or sign in another way."
        }
        "federation_cannot_confirm" => {
            "The app asks for a new sign-in, and this provider cannot confirm a new sign-in. Sign \
             in another way."
        }
        "federation_not_allowed" => {
            "This service does not allow sign-in with a provider. Use another way to sign in."
        }
        "federation_account_blocked" => {
            "You cannot sign in with this account. Ask an administrator."
        }
        "fed_link_failed" => "The accounts were not linked. Sign in and try again.",
        "fed_already_linked" => {
            "One of these accounts is already linked to another one. Unlink it on your account \
             page first, or ask an administrator."
        }
        _ => return None,
    };
    Some(text.to_string())
}

pub async fn login_form(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    login_form_impl(state, headers, query, RealmSource::Path(None), peer_addr).await
}

pub async fn login_form_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    login_form_impl(
        state,
        headers,
        query,
        RealmSource::Path(Some(realm_name)),
        peer_addr,
    )
    .await
}

pub async fn admin_login_form(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    login_form_impl(state, headers, query, RealmSource::Admin, peer_addr).await
}

fn login_hint_of_the_request(return_to: &str) -> Option<String> {
    let (_, query) = return_to.split_once('?')?;
    form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "login_hint")
        .map(|(_, hint)| hint.into_owned())
}

async fn login_form_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    query: LoginQuery,
    source: RealmSource,
    peer_addr: SocketAddr,
) -> Response {
    let return_to = query.return_to.as_deref().and_then(sanitize_return_to);
    let locale = resolve_login_locale(
        query.locale.as_deref(),
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let (realm, action_prefix) = match resolve_for_source(&state, source, false).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    let hint = query
        .login_hint
        .or_else(|| login_hint_of_the_request(return_to.as_deref()?));
    let page =
        LoginRenderCtx::new(&state, &headers, &realm, action_prefix, return_to, locale).await;
    let mut tmpl = page.page(query.error.as_deref().and_then(sign_in_error_text));
    if let Some(hint) = hint.as_deref().map(str::trim) {
        if hint.len() <= MAX_LOGIN_HINT {
            tmpl.email = hint.to_string();
        }
    }
    tmpl.flash = match query.notice.as_deref() {
        Some("unlinked") => Some(Flash::success(
            "The account is unlinked. You are signed out on all devices. Sign in again.",
        )),
        Some("password_changed") => Some(Flash::success(
            "Password changed. You are signed out on all devices. Sign in with the new password.",
        )),
        Some("totp_removed") => Some(Flash::success(
            "The authenticator app is removed. You are signed out on all devices. Sign in again.",
        )),
        Some("email_link") => Some(Flash::success(
            "Sign in to the account that asked for the new address. The link works only there. \
             If you did not ask for it, close this page.",
        )),
        Some("email_changed") => Some(Flash::success(
            "Your email address is changed. You are signed out on all devices. Sign in with the new address.",
        )),
        _ => tmpl.flash,
    };

    let token = super::auth::PageToken::of(&state, &headers);
    tmpl.csrf = Some(token.value.clone());

    let provider = state.abuse_guards.captcha_provider().filter(|_| {
        let session_ctx = build_session_context(&headers, peer_addr, &state.trusted_proxies);
        state
            .abuse_guards
            .challenge_pending(guard_ip_of(&session_ctx))
    });
    if let Some(provider) = provider {
        tmpl.captcha_widget_html = provider.widget_html().to_string();
    }

    let mut resp = render(&tmpl);
    if let Some(provider) = provider {
        super::security::allow_captcha_origins(&mut resp, provider.csp_origins());
    }
    token.keep(resp)
}

const MAX_LOGIN_HINT: usize = 254;

pub(in crate::protocol::web) async fn federation_buttons_for(
    state: &WebState,
    realm_id: &crate::core::RealmId,
    action_prefix: &str,
    return_to: Option<&str>,
) -> Vec<FederationButton> {
    if !super::super::federation::providers_allowed(state, realm_id).await {
        return Vec::new();
    }
    let idps = match state.identity.list_idps(realm_id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "list_idps for login page failed");
            return Vec::new();
        }
    };
    idps.into_iter()
        .map(|cfg| {
            let mut query = form_urlencoded::Serializer::new(String::new());
            query.append_pair("idp", &cfg.name);
            if let Some(return_to) = return_to {
                query.append_pair("return_to", return_to);
            }
            FederationButton {
                begin_url: format!("{action_prefix}/federation/begin?{}", query.finish()),
                display_name: cfg.display_name,
            }
        })
        .collect()
}

pub(super) fn with_return_to(page: &str, return_to: Option<&str>) -> String {
    match return_to {
        Some(to) => format!(
            "{page}?return_to={}",
            form_urlencoded::byte_serialize(to.as_bytes()).collect::<String>()
        ),
        None => page.to_string(),
    }
}

pub(super) struct LoginRenderCtx {
    csrf: Option<String>,
    pub(super) action_prefix: String,
    pub(super) return_to: Option<String>,
    show_register: bool,
    locale: &'static str,
    product_name: String,
    logo_url: String,
    realm_theme: Option<String>,
    inline_theme_css: Option<String>,
    password: bool,
    pub(super) magic_link: bool,
    passkey: bool,
    federation_buttons: Vec<FederationButton>,
}

impl LoginRenderCtx {
    pub(super) async fn new(
        state: &WebState,
        headers: &HeaderMap,
        realm: &Realm,
        action_prefix: String,
        return_to: Option<String>,
        locale: &'static str,
    ) -> Self {
        let allows = |method| realm.config().allows_auth_method(method);
        let system = crate::identity::keys::is_system_realm(realm.id());
        Self {
            csrf: super::auth::csrf_cookie_value_from_headers(headers).map(str::to_string),
            federation_buttons: federation_buttons_for(
                state,
                realm.id(),
                &action_prefix,
                return_to.as_deref(),
            )
            .await,
            action_prefix,
            return_to,
            show_register: registration_enabled(realm),
            locale,
            product_name: state.product_name_for(realm.id()),
            logo_url: state.logo_url.clone(),
            realm_theme: state.realm_theme_url_for(realm.id()),
            inline_theme_css: state.inline_theme_css(),
            password: allows("password") || system,
            magic_link: allows("magic_link") && !system,
            passkey: allows("passkey") || system,
        }
    }

    pub(super) fn page(&self, error: Option<String>) -> LoginTemplate {
        let text = login_locale_text(self.locale);
        let prefix = &self.action_prefix;
        let mut register_url = with_locale_query(&format!("{prefix}/register"), self.locale);
        if let Some(return_to) = &self.return_to {
            let joint = if register_url.contains('?') { '&' } else { '?' };
            let kept: String = form_urlencoded::byte_serialize(return_to.as_bytes()).collect();
            register_url = format!("{register_url}{joint}return_to={kept}");
        }
        LoginTemplate {
            error,
            return_to: self.return_to.clone(),
            email: String::new(),
            form_action: format!("{prefix}/login"),
            forgot_url: with_locale_query(&format!("{prefix}/forgot-password"), self.locale),
            register_url,
            show_register: self.show_register,
            password: self.password,
            magic_link: self.magic_link,
            passkey: self.passkey,
            magic_link_url: format!("{prefix}/login/magic-link"),
            passkey_begin_url: format!("{prefix}/login/passkey-begin"),
            passkey_complete_url: format!("{prefix}/login/passkey-complete"),
            locale: self.locale.to_string(),
            heading_text: text.heading_text,
            email_label: text.email_label,
            password_label: text.password_label,
            submit_label: text.submit_label,
            or_continue_with_label: text.or_continue_with_label,
            or_label: text.or_label,
            sign_in_with_label: text.sign_in_with_label,
            forgot_password_label: text.forgot_password_label,
            magic_link_label: text.magic_link_label,
            no_method_label: text.no_method_label,
            create_account_label: text.create_account_label,
            passkey_sign_in_label: text.passkey_sign_in_label,
            passkey_authenticating_label: text.passkey_authenticating_label,
            passkey_unavailable_error: text.passkey_unavailable_error,
            passkey_cancelled_error: text.passkey_cancelled_error,
            passkey_failed_error: text.passkey_failed_error,
            show_totp: false,
            passkey_instead: false,
            totp_action: "/ui/mfa-challenge".to_string(),
            recovery_code_url: "/ui/mfa-recovery".to_string(),
            new_magic_link_url: None,
            reload_url: None,
            federation_buttons: self.federation_buttons.clone(),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: self.csrf.clone(),
            narrow: true,
            product_name: self.product_name.clone(),
            logo_url: self.logo_url.clone(),
            realm_theme_url: self.realm_theme.clone(),
            inline_theme_css: self.inline_theme_css.clone(),
            captcha_widget_html: String::new(),
        }
    }

    pub(super) fn login_url(&self) -> String {
        with_return_to(
            &format!("{}/login", self.action_prefix),
            self.return_to.as_deref(),
        )
    }

    pub(super) fn error_page(
        &self,
        message: &str,
        status: StatusCode,
        email: Option<&str>,
    ) -> Response {
        let mut tmpl = self.page(Some(message.to_string()));
        if let Some(email) = email {
            tmpl.email = email.to_string();
        }
        render_status(&tmpl, status)
    }

    pub(super) fn session_refused(&self, error: &IdentityError, email: &str) -> Response {
        match super::handlers_common::limit_reached(error) {
            Some(message) => self.error_page(message, StatusCode::TOO_MANY_REQUESTS, Some(email)),
            None => self.generic_error(email),
        }
    }

    pub(super) fn generic_error(&self, submitted_email: &str) -> Response {
        self.error_page(
            "Sign-in failed. Check your credentials and try again.",
            StatusCode::UNAUTHORIZED,
            Some(submitted_email),
        )
    }

    pub(super) fn challenge_page(
        &self,
        submitted_email: &str,
        guards: &crate::abuse::runtime::AbuseGuards,
    ) -> Response {
        let Some(provider) = guards.captcha_provider() else {
            return self.generic_error(submitted_email);
        };
        let mut tmpl = self.page(Some(
            "Complete the check below, then sign in again.".to_string(),
        ));
        tmpl.email = submitted_email.to_string();
        tmpl.captcha_widget_html = provider.widget_html().to_string();
        let mut resp = render_status(&tmpl, StatusCode::UNAUTHORIZED);
        super::security::allow_captcha_origins(&mut resp, provider.csp_origins());
        resp
    }

    pub(super) fn csrf_error(&self, submitted_email: &str, secure: bool) -> Response {
        let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        let mut tmpl = self.page(Some(
            "Your session has expired. Please reload the page and try again.".to_string(),
        ));
        tmpl.email = submitted_email.to_string();
        tmpl.csrf = Some(csrf_value);
        tmpl.reload_url = Some(self.login_url());
        let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
        append_cookie(&mut resp, &csrf_cookie);
        resp
    }
}

const DEFAULT_LOGIN_LOCALE: &str = "en";

#[derive(Clone, Copy)]
struct LoginLocaleText {
    heading_text: &'static str,
    email_label: &'static str,
    password_label: &'static str,
    submit_label: &'static str,
    or_continue_with_label: &'static str,
    or_label: &'static str,
    sign_in_with_label: &'static str,
    forgot_password_label: &'static str,
    magic_link_label: &'static str,
    no_method_label: &'static str,
    create_account_label: &'static str,
    passkey_sign_in_label: &'static str,
    passkey_authenticating_label: &'static str,
    passkey_unavailable_error: &'static str,
    passkey_cancelled_error: &'static str,
    passkey_failed_error: &'static str,
}

const LOGIN_LOCALE_EN: LoginLocaleText = LoginLocaleText {
    heading_text: "Sign in to your account",
    email_label: "Email",
    password_label: "Password",
    submit_label: "Sign in",
    or_continue_with_label: "or continue with",
    or_label: "or",
    sign_in_with_label: "Sign in with",
    forgot_password_label: "Forgot password?",
    magic_link_label: "Email me a sign-in link",
    no_method_label: "You cannot sign in here yet. Ask an administrator.",
    create_account_label: "Create account",
    passkey_sign_in_label: "Sign in with passkey",
    passkey_authenticating_label: "Authenticating…",
    passkey_unavailable_error: "Passkey authentication is not available.",
    passkey_cancelled_error: "Authentication was cancelled.",
    passkey_failed_error: "Passkey authentication failed.",
};

const LOGIN_LOCALE_ES: LoginLocaleText = LoginLocaleText {
    heading_text: "Inicia sesión en tu cuenta",
    email_label: "Correo electrónico",
    password_label: "Contraseña",
    submit_label: "Iniciar sesión",
    or_continue_with_label: "o continúa con",
    or_label: "o",
    sign_in_with_label: "Iniciar sesión con",
    forgot_password_label: "¿Olvidaste tu contraseña?",
    magic_link_label: "Envíame un enlace para iniciar sesión",
    no_method_label: "Todavía no puedes iniciar sesión aquí. Consulta a un administrador.",
    create_account_label: "Crear cuenta",
    passkey_sign_in_label: "Iniciar sesión con passkey",
    passkey_authenticating_label: "Autenticando…",
    passkey_unavailable_error: "La autenticación con passkey no está disponible.",
    passkey_cancelled_error: "La autenticación fue cancelada.",
    passkey_failed_error: "La autenticación con passkey falló.",
};

fn login_locale_text(locale: &str) -> LoginLocaleText {
    if locale == "es" {
        LOGIN_LOCALE_ES
    } else {
        LOGIN_LOCALE_EN
    }
}

pub(super) fn resolve_login_locale(
    requested: Option<&str>,
    accept_language: Option<&str>,
) -> &'static str {
    if let Some(locale) = requested.and_then(normalize_login_locale) {
        return locale;
    }

    if let Some(header) = accept_language {
        for candidate in header.split(',') {
            if let Some(locale) = normalize_login_locale(candidate) {
                return locale;
            }
        }
    }

    DEFAULT_LOGIN_LOCALE
}

fn normalize_login_locale(input: &str) -> Option<&'static str> {
    let raw = input.trim().split(';').next()?.trim();
    if raw.is_empty() {
        return None;
    }

    let normalized = raw.to_ascii_lowercase().replace('_', "-");
    if normalized == "es" || normalized.starts_with("es-") {
        return Some("es");
    }
    if normalized == "en" || normalized.starts_with("en-") {
        return Some("en");
    }

    None
}

fn with_locale_query(path: &str, locale: &str) -> String {
    if locale == DEFAULT_LOGIN_LOCALE {
        return path.to_string();
    }
    let encoded = form_urlencoded::byte_serialize(locale.as_bytes()).collect::<String>();
    format!("{path}?locale={encoded}")
}
