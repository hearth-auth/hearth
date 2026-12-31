use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::abuse::runtime::PreAuthVerdict;
use crate::audit::Actor;
use crate::core::{FormSecret, Timestamp};
use crate::identity::{
    admin_gate, gate, CleartextPassword, IdentityError, KdfClass, KdfGateError, SessionContext,
};
use crate::identity::{Realm, User};
use crate::protocol::audit_log::signing_in;
use crate::protocol::client_info::{build_session_context, PeerAddr};

use super::super::auth::{issue_auth_cookies, issue_mfa_pending_cookie, sanitize_return_to};
use super::super::device_cookie::TrustedAttempt;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::dashboard::append_cookie;
use super::passkey_login::guard_ip_of;
use super::realm_resolution::{resolve_for_source, PreAuthRealm, RealmSource};
use super::register::registration_enabled;

pub(in crate::protocol::web) struct FederationButton {
    pub(super) begin_url: String,
    pub(super) display_name: String,
}

#[derive(Template)]
#[template(path = "ui/login.html")]
pub(super) struct LoginTemplate {
    error: Option<String>,
    return_to: Option<String>,
    email: String,
    form_action: String,
    forgot_url: String,
    register_url: String,
    show_register: bool,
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
    create_account_label: &'static str,
    passkey_sign_in_label: &'static str,
    passkey_authenticating_label: &'static str,
    passkey_unavailable_error: &'static str,
    passkey_cancelled_error: &'static str,
    passkey_failed_error: &'static str,
    show_totp: bool,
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
    pub(super) realm_theme_url: Option<String>,
    pub(super) inline_theme_css: Option<String>,
    captcha_widget_html: String,
}

impl LoginTemplate {
    pub(super) fn new(
        error: Option<String>,
        return_to: Option<String>,
        action_prefix: &str,
        show_register: bool,
        locale: &str,
        product_name: String,
        logo_url: String,
    ) -> Self {
        let text = login_locale_text(locale);
        let mut register_url = with_locale_query(&format!("{action_prefix}/register"), locale);
        if let Some(return_to) = &return_to {
            let joint = if register_url.contains('?') { '&' } else { '?' };
            let kept: String = form_urlencoded::byte_serialize(return_to.as_bytes()).collect();
            register_url = format!("{register_url}{joint}return_to={kept}");
        }
        Self {
            error,
            return_to,
            email: String::new(),
            form_action: format!("{action_prefix}/login"),
            forgot_url: with_locale_query(&format!("{action_prefix}/forgot-password"), locale),
            register_url,
            show_register,
            passkey_begin_url: format!("{action_prefix}/login/passkey-begin"),
            passkey_complete_url: format!("{action_prefix}/login/passkey-complete"),
            locale: locale.to_string(),
            heading_text: text.heading_text,
            email_label: text.email_label,
            password_label: text.password_label,
            submit_label: text.submit_label,
            or_continue_with_label: text.or_continue_with_label,
            or_label: text.or_label,
            sign_in_with_label: text.sign_in_with_label,
            forgot_password_label: text.forgot_password_label,
            create_account_label: text.create_account_label,
            passkey_sign_in_label: text.passkey_sign_in_label,
            passkey_authenticating_label: text.passkey_authenticating_label,
            passkey_unavailable_error: text.passkey_unavailable_error,
            passkey_cancelled_error: text.passkey_cancelled_error,
            passkey_failed_error: text.passkey_failed_error,
            show_totp: false,
            totp_action: "/ui/mfa-challenge".to_string(),
            recovery_code_url: "/ui/mfa-recovery".to_string(),
            new_magic_link_url: None,
            reload_url: None,
            federation_buttons: Vec::new(),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
            captcha_widget_html: String::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub return_to: Option<String>,
    pub locale: Option<String>,
    pub error: Option<String>,
    pub notice: Option<String>,
}

fn sign_in_error_text(code: &str) -> Option<String> {
    let text = match code {
        "federation_denied" => "The sign-in was cancelled, or your provider refused it.",
        "federation_failed" => "The sign-in with your provider did not finish. Try again.",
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
    let product_name = state.product_name_for(realm.id());
    let show_register = registration_enabled(&realm);
    let federation_buttons =
        federation_buttons_for(&state, realm.id(), &action_prefix, return_to.as_deref()).await;
    let mut tmpl = LoginTemplate::new(
        query.error.as_deref().and_then(sign_in_error_text),
        return_to,
        &action_prefix,
        show_register,
        locale,
        product_name,
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    tmpl.federation_buttons = federation_buttons;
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

    let secure = state.is_secure_request(&headers);
    let (csrf_value, fresh_cookie) =
        if let Some(existing) = super::auth::csrf_cookie_value_from_headers(&headers) {
            (existing.to_string(), None)
        } else {
            let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
            (val, Some(cookie))
        };
    tmpl.csrf = Some(csrf_value);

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
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    resp
}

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

#[derive(Deserialize)]
pub struct LoginForm {
    pub email: String,
    pub password: FormSecret,
    #[serde(default)]
    pub return_to: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub captcha_token: String,
}

impl std::fmt::Debug for LoginForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginForm")
            .field("email", &self.email)
            .field("password", &"<redacted>")
            .field("return_to", &self.return_to)
            .field("locale", &self.locale)
            .field("csrf", &"<redacted>")
            .field("captcha_token", &"<redacted>")
            .finish()
    }
}

pub(crate) fn kdf_shed_html_response(
    state: &super::WebState,
    retry_after: std::time::Duration,
    retry_url: Option<String>,
) -> Response {
    let secs = retry_after.as_secs().max(1);
    let tmpl = super::handlers_common::KdfShedTemplate {
        retry_after_secs: secs,
        retry_url,
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        flash: None,
        csrf: None,
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    let mut resp = super::templates::render_status(&tmpl, StatusCode::SERVICE_UNAVAILABLE);
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    resp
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

pub async fn login_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    login_submit_gated(state, headers, form, RealmSource::Path(None), peer_addr).await
}

pub async fn login_submit_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    login_submit_gated(
        state,
        headers,
        form,
        RealmSource::Path(Some(realm_name)),
        peer_addr,
    )
    .await
}

pub async fn admin_login_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    login_submit_gated(state, headers, form, RealmSource::Admin, peer_addr).await
}

struct LoginRenderCtx {
    csrf: Option<String>,
    action_prefix: String,
    return_to: Option<String>,
    show_register: bool,
    locale: &'static str,
    product_name: String,
    logo_url: String,
    realm_theme: Option<String>,
    inline_theme_css: Option<String>,
}

impl LoginRenderCtx {
    fn login_url(&self) -> String {
        with_return_to(
            &format!("{}/login", self.action_prefix),
            self.return_to.as_deref(),
        )
    }

    fn error_page(&self, message: &str, status: StatusCode, email: Option<&str>) -> Response {
        let mut tmpl = LoginTemplate::new(
            Some(message.to_string()),
            self.return_to.clone(),
            &self.action_prefix,
            self.show_register,
            self.locale,
            self.product_name.clone(),
            self.logo_url.clone(),
        );
        if let Some(email) = email {
            tmpl.email = email.to_string();
        }
        tmpl.csrf.clone_from(&self.csrf);
        tmpl.realm_theme_url.clone_from(&self.realm_theme);
        tmpl.inline_theme_css.clone_from(&self.inline_theme_css);
        render_status(&tmpl, status)
    }

    fn generic_error(&self, submitted_email: &str) -> Response {
        self.error_page(
            "Sign-in failed. Check your credentials and try again.",
            StatusCode::UNAUTHORIZED,
            Some(submitted_email),
        )
    }

    fn challenge_page(
        &self,
        submitted_email: &str,
        guards: &crate::abuse::runtime::AbuseGuards,
        headers: &HeaderMap,
    ) -> Response {
        let Some(provider) = guards.captcha_provider() else {
            return self.generic_error(submitted_email);
        };
        let mut tmpl = LoginTemplate::new(
            Some("Complete the check below, then sign in again.".to_string()),
            self.return_to.clone(),
            &self.action_prefix,
            self.show_register,
            self.locale,
            self.product_name.clone(),
            self.logo_url.clone(),
        );
        tmpl.email = submitted_email.to_string();
        tmpl.csrf = super::auth::csrf_cookie_value_from_headers(headers).map(str::to_string);
        tmpl.captcha_widget_html = provider.widget_html().to_string();
        tmpl.realm_theme_url.clone_from(&self.realm_theme);
        tmpl.inline_theme_css.clone_from(&self.inline_theme_css);
        let mut resp = render_status(&tmpl, StatusCode::UNAUTHORIZED);
        super::security::allow_captcha_origins(&mut resp, provider.csp_origins());
        resp
    }

    fn csrf_error(&self, submitted_email: &str, secure: bool) -> Response {
        let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        let mut tmpl = LoginTemplate::new(
            Some("Your session has expired. Please reload the page and try again.".to_string()),
            self.return_to.clone(),
            &self.action_prefix,
            self.show_register,
            self.locale,
            self.product_name.clone(),
            self.logo_url.clone(),
        );
        tmpl.email = submitted_email.to_string();
        tmpl.csrf = Some(csrf_value);
        tmpl.reload_url = Some(self.login_url());
        tmpl.realm_theme_url.clone_from(&self.realm_theme);
        tmpl.inline_theme_css.clone_from(&self.inline_theme_css);
        let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
        append_cookie(&mut resp, &csrf_cookie);
        resp
    }
}

async fn send_new_verification_link(
    state: &Arc<WebState>,
    realm: &Realm,
    user: &User,
    action_prefix: &str,
) {
    match state
        .identity
        .request_verification_link(realm.id(), user.id(), false)
        .await
    {
        Ok(Some(token)) => super::register::send_verification_email_off_path(
            state,
            realm,
            user.email().to_string(),
            &token,
            &format!("{action_prefix}/verify-email"),
        ),
        Ok(None) | Err(IdentityError::RateLimited) => {}
        Err(e) => tracing::warn!(error = %e, "login: no verification mail sent"),
    }
}

struct PreparedLogin {
    realm: Realm,
    render_ctx: LoginRenderCtx,
    session_ctx: SessionContext,
    client_ip: String,
    email: String,
    is_admin: bool,
    guard_ip: Option<std::net::IpAddr>,
    captcha_pending: bool,
    trusted: Option<TrustedAttempt>,
}

const REFUSED_SIGN_IN_STEP: std::time::Duration = std::time::Duration::from_millis(500);

async fn login_submit_gated(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: LoginForm,
    source: RealmSource,
    peer_addr: SocketAddr,
) -> Response {
    let started = tokio::time::Instant::now();
    let mut prepared = match login_prepare(&state, &headers, &form, source, peer_addr).await {
        Ok(prepared) => prepared,
        Err(response) => return response,
    };
    if prepared.captcha_pending {
        prepared.trusted = None;
        let solved = crate::protocol::abuse_challenge::verify_captcha(
            &state.abuse_guards,
            prepared.guard_ip,
            &form.captcha_token,
        )
        .await;
        if !solved {
            return prepared.render_ctx.challenge_page(
                &prepared.email,
                &state.abuse_guards,
                &headers,
            );
        }
        prepared.trusted = trusted_attempt(&state, &headers, &prepared.realm, &prepared.email);
    }

    let is_admin = prepared.is_admin;
    let class = if prepared.trusted.is_some() {
        KdfClass::Trusted
    } else {
        KdfClass::Untrusted
    };
    let retry_url = prepared.render_ctx.login_url();
    let shed_state = state.clone();
    let finish = Box::pin(login_finish(state, headers, form, prepared));
    let gated = if is_admin {
        admin_gate().admitted(finish).await
    } else {
        gate().admitted_to_sign_in(class, finish).await
    };
    match gated {
        Ok(response) => {
            if response.status() == StatusCode::UNAUTHORIZED {
                wait_for_the_next_step(started).await;
            }
            response
        }
        Err(KdfGateError::Overloaded { retry_after }) => {
            kdf_shed_html_response(&shed_state, retry_after, Some(retry_url))
        }
        Err(KdfGateError::Join(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn wait_for_the_next_step(started: tokio::time::Instant) {
    let mut answer_at = started + REFUSED_SIGN_IN_STEP;
    while answer_at < tokio::time::Instant::now() {
        answer_at += REFUSED_SIGN_IN_STEP;
    }
    tokio::time::sleep_until(answer_at).await;
}

async fn login_prepare(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    form: &LoginForm,
    source: RealmSource,
    peer_addr: SocketAddr,
) -> Result<PreparedLogin, Response> {
    let is_admin = matches!(source, RealmSource::Admin);
    let email = form.email.trim().to_string();
    let return_to = form.return_to.as_deref().and_then(sanitize_return_to);
    let locale = resolve_login_locale(
        form.locale.as_deref(),
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let session_ctx = super::required_action::client_context(state, headers, peer_addr);

    let (realm, action_prefix) = match resolve_for_source(state, source, true).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return Err(resp),
    };

    let render_ctx = LoginRenderCtx {
        csrf: super::auth::csrf_cookie_value_from_headers(headers).map(str::to_string),
        action_prefix,
        return_to,
        show_register: registration_enabled(&realm),
        locale,
        product_name: state.product_name_for(realm.id()),
        logo_url: state.logo_url.clone(),
        realm_theme: state.realm_theme_url_for(realm.id()),
        inline_theme_css: state.inline_theme_css(),
    };

    let client_ip = session_ctx.limit_address.clone().unwrap_or_default();

    check_login_request_allowed(state, headers, form, &realm, &render_ctx, &email)?;

    if state
        .identity
        .check_ip_login_rate_limit(realm.id(), &client_ip)
        .await
        .is_err()
    {
        tracing::warn!(ip = %client_ip, "login: IP rate limit exceeded");
        return Err(render_ctx.generic_error(&email));
    }

    let guard_ip = guard_ip_of(&session_ctx);
    let trusted = trusted_attempt(state, headers, &realm, &email);
    let verdict =
        state
            .abuse_guards
            .pre_auth_login(guard_ip, &email, realm.config().cidr_policy.as_ref());
    let challenge = match verdict {
        PreAuthVerdict::Allow if is_admin || trusted.is_some() || !gate().under_pressure() => None,
        PreAuthVerdict::Allow => state
            .abuse_guards
            .kdf_pressure_challenge(gate().pressure_window()),
        PreAuthVerdict::Deny { reason } => {
            tracing::warn!(ip = %client_ip, guard = reason, "login: refused by abuse guard");
            return Err(render_ctx.generic_error(&email));
        }
        PreAuthVerdict::Challenge(challenge) => Some(challenge),
    };
    if let Some(challenge) = &challenge {
        crate::protocol::abuse_challenge::audit_challenge(
            &state.abuse_guards,
            state.audit.as_ref(),
            &crate::protocol::abuse_challenge::ChallengedAttempt {
                realm_id: realm.id(),
                ip: guard_ip,
                username: Some(&email),
                surface: crate::protocol::abuse_challenge::Surface::Ui,
            },
            challenge,
        );
        if state.abuse_guards.captcha_provider().is_none() || form.captcha_token.is_empty() {
            return Err(render_ctx.challenge_page(&email, &state.abuse_guards, headers));
        }
    }

    Ok(PreparedLogin {
        realm,
        render_ctx,
        session_ctx,
        client_ip,
        email,
        is_admin,
        guard_ip,
        captcha_pending: challenge.is_some(),
        trusted,
    })
}

fn trusted_attempt(
    state: &WebState,
    headers: &HeaderMap,
    realm: &Realm,
    email: &str,
) -> Option<TrustedAttempt> {
    state.device_cookies.trust(
        &state.cookie_secret,
        realm.id(),
        email,
        headers,
        state.clock.now(),
    )
}

fn check_login_request_allowed(
    state: &WebState,
    headers: &HeaderMap,
    form: &LoginForm,
    realm: &Realm,
    render_ctx: &LoginRenderCtx,
    email: &str,
) -> Result<(), Response> {
    let csrf_ok = match super::auth::csrf_cookie_value_from_headers(headers) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        let secure = state.is_secure_request(headers);
        return Err(render_ctx.csrf_error(email, secure));
    }

    if let Some(origin_val) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let expected = state.public_origin_str(headers);
        if origin_val != expected {
            tracing::warn!(
                origin = origin_val,
                expected = %expected,
                "login: CSRF origin mismatch"
            );
            return Err(render_ctx.generic_error(email));
        }
    }

    if !realm.config().allows_auth_method("password") {
        tracing::warn!(realm = %realm.id(), "login: password auth blocked by realm policy");
        return Err(render_ctx.generic_error(email));
    }
    Ok(())
}

async fn login_finish(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: LoginForm,
    prepared: PreparedLogin,
) -> Response {
    let PreparedLogin {
        realm,
        render_ctx,
        session_ctx,
        client_ip,
        email,
        is_admin: _,
        guard_ip,
        captcha_pending: _,
        mut trusted,
    } = prepared;
    if let Some(attempt) = &mut trusted {
        attempt.begins_password_check();
    }
    let return_to = render_ctx.return_to.clone();

    let Ok(Some(user)) = state.identity.get_user_by_email(realm.id(), &email) else {
        reject_unknown_account(&state, &realm, &form, &client_ip, guard_ip).await;
        return render_ctx.generic_error(&email);
    };

    let Ok(access_generation) = state.identity.access_generation(realm.id(), user.id()) else {
        return render_ctx.generic_error(&email);
    };
    let session_ctx = SessionContext {
        sign_in: crate::identity::SignInMethod::Password,
        ..session_ctx
    };

    let password = CleartextPassword::new(form.password.as_bytes().to_vec());
    let known_since = trusted.as_ref().map(TrustedAttempt::known_since);
    if !verify_login_password(
        &state,
        &realm,
        &user,
        password,
        known_since,
        &client_ip,
        guard_ip,
    )
    .await
    {
        return render_ctx.generic_error(&email);
    }
    if let Some(attempt) = trusted {
        attempt.proved();
    }

    if user.status() == crate::identity::UserStatus::PendingVerification {
        send_new_verification_link(&state, &realm, &user, &render_ctx.action_prefix).await;
        return render_ctx.error_page(
            "Your email is not verified yet. Open the link in our latest mail, then sign in. \
             We send a new link with your sign-in, at most once an hour.",
            StatusCode::FORBIDDEN,
            Some(&email),
        );
    }
    let secure = state.is_secure_request(&headers);
    if let Some(answer) = second_factor_answer(
        &state,
        &headers,
        &realm,
        &user,
        access_generation,
        &render_ctx,
        &email,
        secure,
    )
    .await
    {
        return answer;
    }

    let now = state.clock.now();
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        realm.id(),
        user.id(),
        return_to.as_deref(),
        &session_ctx,
        access_generation,
        super::auth::FirstFactor::Password,
        &headers,
        now,
    )
    .await
    {
        state.set_current_realm(realm.id().clone());
        return ra_response;
    }

    start_login_session(
        &state,
        &realm,
        &user,
        access_generation,
        &session_ctx,
        &render_ctx,
        &email,
        secure,
    )
    .await
}

async fn second_factor_answer(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm: &Realm,
    user: &crate::identity::User,
    access_generation: uuid::Uuid,
    render_ctx: &LoginRenderCtx,
    email: &str,
    secure: bool,
) -> Option<Response> {
    let first = super::auth::FirstFactor::Password;
    match super::second_factor::second_factor_step(state, realm, user, first).await {
        Ok(Some(super::second_factor::SecondFactorStep::Totp)) => Some(render_totp_step(
            state,
            headers,
            realm,
            user,
            access_generation,
            render_ctx,
            email,
            secure,
        )),
        Ok(Some(other)) => Some(super::second_factor::redirect_to_second_factor(
            state,
            realm.id(),
            user.id(),
            other,
            first,
            access_generation,
            render_ctx.return_to.as_deref(),
            secure,
        )),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(error = %e, "login: second-factor lookup failed");
            Some(render_ctx.generic_error(email))
        }
    }
}

async fn reject_unknown_account(
    state: &WebState,
    realm: &Realm,
    form: &LoginForm,
    client_ip: &str,
    guard_ip: Option<std::net::IpAddr>,
) {
    state
        .identity
        .dummy_verify_password_for_realm(
            realm.id(),
            CleartextPassword::new(form.password.as_bytes().to_vec()),
        )
        .await;
    state
        .identity
        .record_ip_login_attempt(realm.id(), client_ip)
        .await;
    state
        .identity
        .acting_as(signing_in(Actor::Anonymous, Some(client_ip)))
        .record_failed_sign_in(realm.id(), "password", "unknown_account")
        .await;
    state.abuse_guards.record_login_failure(guard_ip);
}

async fn verify_login_password(
    state: &WebState,
    realm: &Realm,
    user: &crate::identity::User,
    password: CleartextPassword,
    known_since: Option<Timestamp>,
    client_ip: &str,
    guard_ip: Option<std::net::IpAddr>,
) -> bool {
    let identity = state
        .identity
        .acting_as(signing_in(Actor::Anonymous, Some(client_ip)));
    let verified = if let Some(known_since) = known_since {
        identity
            .verify_password_from_known_device(realm.id(), user.id(), password, known_since)
            .await
    } else {
        identity
            .verify_password(realm.id(), user.id(), password)
            .await
    };
    match verified {
        Ok(true) => {
            state.abuse_guards.record_login_success(guard_ip);
            true
        }
        Ok(false) => {
            state
                .identity
                .record_ip_login_attempt(realm.id(), client_ip)
                .await;
            state.abuse_guards.record_login_failure(guard_ip);
            false
        }
        Err(e) => {
            tracing::warn!(error = %e, "login: password verification failed");
            state
                .identity
                .record_ip_login_attempt(realm.id(), client_ip)
                .await;
            state.abuse_guards.record_login_failure(guard_ip);
            false
        }
    }
}

fn render_totp_step(
    state: &WebState,
    headers: &HeaderMap,
    realm: &Realm,
    user: &crate::identity::User,
    access_generation: uuid::Uuid,
    render_ctx: &LoginRenderCtx,
    email: &str,
    secure: bool,
) -> Response {
    let cookie = issue_mfa_pending_cookie(
        &state.cookie_secret,
        realm.id(),
        user.id(),
        render_ctx.return_to.as_deref(),
        access_generation,
        secure,
        state.clock.now(),
    );
    state.set_current_realm(realm.id().clone());
    let mut tmpl = LoginTemplate::new(
        None,
        render_ctx.return_to.clone(),
        &render_ctx.action_prefix,
        render_ctx.show_register,
        render_ctx.locale,
        render_ctx.product_name.clone(),
        render_ctx.logo_url.clone(),
    );
    tmpl.show_totp = true;
    email.clone_into(&mut tmpl.email);
    tmpl.realm_theme_url.clone_from(&render_ctx.realm_theme);
    tmpl.inline_theme_css
        .clone_from(&render_ctx.inline_theme_css);
    let fresh_csrf = if let Some(existing) = super::auth::csrf_cookie_value_from_headers(headers) {
        tmpl.csrf = Some(existing.to_string());
        None
    } else {
        let (value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        tmpl.csrf = Some(value);
        Some(csrf_cookie)
    };
    let mut response = render(&tmpl);
    append_cookie(&mut response, &cookie);
    if let Some(csrf_cookie) = fresh_csrf {
        append_cookie(&mut response, &csrf_cookie);
    }
    response
}

async fn start_login_session(
    state: &WebState,
    realm: &Realm,
    user: &crate::identity::User,
    access_generation: uuid::Uuid,
    session_ctx: &SessionContext,
    render_ctx: &LoginRenderCtx,
    email: &str,
    secure: bool,
) -> Response {
    match state
        .identity
        .start_session(realm.id(), user.id(), access_generation, session_ctx)
        .await
    {
        Ok(session) => {
            let cookies = issue_auth_cookies(state, realm.id(), &session, secure);

            state.set_current_realm(realm.id().clone());

            let location = render_ctx.return_to.as_deref().unwrap_or("/ui");
            let mut response = Redirect::to(location).into_response();
            cookies.append_to(&mut response, secure);
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(&state.identity, realm.id()).await,
                    secure,
                ),
            );
            response
        }
        Err(IdentityError::UserNotVerified) => render_ctx.error_page(
            "Your email is not verified yet. Check your inbox (or the server \
             logs) for the verification link and click it before signing in.",
            StatusCode::FORBIDDEN,
            Some(email),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "login: create_session failed");
            render_ctx.generic_error(email)
        }
    }
}

pub(super) const DEFAULT_LOGIN_LOCALE: &str = "en";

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

fn resolve_login_locale(requested: Option<&str>, accept_language: Option<&str>) -> &'static str {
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

#[cfg(test)]
mod tests {
    use askama::Template as _;

    fn shed_page(retry_after_secs: u64, retry_url: Option<&str>) -> String {
        super::super::handlers_common::KdfShedTemplate {
            retry_after_secs,
            retry_url: retry_url.map(str::to_string),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: "Hearth".to_string(),
            logo_url: "/_/logo.svg".to_string(),
            realm_theme_url: None,
            inline_theme_css: None,
        }
        .render()
        .expect("template renders")
    }

    #[test]
    fn kdf_shed_template_links_back_to_the_page_when_it_is_known() {
        let html = shed_page(5, Some("/ui/login"));
        assert!(html.contains("kdf-shed-retry-link"), "{html}");
        assert!(html.contains("href=\"/ui/login\""), "{html}");
        assert!(!html.contains("<form"), "{html}");
        assert!(html.contains("5 second"), "{html}");
    }

    #[test]
    fn kdf_shed_template_renders_back_link_when_no_page_is_known() {
        let html = shed_page(2, None);
        assert!(!html.contains("kdf-shed-retry-link"), "{html}");
        assert!(html.contains("Back to home"), "{html}");
    }

    #[test]
    fn kdf_shed_template_pluralises_seconds_correctly() {
        let singular = shed_page(1, None);
        assert!(singular.contains("1 second"), "singular: {singular}");
        assert!(!singular.contains("1 seconds"), "no trailing s: {singular}");
        let plural = shed_page(30, None);
        assert!(plural.contains("30 seconds"), "plural: {plural}");
    }
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    fn assert_redacted(dbg: &str) {
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }

    #[test]
    fn login_form_password_is_zeroized_and_redacted() {
        let form: LoginForm =
            serde_urlencoded::from_str("email=a%40b.test&password=CANARY-pw").expect("form parses");
        assert_zeroize_on_drop(&form.password);
        assert_eq!(form.password.expose(), "CANARY-pw");
        assert_redacted(&format!("{form:?}"));
    }
}
