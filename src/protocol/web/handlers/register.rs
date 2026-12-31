use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::core::FormSecret;
use crate::identity::email::{LinkEmail, OutboundCheck};
use crate::identity::{gate, CleartextPassword, IdentityError, KdfGateError};
use crate::identity::{Realm, RegistrationMail, RegistrationPolicy};
use crate::protocol::client_info::PeerAddr;

use super::super::auth::sanitize_return_to;
use super::super::link_token;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::dashboard::append_cookie;
use super::login::kdf_shed_html_response;
use super::password_reset::MIN_BROWSER_PASSWORD_LENGTH;
use super::realm_resolution::{resolve_pre_auth_realm, PreAuthRealm};

#[derive(Template)]
#[template(path = "ui/register.html")]
struct RegisterTemplate {
    disabled: Option<&'static str>,
    invite_only: bool,
    asks_for_password: bool,
    email_prefill: String,
    error: Option<String>,
    form_action: String,
    login_url: String,
    reload_url: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    captcha_widget_html: String,
    federation_buttons: Vec<super::login_page::FederationButton>,
    or_continue_with_label: &'static str,
    sign_in_with_label: &'static str,
}

impl RegisterTemplate {
    fn new(
        state: &WebState,
        realm: &Realm,
        action_prefix: &str,
        email_prefill: String,
        error: Option<String>,
    ) -> Self {
        Self {
            disabled: registration_closed(realm),
            invite_only: is_invite_only(realm),
            asks_for_password: realm.config().allows_auth_method("password"),
            email_prefill,
            error,
            form_action: format!("{action_prefix}/register"),
            login_url: format!("{action_prefix}/login"),
            reload_url: None,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url_for(realm.id()),
            inline_theme_css: state.inline_theme_css(),
            captcha_widget_html: state.captcha_provider.widget_html().to_string(),
            federation_buttons: Vec::new(),
            or_continue_with_label: "or continue with",
            sign_in_with_label: "Continue with",
        }
    }
}

#[derive(Template)]
#[template(path = "ui/register_sent.html")]
struct RegisterSentTemplate {
    login_url: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl RegisterSentTemplate {
    fn new(login_url: String, product_name: String, logo_url: String) -> Self {
        Self {
            login_url,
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
        }
    }
}

#[derive(Deserialize)]
pub struct RegisterForm {
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub password: FormSecret,
    #[serde(default)]
    pub password_confirm: FormSecret,
    #[serde(default)]
    pub invitation_token: Option<FormSecret>,
    #[serde(default)]
    pub captcha_token: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

impl std::fmt::Debug for RegisterForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterForm")
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("password", &"<redacted>")
            .field("password_confirm", &"<redacted>")
            .field(
                "invitation_token",
                &self.invitation_token.as_ref().map(|_| "<redacted>"),
            )
            .field("captcha_token", &"<redacted>")
            .field("csrf", &"<redacted>")
            .finish()
    }
}

fn is_invite_only(realm: &Realm) -> bool {
    realm.config().registration_policy == Some(RegistrationPolicy::InviteOnly)
}

fn registration_closed(realm: &Realm) -> Option<&'static str> {
    match realm.config().registration_policy {
        None | Some(RegistrationPolicy::Disabled) => Some(
            "Self-service registration is not enabled for this realm. Contact an administrator \
             to request an account.",
        ),
        Some(_) if realm.config().requires_a_user_attribute() => Some(ATTRIBUTE_NEEDED),
        Some(_)
            if !["password", "magic_link", "passkey"]
                .iter()
                .any(|method| realm.config().allows_auth_method(method)) =>
        {
            Some("Accounts here come from an outside provider. Sign in with the provider.")
        }
        Some(_) => None,
    }
}

pub(super) fn registration_enabled(realm: &Realm) -> bool {
    registration_closed(realm).is_none()
}

#[derive(Deserialize)]
pub struct RegisterQuery {
    pub return_to: Option<String>,
}

pub async fn register_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<RegisterQuery>,
) -> Response {
    register_form_impl(state, &headers, None, query).await
}

pub async fn register_form_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(query): Query<RegisterQuery>,
) -> Response {
    register_form_impl(state, &headers, Some(realm_name), query).await
}

async fn register_form_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    path_realm: Option<String>,
    query: RegisterQuery,
) -> Response {
    let (realm, action_prefix) = match resolve_pre_auth_realm(&state, path_realm, false).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    let mut tmpl = RegisterTemplate::new(&state, &realm, &action_prefix, String::new(), None);
    let return_to = query.return_to.as_deref().and_then(sanitize_return_to);
    let return_to = return_to.as_deref();
    if let Some(return_to) = return_to {
        let kept: String = form_urlencoded::byte_serialize(return_to.as_bytes()).collect();
        tmpl.login_url = format!("{}?return_to={kept}", tmpl.login_url);
    }
    if tmpl.disabled.is_none() && !tmpl.invite_only {
        tmpl.federation_buttons = super::login_page::federation_buttons_for(
            &state,
            realm.id(),
            &action_prefix,
            return_to,
        )
        .await;
    }

    let secure = state.is_secure_request(headers);
    let (csrf_value, fresh_cookie) =
        if let Some(existing) = super::auth::csrf_cookie_value_from_headers(headers) {
            (existing.to_string(), None)
        } else {
            let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
            (val, Some(cookie))
        };
    tmpl.csrf = Some(csrf_value);
    let mut resp = render(&tmpl);
    super::security::allow_captcha_origins(&mut resp, state.captcha_provider.csp_origins());
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    let kept = match return_to {
        Some(return_to) => link_token::return_cookie(return_to, secure),
        None => link_token::clear_return_cookie(secure),
    };
    append_cookie(&mut resp, &kept);
    resp
}

pub(super) const ATTRIBUTE_NEEDED: &str =
    "An account here needs information that this page cannot ask for. Ask your administrator to \
     create the account.";

fn register_error_message(err: &IdentityError) -> String {
    match err {
        IdentityError::InvalidInput { reason } => reason.clone(),
        IdentityError::PasswordCompromised => {
            crate::protocol::web::handlers_common::PASSWORD_LEAKED.to_string()
        }
        IdentityError::RegistrationDomainNotAllowed { .. } => {
            "That email domain is not permitted for registration.".to_string()
        }
        IdentityError::RegistrationRequiresInvitation => {
            "A valid invitation is required to register in this realm.".to_string()
        }
        IdentityError::InvitationRequiresSignIn => {
            "You already have an account. Sign in, then open the link in the invitation mail."
                .to_string()
        }
        IdentityError::RegistrationDisabled => {
            "Registration is not enabled for this realm.".to_string()
        }
        IdentityError::RateLimited => {
            "Too many registration attempts. Please try again later.".to_string()
        }
        IdentityError::InvalidAttribute { .. } => ATTRIBUTE_NEEDED.to_string(),
        _ => "Registration failed. Please try again.".to_string(),
    }
}

pub(super) fn captcha_client_ip(
    headers: &HeaderMap,
    peer: SocketAddr,
    trusted_proxies: &crate::core::TrustedProxies,
) -> std::net::IpAddr {
    crate::protocol::client_info::extract_client_ip(headers, peer, trusted_proxies)
        .parse()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

pub(super) async fn captcha_check(
    state: &Arc<super::WebState>,
    headers: &HeaderMap,
    peer: SocketAddr,
    token: &str,
) -> bool {
    if state.captcha_provider.widget_html().is_empty() {
        return true;
    }
    let ip = captcha_client_ip(headers, peer, &state.trusted_proxies);
    crate::abuse::challenge::verify_off_thread(&state.captcha_provider, token.to_string(), ip)
        .await
        .unwrap_or(true)
}

struct PreparedRegister {
    realm: Realm,
    action_prefix: String,
}

async fn register_pre_gate(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    form: &RegisterForm,
    path_realm: Option<String>,
    captcha_ok: bool,
) -> Result<PreparedRegister, Response> {
    let (realm, action_prefix) = match resolve_pre_auth_realm(state, path_realm, true).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return Err(resp),
    };
    let csrf_ok = match super::auth::csrf_cookie_value_from_headers(headers) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        let secure = state.is_secure_request(headers);
        let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        let expired = "Your session has expired. Please reload the page and try again.";
        let (email, error) = (form.email.clone(), Some(expired.to_string()));
        let mut tmpl = RegisterTemplate::new(state, &realm, &action_prefix, email, error);
        let form_action = &tmpl.form_action;
        tmpl.reload_url = Some(match link_token::return_query(headers) {
            Some(return_to) => format!("{form_action}?{return_to}"),
            None => form_action.clone(),
        });
        tmpl.csrf = Some(csrf_value);
        let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
        super::security::allow_captcha_origins(&mut resp, state.captcha_provider.csp_origins());
        append_cookie(&mut resp, &csrf_cookie);
        return Err(resp);
    }

    if !captcha_ok {
        let failed = "CAPTCHA verification failed. Please try again.";
        let (email, error) = (form.email.clone(), Some(failed.to_string()));
        let mut tmpl = RegisterTemplate::new(state, &realm, &action_prefix, email, error);
        tmpl.csrf = super::auth::csrf_cookie_value_from_headers(headers).map(str::to_string);
        let mut resp = render_status(&tmpl, StatusCode::BAD_REQUEST);
        super::security::allow_captcha_origins(&mut resp, state.captcha_provider.csp_origins());
        return Err(resp);
    }

    Ok(PreparedRegister {
        realm,
        action_prefix,
    })
}

pub async fn register_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<RegisterForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    let prepared = match register_pre_gate(&state, &headers, &form, None, captcha_ok).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let shed_state = Arc::clone(&state);
    let shed_action = format!("{}/register", prepared.action_prefix);
    match gate()
        .admitted_to_create(register_submit_impl(
            state, headers, form, prepared, peer_addr,
        ))
        .await
    {
        Ok(resp) => resp,
        Err(KdfGateError::Overloaded { retry_after }) => {
            kdf_shed_html_response(&shed_state, retry_after, Some(shed_action))
        }
        Err(KdfGateError::Join(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn register_submit_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<RegisterForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    let prepared =
        match register_pre_gate(&state, &headers, &form, Some(realm_name), captcha_ok).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let shed_state = Arc::clone(&state);
    let shed_action = format!("{}/register", prepared.action_prefix);
    match gate()
        .admitted_to_create(register_submit_impl(
            state, headers, form, prepared, peer_addr,
        ))
        .await
    {
        Ok(resp) => resp,
        Err(KdfGateError::Overloaded { retry_after }) => {
            kdf_shed_html_response(&shed_state, retry_after, Some(shed_action))
        }
        Err(KdfGateError::Join(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn register_submit_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: RegisterForm,
    prepared: PreparedRegister,
    peer_addr: SocketAddr,
) -> Response {
    let PreparedRegister {
        realm,
        action_prefix,
    } = prepared;
    let sent_url = format!("{action_prefix}/register/sent");

    let render_err = |status: StatusCode, msg: String, email: String| {
        let mut tmpl = RegisterTemplate::new(&state, &realm, &action_prefix, email, Some(msg));
        tmpl.csrf = super::auth::csrf_cookie_value_from_headers(&headers).map(str::to_string);
        let mut resp = render_status(&tmpl, status);
        super::security::allow_captcha_origins(&mut resp, state.captcha_provider.csp_origins());
        resp
    };

    if !registration_enabled(&realm) {
        return render_err(
            StatusCode::BAD_REQUEST,
            "Registration is not enabled for this realm.".to_string(),
            form.email,
        );
    }
    if realm.config().allows_auth_method("password") {
        if *form.password != *form.password_confirm {
            return render_err(
                StatusCode::BAD_REQUEST,
                "Passwords do not match.".to_string(),
                form.email,
            );
        }
        if form.password.len() < MIN_BROWSER_PASSWORD_LENGTH {
            return render_err(
                StatusCode::BAD_REQUEST,
                format!("Password must be at least {MIN_BROWSER_PASSWORD_LENGTH} characters."),
                form.email,
            );
        }
    }

    let request = crate::identity::RegisterUserRequest {
        email: form.email.clone(),
        display_name: form.display_name.clone(),
        first_name: form.first_name.clone(),
        last_name: form.last_name.clone(),
        password: CleartextPassword::new(form.password.as_bytes().to_vec()),
        client_ip: Some(crate::protocol::client_info::extract_client_ip(
            &headers,
            peer_addr,
            &state.trusted_proxies,
        )),
        invitation_token: form.invitation_token.as_deref().map(str::to_string),
    };

    let response = match state.identity.register_user(realm.id(), request).await {
        Ok(r) => r,
        Err(IdentityError::KdfOverloaded { retry_after }) => {
            let form_action = format!("{action_prefix}/register");
            return kdf_shed_html_response(&state, retry_after, Some(form_action));
        }
        Err(e) => {
            log_unexpected_register_error(&e);
            let status = match e {
                IdentityError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::BAD_REQUEST,
            };
            return render_err(status, register_error_message(&e), form.email);
        }
    };

    let Some(verification_token) = response.verification_token else {
        if realm.config().first_sign_in_is_by_mail() {
            let next = super::magic_link::first_sign_in(
                &state,
                &headers,
                peer_addr,
                &realm,
                &action_prefix,
                &response.user_id,
                None,
            );
            return Box::pin(next).await;
        }
        return Redirect::to(&format!("{action_prefix}/login")).into_response();
    };
    send_registration_mail(
        &state,
        &realm,
        form.email.clone(),
        (response.mail, &verification_token),
        &action_prefix,
    );

    let mut answer = Redirect::to(&sent_url).into_response();
    append_cookie(
        &mut answer,
        &link_token::origin_cookie(
            &state.cookie_secret,
            &verification_token,
            state.is_secure_request(&headers),
        ),
    );
    answer
}

fn log_unexpected_register_error(e: &IdentityError) {
    if !matches!(
        e,
        IdentityError::InvalidInput { .. }
            | IdentityError::RegistrationDomainNotAllowed { .. }
            | IdentityError::RegistrationRequiresInvitation
            | IdentityError::RegistrationDisabled
            | IdentityError::RateLimited
    ) {
        tracing::warn!(error = %e, "register_submit: unexpected engine error");
    }
}

fn send_registration_mail(
    state: &Arc<WebState>,
    realm: &Realm,
    recipient: String,
    (mail, token): (RegistrationMail, &str),
    action_prefix: &str,
) {
    match mail {
        RegistrationMail::AccountExists => {
            if let Some(email_service) = state.email.clone() {
                let url = format!("{}{action_prefix}/login", state.public_base_url());
                let (check, email) = realm_mail(state, realm, recipient, url, None);
                email_service.send_account_exists_off_request_path(check, email);
            }
        }
        RegistrationMail::VerificationLink => send_verification_email_off_path(
            state,
            realm,
            recipient,
            token,
            &format!("{action_prefix}/verify-email"),
        ),
        RegistrationMail::Nothing => {}
    }
}

pub(in crate::protocol::web) fn send_verification_email_off_path(
    state: &Arc<WebState>,
    realm: &Realm,
    recipient: String,
    token: &str,
    link_path: &str,
) {
    let not_sent = {
        let (identity, realm_id) = (state.identity.clone(), realm.id().clone());
        let (runtime, address) = (tokio::runtime::Handle::current(), recipient.clone());
        move || runtime.block_on(identity.verification_mail_not_sent(&realm_id, &address))
    };
    let Some(email_service) = state.email.clone() else {
        tracing::warn!(
            "verification email: no email transport configured; verification cannot be delivered"
        );
        return;
    };
    let base = state.public_base_url();
    let verify_url = format!("{base}{link_path}?token={token}");
    let stored = realm.config().email_templates.get("verification").cloned();
    let (check, email) = realm_mail(state, realm, recipient, verify_url, stored);
    email_service.send_verification_off_request_path(check, email, not_sent);
}

fn realm_mail(
    state: &WebState,
    realm: &Realm,
    recipient: String,
    url: String,
    stored: Option<crate::identity::email::LocalizedEmailTemplate>,
) -> (OutboundCheck, LinkEmail) {
    let check = OutboundCheck {
        guards: Arc::clone(&state.abuse_guards),
        audit: Arc::clone(&state.audit),
        realm_id: realm.id().clone(),
    };
    let email = LinkEmail {
        recipient,
        url,
        branding: realm.config().email_branding.clone(),
        stored,
    };
    (check, email)
}

pub(in crate::protocol::web) fn send_address_not_accepted_off_path(
    state: &Arc<WebState>,
    realm: &Realm,
    recipient: String,
) {
    let Some(email_service) = state.email.clone() else {
        return;
    };
    email_service.send_address_not_accepted_off_request_path(
        crate::identity::email::OutboundCheck {
            guards: Arc::clone(&state.abuse_guards),
            audit: Arc::clone(&state.audit),
            realm_id: realm.id().clone(),
        },
        crate::identity::email::LinkEmail {
            recipient,
            url: String::new(),
            branding: realm.config().email_branding.clone(),
            stored: None,
        },
    );
}

pub async fn register_sent(State(state): State<Arc<WebState>>) -> Response {
    register_sent_impl(state, None).await
}

pub async fn register_sent_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
) -> Response {
    register_sent_impl(state, Some(realm_name)).await
}

async fn register_sent_impl(state: Arc<WebState>, path_realm: Option<String>) -> Response {
    let (realm, action_prefix) = match resolve_pre_auth_realm(&state, path_realm, false).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    let mut tmpl = RegisterSentTemplate::new(
        format!("{action_prefix}/login"),
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    fn assert_redacted(dbg: &str) {
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }

    #[test]
    fn register_form_secrets_are_zeroized_and_redacted() {
        let form: RegisterForm = serde_urlencoded::from_str(
            "email=a%40b.test&password=CANARY-pw&password_confirm=CANARY-pc\
             &invitation_token=CANARY-inv",
        )
        .expect("form parses");
        assert_zeroize_on_drop(&form.password);
        assert_zeroize_on_drop(&form.password_confirm);
        assert_zeroize_on_drop(&form.invitation_token);
        assert_eq!(form.password.expose(), "CANARY-pw");
        assert_redacted(&format!("{form:?}"));
    }
}
