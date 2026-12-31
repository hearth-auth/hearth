use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::core::FormSecret;
use crate::identity::Realm;
use crate::identity::{gate_for_realm, CleartextPassword, IdentityError, KdfGateError};
use crate::protocol::client_info::PeerAddr;

use super::super::link_token;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::login::kdf_shed_html_response;
use super::realm_resolution::{resolve_for_source, PreAuthRealm, RealmSource};
use super::register::captcha_check;

#[derive(Template)]
#[template(path = "ui/forgot_password.html")]
struct ForgotPasswordTemplate {
    closed: bool,
    error: Option<String>,
    form_action: String,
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
    captcha_widget_html: String,
}

impl ForgotPasswordTemplate {
    fn new(
        error: Option<String>,
        action_prefix: &str,
        product_name: String,
        logo_url: String,
        captcha_widget_html: String,
    ) -> Self {
        Self {
            closed: false,
            error,
            form_action: format!("{action_prefix}/forgot-password"),
            login_url: format!("{action_prefix}/login"),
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
            captcha_widget_html,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/forgot_password_sent.html")]
struct ForgotPasswordSentTemplate {
    message: String,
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

impl ForgotPasswordSentTemplate {
    fn new(message: String, login_url: String, product_name: String, logo_url: String) -> Self {
        Self {
            message,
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

pub(super) fn sign_in_link_sent(state: &WebState, realm: &Realm, login_url: String) -> Response {
    let mut tmpl = ForgotPasswordSentTemplate::new(
        "If this address has an account, a link is on its way. Open it to sign in.".to_string(),
        login_url,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

fn passwords_not_used(state: &WebState, realm: &Realm, action_prefix: &str) -> Option<Response> {
    if realm.config().allows_auth_method("password")
        || crate::identity::keys::is_system_realm(realm.id())
    {
        return None;
    }
    let mut tmpl = ForgotPasswordTemplate::new(
        Some("Passwords are not used here. Go back to sign in another way.".to_string()),
        action_prefix,
        state.product_name.clone(),
        state.logo_url.clone(),
        String::new(),
    );
    tmpl.closed = true;
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    Some(render_status(&tmpl, StatusCode::FORBIDDEN))
}

#[derive(Template)]
#[template(path = "ui/reset_password.html")]
struct ResetPasswordTemplate {
    dead: bool,
    forgot_url: Option<String>,
    login_url: String,
    link_binding: String,
    setup: bool,
    error: Option<String>,
    form_action: String,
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

impl ResetPasswordTemplate {
    fn new(
        link_binding: String,
        error: Option<String>,
        action_prefix: &str,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            dead: false,
            forgot_url: None,
            login_url: format!("{action_prefix}/login"),
            link_binding,
            setup: false,
            error,
            form_action: format!("{action_prefix}/reset-password"),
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

#[derive(Template)]
#[template(path = "ui/reset_password_ok.html")]
struct ResetPasswordOkTemplate {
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

impl ResetPasswordOkTemplate {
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

pub async fn forgot_password_form(State(state): State<Arc<WebState>>) -> Response {
    forgot_password_form_impl(state, RealmSource::Path(None)).await
}

pub async fn forgot_password_form_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
) -> Response {
    forgot_password_form_impl(state, RealmSource::Path(Some(realm_name))).await
}

pub async fn admin_forgot_password_form(State(state): State<Arc<WebState>>) -> Response {
    forgot_password_form_impl(state, RealmSource::Admin).await
}

async fn forgot_password_form_impl(state: Arc<WebState>, source: RealmSource) -> Response {
    let (realm, action_prefix) = match resolve_for_source(&state, source, false).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    if let Some(closed) = passwords_not_used(&state, &realm, &action_prefix) {
        return closed;
    }
    let mut tmpl = ForgotPasswordTemplate::new(
        None,
        &action_prefix,
        state.product_name.clone(),
        state.logo_url.clone(),
        state.captcha_provider.widget_html().to_string(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    let mut resp = render(&tmpl);
    super::security::allow_captcha_origins(&mut resp, state.captcha_provider.csp_origins());
    resp
}

#[derive(Debug, Deserialize)]
pub struct ForgotPasswordForm {
    pub email: String,
    #[serde(default)]
    pub captcha_token: String,
}

pub async fn forgot_password_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<ForgotPasswordForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    forgot_password_submit_impl(state, form, RealmSource::Path(None), captcha_ok).await
}

pub async fn forgot_password_submit_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<ForgotPasswordForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    forgot_password_submit_impl(state, form, RealmSource::Path(Some(realm_name)), captcha_ok).await
}

pub async fn admin_forgot_password_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<ForgotPasswordForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    forgot_password_submit_impl(state, form, RealmSource::Admin, captcha_ok).await
}

async fn forgot_password_submit_impl(
    state: Arc<WebState>,
    form: ForgotPasswordForm,
    source: RealmSource,
    captcha_ok: bool,
) -> Response {
    let email = form.email.trim();
    let (realm, action_prefix) = match resolve_for_source(&state, source, true).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };

    if let Some(closed) = passwords_not_used(&state, &realm, &action_prefix) {
        return closed;
    }
    if !captcha_ok {
        let mut tmpl = ForgotPasswordTemplate::new(
            Some("CAPTCHA verification failed. Please try again.".to_string()),
            &action_prefix,
            state.product_name.clone(),
            state.logo_url.clone(),
            state.captcha_provider.widget_html().to_string(),
        );
        tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
        tmpl.inline_theme_css = state.inline_theme_css();
        let mut resp = render(&tmpl);
        super::security::allow_captcha_origins(&mut resp, state.captcha_provider.csp_origins());
        return resp;
    }

    let sent_url = format!("{action_prefix}/forgot-password/sent");

    match state
        .identity
        .request_password_reset(realm.id(), email)
        .await
    {
        Ok(Some(token)) => {
            let base = state.public_base_url();
            let reset_url = format!("{base}{action_prefix}/reset-password?token={token}");
            if let Some(email_service) = state.email.clone() {
                let realm_branding = realm.config().email_branding.clone();
                let stored = realm
                    .config()
                    .email_templates
                    .get("password_reset")
                    .cloned();
                email_service.send_password_reset_off_request_path(
                    crate::identity::email::OutboundCheck {
                        guards: Arc::clone(&state.abuse_guards),
                        audit: Arc::clone(&state.audit),
                        realm_id: realm.id().clone(),
                    },
                    crate::identity::email::LinkEmail {
                        recipient: email.to_string(),
                        url: reset_url,
                        branding: realm_branding,
                        stored,
                    },
                    realm.config().password_reset_lifetime(),
                );
            } else {
                tracing::warn!(
                    reset_url = %crate::protocol::redact::Redact(&reset_url),
                    "password reset URL (no email transport configured)"
                );
            }
        }
        Ok(None) | Err(IdentityError::RateLimited) => {}
        Err(e) => {
            tracing::warn!(error = %e, "forgot_password: error requesting reset");
        }
    }

    Redirect::to(&sent_url).into_response()
}

pub async fn forgot_password_sent(State(state): State<Arc<WebState>>) -> Response {
    forgot_password_sent_impl(state, RealmSource::Path(None)).await
}

pub async fn forgot_password_sent_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
) -> Response {
    forgot_password_sent_impl(state, RealmSource::Path(Some(realm_name))).await
}

pub async fn admin_forgot_password_sent(State(state): State<Arc<WebState>>) -> Response {
    forgot_password_sent_impl(state, RealmSource::Admin).await
}

async fn forgot_password_sent_impl(state: Arc<WebState>, source: RealmSource) -> Response {
    let (realm, action_prefix) = match resolve_for_source(&state, source, false).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    let lifetime = realm.config().password_reset_lifetime();
    let mut tmpl = ForgotPasswordSentTemplate::new(
        format!(
            "If an account exists with that email address, we've sent a link to reset your \
             password. The link expires in {}.",
            crate::identity::email::duration_in_words(lifetime)
        ),
        format!("{action_prefix}/login"),
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

pub async fn reset_password_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    reset_password_form_impl(state, &headers, RealmSource::Path(None)).await
}

pub async fn reset_password_form_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    reset_password_form_impl(state, &headers, RealmSource::Path(Some(realm_name))).await
}

pub async fn admin_reset_password_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    reset_password_form_impl(state, &headers, RealmSource::Admin).await
}

async fn reset_password_form_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    source: RealmSource,
) -> Response {
    let (realm, action_prefix) = match resolve_for_source(&state, source, false).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    match link_token::read(headers) {
        Some(token) => {
            let binding = link_token::link_binding(&state.cookie_secret, &token);
            let page =
                reset_template(&state, &realm, &action_prefix, Some(&token), binding, None).await;
            if page.dead {
                return link_token::mark_spent(render_status(&page, StatusCode::BAD_REQUEST));
            }
            render(&page)
        }
        None => render_status(
            &reset_template(
                &state,
                &realm,
                &action_prefix,
                None,
                String::new(),
                Some("Missing or invalid reset link.".to_string()),
            )
            .await,
            StatusCode::BAD_REQUEST,
        ),
    }
}

async fn reset_template(
    state: &WebState,
    realm: &Realm,
    action_prefix: &str,
    token: Option<&str>,
    link_binding: String,
    error: Option<String>,
) -> ResetPasswordTemplate {
    let mut tmpl = ResetPasswordTemplate::new(
        link_binding,
        error,
        action_prefix,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    let kind = match token {
        Some(t) => state.identity.password_link_kind(realm.id(), t).await,
        None => Ok(None),
    };
    tmpl.setup = matches!(kind, Ok(Some(crate::identity::PasswordEmailKind::Setup)));
    tmpl.dead = matches!(kind, Ok(None));
    if tmpl.dead && token.is_some() {
        tmpl.error = Some(RESET_LINK_INVALID.to_string());
    }
    if passwords_not_used(state, realm, action_prefix).is_none() {
        tmpl.forgot_url = Some(format!("{action_prefix}/forgot-password"));
    }
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    tmpl
}

#[derive(Deserialize)]
pub struct ResetPasswordFormData {
    #[serde(default)]
    pub link_binding: String,
    pub password: FormSecret,
    pub password_confirm: FormSecret,
}

impl std::fmt::Debug for ResetPasswordFormData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetPasswordFormData")
            .field("link_binding", &self.link_binding)
            .field("password", &"<redacted>")
            .field("password_confirm", &"<redacted>")
            .finish()
    }
}

pub(super) const MIN_BROWSER_PASSWORD_LENGTH: usize = 12;

const RESET_LINK_INVALID: &str =
    "This reset link is invalid or has expired, or it was used already.";

struct PreparedReset {
    realm: Realm,
    action_prefix: String,
    token: FormSecret,
}

async fn reset_prepare(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    form: &ResetPasswordFormData,
    source: RealmSource,
) -> Result<PreparedReset, Response> {
    let (realm, action_prefix) = match resolve_for_source(state, source, true).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return Err(resp),
    };
    let Some(token) = link_token::read(headers)
        .filter(|t| link_token::binding_matches(&state.cookie_secret, t, &form.link_binding))
    else {
        return Err(render_status(
            &reset_template(
                state,
                &realm,
                &action_prefix,
                None,
                String::new(),
                Some(RESET_LINK_INVALID.to_string()),
            )
            .await,
            StatusCode::BAD_REQUEST,
        ));
    };
    let reset_err = async |msg: String| {
        render(
            &reset_template(
                state,
                &realm,
                &action_prefix,
                Some(&token),
                form.link_binding.clone(),
                Some(msg),
            )
            .await,
        )
    };
    if *form.password != *form.password_confirm {
        return Err(reset_err("Passwords do not match.".to_string()).await);
    }
    if form.password.len() < MIN_BROWSER_PASSWORD_LENGTH {
        return Err(reset_err(format!(
            "Password must be at least {MIN_BROWSER_PASSWORD_LENGTH} characters."
        ))
        .await);
    }
    Ok(PreparedReset {
        realm,
        action_prefix,
        token,
    })
}

pub async fn reset_password_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ResetPasswordFormData>,
) -> Response {
    reset_password_submit_gated(state, headers, form, RealmSource::Path(None)).await
}

pub async fn reset_password_submit_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<ResetPasswordFormData>,
) -> Response {
    reset_password_submit_gated(state, headers, form, RealmSource::Path(Some(realm_name))).await
}

pub async fn admin_reset_password_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ResetPasswordFormData>,
) -> Response {
    reset_password_submit_gated(state, headers, form, RealmSource::Admin).await
}

async fn reset_password_submit_gated(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: ResetPasswordFormData,
    source: RealmSource,
) -> Response {
    let prepared = match reset_prepare(&state, &headers, &form, source).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let shed_state = Arc::clone(&state);
    let retry_url = format!("{}/reset-password", prepared.action_prefix);
    match gate_for_realm(prepared.realm.id())
        .admitted(Box::pin(reset_password_submit_impl(state, form, prepared)))
        .await
    {
        Ok(resp) => resp,
        Err(KdfGateError::Overloaded { retry_after }) => {
            kdf_shed_html_response(&shed_state, retry_after, Some(retry_url))
        }
        Err(KdfGateError::Join(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn reset_password_submit_impl(
    state: Arc<WebState>,
    form: ResetPasswordFormData,
    prepared: PreparedReset,
) -> Response {
    let PreparedReset {
        realm,
        action_prefix,
        token,
    } = prepared;
    let reset_err = async |binding: String, msg: String| {
        render(
            &reset_template(
                &state,
                &realm,
                &action_prefix,
                Some(&token),
                binding,
                Some(msg),
            )
            .await,
        )
    };

    let password = CleartextPassword::new(form.password.as_bytes().to_vec());

    match state
        .identity
        .reset_password_with_token(realm.id(), &token, password)
        .await
    {
        Ok(_user_id) => {
            let login_url = format!("{action_prefix}/login");
            let mut tmpl = ResetPasswordOkTemplate::new(
                login_url,
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
            tmpl.inline_theme_css = state.inline_theme_css();
            link_token::mark_spent(render(&tmpl))
        }
        Err(IdentityError::PasswordResetTokenInvalid) => {
            link_token::mark_spent(reset_err(String::new(), RESET_LINK_INVALID.to_string()).await)
        }
        Err(IdentityError::InvalidInput { ref reason }) => {
            let mut msg = reason.clone();
            if let Some(first) = msg.get_mut(0..1) {
                first.make_ascii_uppercase();
            }
            reset_err(form.link_binding.clone(), format!("{msg}.")).await
        }
        Err(IdentityError::PasswordCompromised) => {
            reset_err(
                form.link_binding.clone(),
                crate::protocol::web::handlers_common::PASSWORD_LEAKED.to_string(),
            )
            .await
        }
        Err(IdentityError::PasswordReused) => {
            reset_err(
                form.link_binding.clone(),
                "That password has been used before. Please choose a different one.".to_string(),
            )
            .await
        }
        Err(IdentityError::KdfOverloaded { retry_after }) => kdf_shed_html_response(
            &state,
            retry_after,
            Some(format!("{action_prefix}/reset-password")),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "reset_password: error resetting password");
            reset_err(
                form.link_binding.clone(),
                "Failed to reset password. Please try again.".to_string(),
            )
            .await
        }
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
    fn reset_password_form_is_zeroized_and_redacted() {
        let form: ResetPasswordFormData = serde_urlencoded::from_str(
            "link_binding=b&password=CANARY-pw&password_confirm=CANARY-pc",
        )
        .expect("form parses");
        assert_zeroize_on_drop(&form.password);
        assert_zeroize_on_drop(&form.password_confirm);
        assert_eq!(form.password_confirm.expose(), "CANARY-pc");
        assert_redacted(&format!("{form:?}"));
    }
}
