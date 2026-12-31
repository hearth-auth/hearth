use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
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
use crate::protocol::client_info::PeerAddr;

use super::super::auth::{issue_auth_cookies, issue_mfa_pending_cookie, sanitize_return_to};
use super::super::device_cookie::TrustedAttempt;
use super::super::templates::render;
use super::super::WebState;
use super::dashboard::append_cookie;
use super::login_page::{resolve_login_locale, LoginRenderCtx};
use super::passkey_login::guard_ip_of;
use super::realm_resolution::{resolve_for_source, PreAuthRealm, RealmSource};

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
            return prepared
                .render_ctx
                .challenge_page(&prepared.email, &state.abuse_guards);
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

    let render_ctx =
        LoginRenderCtx::new(state, headers, &realm, action_prefix, return_to, locale).await;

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
            return Err(render_ctx.challenge_page(&email, &state.abuse_guards));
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
        return refuse_unverified(&state, &realm, &user, &client_ip, &render_ctx, &email).await;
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

async fn refuse_unverified(
    state: &Arc<WebState>,
    realm: &Realm,
    user: &crate::identity::User,
    client_ip: &str,
    render_ctx: &LoginRenderCtx,
    email: &str,
) -> Response {
    state
        .identity
        .acting_as(signing_in(Actor::Anonymous, Some(client_ip)))
        .record_failed_sign_in(
            realm.id(),
            Some(user.id()),
            "password",
            "account_unverified",
        )
        .await;
    send_new_verification_link(state, realm, user, &render_ctx.action_prefix).await;
    render_ctx.error_page(
        "Your email is not verified yet. Open the link in our latest mail, then sign in. \
         We send a new link with your sign-in, at most once an hour.",
        StatusCode::FORBIDDEN,
        Some(email),
    )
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
        Ok(Some(super::second_factor::SecondFactorStep::Totp)) => {
            let passkey_instead =
                super::second_factor::passkey_instead(state, realm.id(), user.id(), first).await;
            Some(render_totp_step(
                state,
                headers,
                realm,
                user,
                access_generation,
                render_ctx,
                email,
                passkey_instead,
                secure,
            ))
        }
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
        .record_failed_sign_in(realm.id(), None, "password", "unknown_account")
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
    passkey_instead: bool,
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
    let mut tmpl = render_ctx.page(None);
    tmpl.show_totp = true;
    tmpl.passkey_instead = passkey_instead;
    email.clone_into(&mut tmpl.email);
    let token = super::auth::PageToken::of(state, headers);
    tmpl.csrf = Some(token.value.clone());
    let mut response = render(&tmpl);
    append_cookie(&mut response, &cookie);
    token.keep(response)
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
            render_ctx.session_refused(&e, email)
        }
    }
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
