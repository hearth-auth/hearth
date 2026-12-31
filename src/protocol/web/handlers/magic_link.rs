use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::abuse::runtime::PreAuthVerdict;
use crate::core::{FormSecret, UserId};
use crate::identity::{IdentityError, MagicLinkSignIn, Realm, SessionContext};
use crate::protocol::abuse_challenge::{
    audit_challenge, verify_captcha, ChallengedAttempt, Surface,
};
use crate::protocol::client_info::PeerAddr;
use crate::protocol::magic_link_mail::{page_after_mail, MagicLinkMail};

use super::super::auth::{issue_auth_cookies, sanitize_return_to};
use super::super::link_token;
use super::super::templates::render_status;
use super::super::WebState;
use super::dashboard::append_cookie;
use super::login_page::{resolve_login_locale, LoginRenderCtx};
use super::realm_resolution::{
    internal_error_response, resolve_for_source, PreAuthRealm, RealmSource,
};
use super::verify_email::{render_link_confirm, LinkConfirmCopy, LinkConfirmForm};

const MAGIC_LINK_COPY: LinkConfirmCopy<'static> = LinkConfirmCopy {
    heading: "Sign in",
    message: "Continue to sign in with the link from your email.",
    button_label: "Sign in",
};

pub async fn magic_link_page(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    magic_link_page_impl(&state, &headers, RealmSource::Path(None)).await
}

pub async fn magic_link_page_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    magic_link_page_impl(&state, &headers, RealmSource::Path(Some(realm_name))).await
}

pub async fn magic_link_redeem(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    magic_link_post(state, &headers, peer_addr, &form, RealmSource::Path(None)).await
}

pub async fn magic_link_redeem_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    magic_link_post(
        state,
        &headers,
        peer_addr,
        &form,
        RealmSource::Path(Some(realm_name)),
    )
    .await
}

async fn magic_link_page_impl(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    source: RealmSource,
) -> Response {
    let (realm, action_prefix) = match resolve_for_source(state, source, false).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    match link_token::read(headers) {
        Some(token) => render_link_confirm(
            state,
            headers,
            &token,
            MAGIC_LINK_COPY,
            format!("{action_prefix}/magic-link"),
            state.realm_theme_url_for(realm.id()),
            true,
        ),
        None => magic_link_expired(state, headers, &realm, &action_prefix).await,
    }
}

async fn magic_link_post(
    state: Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    form: &LinkConfirmForm,
    source: RealmSource,
) -> Response {
    let token = link_token::confirmed_token(&state, headers, &form.link_binding, &form.csrf, true);
    let reached_engine = token.is_some();
    let resp = magic_link_redeem_impl(state, headers, peer_addr, token, source).await;
    if reached_engine {
        link_token::mark_spent(resp)
    } else {
        resp
    }
}

async fn magic_link_expired(
    state: &WebState,
    headers: &HeaderMap,
    realm: &Realm,
    action_prefix: &str,
) -> Response {
    let expired = "This sign-in link has expired or has already been used.";
    magic_link_refused(state, headers, realm, action_prefix, expired, true).await
}

async fn magic_link_refused(
    state: &WebState,
    headers: &HeaderMap,
    realm: &Realm,
    action_prefix: &str,
    reason: &str,
    another_link_helps: bool,
) -> Response {
    let ctx = LoginRenderCtx::new(
        state,
        headers,
        realm,
        action_prefix.to_string(),
        None,
        resolve_login_locale(None, None),
    )
    .await;
    let ask_again = another_link_helps && ctx.magic_link;
    let mut message = reason.to_string();
    if ask_again {
        message.push_str(" Request a new one.");
    }
    let token = super::auth::PageToken::of(state, headers);
    let mut tmpl = ctx.page(Some(message));
    if ask_again {
        tmpl.new_magic_link_url = Some(ctx.login_url());
    }
    tmpl.csrf = Some(token.value.clone());
    token.keep(render_status(&tmpl, StatusCode::BAD_REQUEST))
}

async fn magic_link_redeem_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    token: Option<FormSecret>,
    source: RealmSource,
) -> Response {
    let (realm, action_prefix) = match resolve_for_source(&state, source, true).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };

    let Some(token) = token.filter(|t| !t.trim().is_empty()) else {
        return magic_link_expired(&state, headers, &realm, &action_prefix).await;
    };

    let identity = state.identity_for(&inbox_context(&state, headers, peer_addr));
    match identity.redeem_magic_link(realm.id(), &token).await {
        Ok(sign_in) => {
            sign_in_from_mailbox(&state, headers, peer_addr, &realm, &action_prefix, sign_in).await
        }
        Err(e @ IdentityError::InvalidAttribute { .. }) => {
            tracing::warn!(error = %e, "magic_link: this realm needs an attribute");
            let needed = super::register::ATTRIBUTE_NEEDED;
            magic_link_refused(&state, headers, &realm, &action_prefix, needed, false).await
        }
        Err(e) => {
            tracing::debug!(error = %e, "magic_link: redemption rejected");
            magic_link_expired(&state, headers, &realm, &action_prefix).await
        }
    }
}

fn inbox_context(state: &WebState, headers: &HeaderMap, peer_addr: SocketAddr) -> SessionContext {
    SessionContext {
        sign_in: crate::identity::SignInMethod::Inbox,
        ..super::required_action::client_context(state, headers, peer_addr)
    }
}

pub(super) async fn first_sign_in(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    realm: &Realm,
    action_prefix: &str,
    user_id: &UserId,
    return_to: Option<String>,
) -> Response {
    let access_generation = match state.identity.access_generation(realm.id(), user_id) {
        Ok(generation) => generation,
        Err(e) => {
            tracing::warn!(error = %e, "first sign-in: account lookup failed");
            return internal_error_response();
        }
    };
    let sign_in = MagicLinkSignIn {
        user_id: user_id.clone(),
        access_generation,
        return_to,
    };
    sign_in_from_mailbox(state, headers, peer_addr, realm, action_prefix, sign_in).await
}

async fn sign_in_from_mailbox(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    realm: &Realm,
    action_prefix: &str,
    sign_in: MagicLinkSignIn,
) -> Response {
    let MagicLinkSignIn {
        user_id,
        access_generation,
        return_to,
    } = sign_in;
    let session_ctx = inbox_context(state, headers, peer_addr);
    let secure = state.is_secure_request(headers);

    let user = match state.identity.get_user(realm.id(), &user_id) {
        Ok(Some(u)) => u,
        Ok(None) => return magic_link_expired(state, headers, realm, action_prefix).await,
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: user lookup failed");
            return internal_error_response();
        }
    };
    let next = super::super::confirm_link::link_waiting_for(state, headers, realm.name(), &user_id)
        .await
        .or_else(|| return_to.as_deref().and_then(sanitize_return_to));
    let first = super::auth::FirstFactor::Inbox;
    match super::second_factor::second_factor_step(state, realm, &user, first).await {
        Ok(Some(step)) => {
            return super::second_factor::redirect_to_second_factor(
                state,
                realm.id(),
                &user_id,
                step,
                first,
                access_generation,
                next.as_deref(),
                secure,
            );
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: second-factor lookup failed");
            return internal_error_response();
        }
    }

    if let Some(ra_response) = super::required_action::required_action_check_browser(
        state,
        realm.id(),
        &user_id,
        next.as_deref(),
        &session_ctx,
        access_generation,
        first,
        headers,
        state.clock.now(),
    )
    .await
    {
        state.set_current_realm(realm.id().clone());
        return ra_response;
    }

    let started = start_magic_link_session(
        state,
        realm,
        &user_id,
        access_generation,
        &session_ctx,
        next.as_deref().unwrap_or("/ui"),
        secure,
    )
    .await;
    match started {
        Ok(response) => response,
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: create_session failed");
            match super::handlers_common::limit_page(state, realm.id(), &e).await {
                Some(page) => page,
                None => magic_link_expired(state, headers, realm, action_prefix).await,
            }
        }
    }
}

async fn start_magic_link_session(
    state: &WebState,
    realm: &Realm,
    user_id: &UserId,
    access_generation: uuid::Uuid,
    session_ctx: &SessionContext,
    return_to: &str,
    secure: bool,
) -> Result<Response, IdentityError> {
    let session = state
        .identity
        .start_session(realm.id(), user_id, access_generation, session_ctx)
        .await?;

    let cookies = issue_auth_cookies(&state.cookie_secret, realm.id(), session.id(), secure);
    state.set_current_realm(realm.id().clone());

    let mut response = Redirect::to(return_to).into_response();
    cookies.append_to(&mut response, secure);
    append_cookie(
        &mut response,
        &super::auth::last_realm_cookie(
            &super::auth::last_realm_value(&state.identity, realm.id()).await,
            secure,
        ),
    );
    Ok(response)
}

#[derive(Deserialize)]
pub struct MagicLinkRequestForm {
    #[serde(default)]
    email: String,
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    return_to: Option<String>,
    #[serde(default)]
    locale: Option<String>,
    #[serde(default)]
    captcha_token: String,
}

pub async fn magic_link_request(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MagicLinkRequestForm>,
) -> Response {
    magic_link_request_impl(&state, &headers, peer_addr, &form, RealmSource::Path(None)).await
}

pub async fn magic_link_request_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<MagicLinkRequestForm>,
) -> Response {
    let source = RealmSource::Path(Some(realm_name));
    magic_link_request_impl(&state, &headers, peer_addr, &form, source).await
}

async fn magic_link_request_impl(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    form: &MagicLinkRequestForm,
    source: RealmSource,
) -> Response {
    let (realm, action_prefix) = match resolve_for_source(state, source, true).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    let email = form.email.trim();
    let return_to = form.return_to.as_deref().and_then(sanitize_return_to);
    let accept_language = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    let locale = resolve_login_locale(form.locale.as_deref(), accept_language);
    let ctx = LoginRenderCtx::new(state, headers, &realm, action_prefix, return_to, locale).await;

    let csrf_ok = match super::auth::csrf_cookie_value_from_headers(headers) {
        Some(cookie) => super::auth::csrf_token_eq(cookie, &form.csrf),
        None => state.dev_mode,
    };
    let own_origin = super::security::from_own_origin(headers, &state.public_origin_str(headers));
    if !csrf_ok || !own_origin {
        return ctx.csrf_error(email, state.is_secure_request(headers));
    }
    if !ctx.magic_link {
        return ctx.error_page(
            "Sign-in links by email are not available here.",
            StatusCode::FORBIDDEN,
            Some(email),
        );
    }
    if !email.contains('@') {
        return ctx.error_page(
            "Enter your email address.",
            StatusCode::BAD_REQUEST,
            Some(email),
        );
    }
    if let Err(refusal) = admit_request(state, headers, peer_addr, &realm, &ctx, email, form).await
    {
        return refusal;
    }

    MagicLinkMail {
        identity: &state.identity,
        email: state.email.as_ref(),
        guards: &state.abuse_guards,
        audit: &state.audit,
        base_url: &state.public_base_url(),
    }
    .send(
        realm.clone(),
        email.to_string(),
        ctx.return_to
            .as_deref()
            .and_then(|page| page_after_mail(page, realm.name())),
    );
    super::password_reset::sign_in_link_sent(state, &realm, ctx.login_url())
}

async fn admit_request(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    realm: &Realm,
    ctx: &LoginRenderCtx,
    email: &str,
    form: &MagicLinkRequestForm,
) -> Result<(), Response> {
    let client = super::required_action::client_context(state, headers, peer_addr);
    let ip = client.limit_address.clone().unwrap_or_default();
    let refused = || {
        ctx.error_page(
            "Too many attempts. Try again later.",
            StatusCode::TOO_MANY_REQUESTS,
            Some(email),
        )
    };
    let limit = state.identity.check_ip_login_rate_limit(realm.id(), &ip);
    if limit.await.is_err() {
        tracing::warn!(ip = %ip, "magic_link: IP rate limit exceeded");
        return Err(refused());
    }
    state
        .identity
        .record_ip_login_attempt(realm.id(), &ip)
        .await;

    let guard_ip = super::passkey_login::guard_ip_of(&client);
    let guards = &state.abuse_guards;
    let challenge =
        match guards.pre_auth_login(guard_ip, email, realm.config().cidr_policy.as_ref()) {
            PreAuthVerdict::Allow => return Ok(()),
            PreAuthVerdict::Deny { reason } => {
                tracing::warn!(ip = %ip, guard = reason, "magic_link: refused by abuse guard");
                return Err(refused());
            }
            PreAuthVerdict::Challenge(challenge) => challenge,
        };
    audit_challenge(
        guards,
        state.audit.as_ref(),
        &ChallengedAttempt {
            realm_id: realm.id(),
            ip: guard_ip,
            username: Some(email),
            surface: Surface::Ui,
        },
        &challenge,
    );
    if verify_captcha(guards, guard_ip, &form.captcha_token).await {
        return Ok(());
    }
    Err(ctx.challenge_page(email, guards))
}
