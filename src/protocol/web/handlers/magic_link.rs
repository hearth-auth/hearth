use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;

use crate::core::{FormSecret, UserId};
use crate::identity::SessionContext;
use crate::identity::{IdentityError, Realm};
use crate::protocol::client_info::{build_session_context, PeerAddr};

use super::super::auth::{issue_auth_cookies, revoke_prior_session_cookie, IssuedCookies};
use super::super::link_token;
use super::super::templates::render_status;
use super::super::WebState;
use super::dashboard::append_cookie;
use super::login::{LoginTemplate, DEFAULT_LOGIN_LOCALE};
use super::realm_resolution::{
    internal_error_response, resolve_for_source, PreAuthRealm, RealmSource,
};
use super::register::registration_enabled;
use super::verify_email::{render_link_confirm, LinkConfirmCopy, LinkConfirmForm};

const MAGIC_LINK_COPY: LinkConfirmCopy = LinkConfirmCopy {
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
        None => magic_link_expired(state, headers, &realm, &action_prefix),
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

fn magic_link_expired(
    state: &WebState,
    headers: &HeaderMap,
    realm: &Realm,
    action_prefix: &str,
) -> Response {
    let token = super::auth::PageToken::of(state, headers);
    let mut tmpl = LoginTemplate::new(
        Some(
            "This sign-in link has expired or has already been used. \
             Request a new one."
                .to_string(),
        ),
        None,
        action_prefix,
        registration_enabled(realm),
        DEFAULT_LOGIN_LOCALE,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    tmpl.new_magic_link_url = Some(format!("{action_prefix}/login"));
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

    let expired =
        |state: &Arc<WebState>| magic_link_expired(state, headers, &realm, &action_prefix);

    let Some(token) = token.filter(|t| !t.trim().is_empty()) else {
        return expired(&state);
    };

    let session_ctx = SessionContext {
        sign_in: crate::identity::SignInMethod::Inbox,
        ..build_session_context(headers, peer_addr, &state.trusted_proxies)
    };
    let identity = state.identity_for(&session_ctx);
    let crate::identity::MagicLinkSignIn {
        user_id,
        access_generation,
    } = match identity.redeem_magic_link(realm.id(), &token).await {
        Ok(sign_in) => sign_in,
        Err(e) => {
            tracing::debug!(error = %e, "magic_link: redemption rejected");
            return expired(&state);
        }
    };

    let secure = state.is_secure_request(headers);

    let user = match state.identity.get_user(realm.id(), &user_id) {
        Ok(Some(u)) => u,
        Ok(None) => return expired(&state),
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: user lookup failed");
            return internal_error_response();
        }
    };
    let waiting =
        super::super::confirm_link::link_waiting_for(&state, headers, realm.name(), &user_id).await;
    let first = super::auth::FirstFactor::Inbox;
    match super::second_factor::second_factor_step(&state, &realm, &user, first).await {
        Ok(Some(step)) => {
            return super::second_factor::redirect_to_second_factor(
                &state,
                realm.id(),
                &user_id,
                step,
                first,
                access_generation,
                waiting.as_deref(),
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
        &state,
        realm.id(),
        &user_id,
        waiting.as_deref(),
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

    revoke_prior_session_cookie(&state.identity, headers, &state.cookie_secret).await;

    match start_magic_link_session(
        &state,
        &realm,
        &user_id,
        access_generation,
        &session_ctx,
        waiting.as_deref().unwrap_or("/ui"),
        secure,
    )
    .await
    {
        Ok(response) => response,
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: create_session failed");
            expired(&state)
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

    let IssuedCookies {
        session_cookie,
        csrf_cookie,
    } = issue_auth_cookies(&state.cookie_secret, realm.id(), session.id(), secure);
    state.set_current_realm(realm.id().clone());

    let mut response = Redirect::to(return_to).into_response();
    append_cookie(&mut response, &session_cookie);
    append_cookie(&mut response, &csrf_cookie);
    append_cookie(
        &mut response,
        &super::auth::last_realm_cookie(
            &super::auth::last_realm_value(&state.identity, realm.id()).await,
            secure,
        ),
    );
    Ok(response)
}
