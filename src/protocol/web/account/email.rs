use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::identity::email::{LinkEmail, OutboundCheck, SignInChange};
use crate::identity::IdentityError;
use crate::protocol::sign_in_change_mail::{notify_address, notify_sign_in_change};

use super::super::auth::{
    last_realm_value, login_url_for_realm, verify_csrf_form_field, UiSession,
};
use super::super::handlers::{
    self, internal_error_response, link_refused, render_link_confirm, resolve_for_source,
    LinkConfirmCopy, LinkConfirmForm, PreAuthRealm, RealmSource,
};
use super::super::templates::{render, Flash};
use super::super::{link_token, WebState};
use super::step_up::{self, ProofFields, StepUpView};

const PAGE: &str = "/ui/account/email";

const SENT: &str = "If this address can be used, a link is on its way to it. Your address changes \
     when you open the link, within 24 hours.";

const COPY: LinkConfirmCopy = LinkConfirmCopy {
    heading: "Confirm your new address",
    message: "From now on you sign in with this address. You are signed out on all devices.",
    button_label: "Change address",
};

#[derive(Template)]
#[template(path = "ui/account/email.html")]
struct EmailPage {
    address: String,
    managed: bool,
    can_mail: bool,
    error: Option<String>,
    step_up: StepUpView,
    chrome: bool,
    active: &'static str,
    narrow: bool,
    is_admin: bool,
    user_email: Option<String>,
    flash: Option<Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

async fn page(
    state: &Arc<WebState>,
    session: &UiSession,
    error: Option<String>,
    flash: Option<Flash>,
) -> Response {
    let directory = state
        .identity
        .get_scim_external_id(&session.realm_id, &session.user_id)
        .await;
    let managed = match directory {
        Ok(external_id) => external_id.is_some(),
        Err(e) => {
            tracing::warn!(error = %e, "email change: directory lookup failed");
            return internal_error_response();
        }
    };
    render(&EmailPage {
        address: session.user_email.clone(),
        managed,
        can_mail: state.email.is_some(),
        error,
        step_up: StepUpView::load(state, session, PAGE).await,
        chrome: true,
        active: "account",
        narrow: true,
        is_admin: handlers::is_admin(state, session),
        user_email: Some(session.user_email.clone()),
        flash,
        csrf: session.csrf.clone(),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub async fn email_page(State(state): State<Arc<WebState>>, session: UiSession) -> Response {
    page(&state, &session, None, None).await
}

#[derive(Deserialize)]
pub struct ChangeEmailForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub new_email: String,
    #[serde(flatten)]
    pub proof: ProofFields,
}

pub async fn email_submit(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    headers: HeaderMap,
    Form(form): Form<ChangeEmailForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let proof = form.proof.into_proof(&state.public_origin_str(&headers));
    if let Err(e) = step_up::verify(&state, &session, proof).await {
        return step_up::refused(page(&state, &session, Some(e.to_string()), None).await, &e);
    }
    let (realm_id, user_id) = (&session.realm_id, &session.user_id);
    if state.email.is_none() {
        return page(&state, &session, None, None).await;
    }
    let asked = state
        .identity_as(&session)
        .initiate_email_change(realm_id, user_id, &form.new_email)
        .await;
    match asked {
        Ok(token) => mail_link(&state, &session, form.new_email.trim(), &token).await,
        Err(IdentityError::DuplicateEmail | IdentityError::EmailReserved) => {}
        Err(IdentityError::InvalidInput { reason }) => {
            let mut refusal = page(&state, &session, Some(reason), None).await;
            *refusal.status_mut() = StatusCode::BAD_REQUEST;
            return refusal;
        }
        Err(IdentityError::RateLimited) => {
            let why = "Too many requests to change the address. Try again in an hour.";
            let mut refusal = page(&state, &session, Some(why.to_string()), None).await;
            *refusal.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            return refusal;
        }
        Err(e) => {
            tracing::warn!(error = %e, "email change: could not be started");
            return internal_error_response();
        }
    }
    notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        realm_id,
        user_id,
        SignInChange::EmailAsked,
    )
    .await;
    page(&state, &session, None, Some(Flash::success(SENT))).await
}

async fn mail_link(state: &Arc<WebState>, session: &UiSession, to: &str, token: &str) {
    let Some(email) = &state.email else {
        return;
    };
    let realm_id = &session.realm_id;
    let realm = state.identity.get_realm(realm_id).await.ok().flatten();
    let login = login_url_for_realm(Some(&last_realm_value(&state.identity, realm_id).await));
    let prefix = login.trim_end_matches("/login");
    let base = state.public_base_url();
    email.send_email_change_off_request_path(
        OutboundCheck {
            guards: Arc::clone(&state.abuse_guards),
            audit: Arc::clone(&state.audit),
            realm_id: realm_id.clone(),
        },
        LinkEmail {
            recipient: to.to_owned(),
            url: format!("{base}{prefix}/change-email?token={token}"),
            branding: realm.and_then(|realm| realm.config().email_branding.clone()),
            stored: None,
        },
    );
}

fn link_over(state: &WebState) -> Response {
    let message = "This link is no longer valid, and your address was not changed. To try again, \
        sign in and open your account page.";
    let page = link_refused(
        state,
        "Link expired or already used",
        message,
        StatusCode::GONE,
    );
    link_token::mark_spent(page)
}

pub async fn change_link(
    State(state): State<Arc<WebState>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
) -> Response {
    link_page(&state, RealmSource::Path(Some(realm)), &headers).await
}

pub async fn admin_change_link(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    link_page(&state, RealmSource::Admin, &headers).await
}

pub async fn change_link_submit(
    State(state): State<Arc<WebState>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    change(&state, RealmSource::Path(Some(realm)), &headers, &form).await
}

pub async fn admin_change_link_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    change(&state, RealmSource::Admin, &headers, &form).await
}

async fn link_page(state: &Arc<WebState>, source: RealmSource, headers: &HeaderMap) -> Response {
    let PreAuthRealm {
        realm,
        action_prefix,
    } = match resolve_for_source(state, source, false).await {
        Ok(resolved) => resolved,
        Err(resp) => return resp,
    };
    let Some(token) = link_token::read(headers) else {
        return link_over(state);
    };
    render_link_confirm(
        state,
        headers,
        &token,
        COPY,
        format!("{action_prefix}/change-email"),
        state.realm_theme_url_for(realm.id()),
        true,
    )
}

async fn change(
    state: &Arc<WebState>,
    source: RealmSource,
    headers: &HeaderMap,
    form: &LinkConfirmForm,
) -> Response {
    let PreAuthRealm {
        realm,
        action_prefix,
    } = match resolve_for_source(state, source, true).await {
        Ok(resolved) => resolved,
        Err(resp) => return resp,
    };
    let token = link_token::confirmed_token(state, headers, &form.link_binding, &form.csrf, true);
    let Some(token) = token else {
        return link_over(state);
    };
    let changed = state
        .identity
        .confirm_email_change(realm.id(), &token)
        .await;
    let changed = match changed {
        Ok(changed) => changed,
        Err(
            IdentityError::EmailChangeTokenInvalid
            | IdentityError::DuplicateEmail
            | IdentityError::EmailReserved
            | IdentityError::InvalidInput { .. },
        ) => return link_over(state),
        Err(e) => {
            tracing::error!(error = %e, "email change: the link could not be used");
            return internal_error_response();
        }
    };
    notify_address(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        realm.id(),
        changed.user.id(),
        changed.old_email,
        SignInChange::Email,
    )
    .await;
    let login = format!("{action_prefix}/login?notice=email_changed");
    link_token::mark_spent(Redirect::to(&login).into_response())
}
