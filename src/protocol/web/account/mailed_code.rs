use std::sync::Arc;

use axum::extract::{Form, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::identity::{MailedCodeUse, StepUpError};
use crate::protocol::step_up::require_mailed_code;

use super::super::auth::{verify_csrf_form_field, UiSession};
use super::super::mailed_code::{check, send, MailedCodeForm, MailedCodePage};
use super::super::{handlers, handlers_common, passkey_prompt, WebState};
use super::{email::PAGE as EMAIL_PAGE, TOTP_PAGE};

pub(super) const PAGE: &str = "/ui/account/mailed-code";
const FOR_TOTP: &str = "?next=totp";
const FOR_EMAIL: &str = "?next=email";

#[derive(Debug, Default, Deserialize)]
pub struct NextPage {
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    return_to: String,
}

impl NextPage {
    fn url(&self) -> String {
        match self.next.as_deref() {
            Some("totp") => TOTP_PAGE.to_string(),
            Some("email") => EMAIL_PAGE.to_string(),
            Some("passkey") => passkey_prompt::page_url(&self.return_to, false),
            _ => "/ui/account".to_string(),
        }
    }

    fn query(&self) -> String {
        match self.next.as_deref() {
            Some("totp") => FOR_TOTP.to_string(),
            Some("email") => FOR_EMAIL.to_string(),
            Some("passkey") => for_passkey(&self.return_to),
            _ => String::new(),
        }
    }
}

fn for_passkey(return_to: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("next", "passkey")
        .append_pair("return_to", return_to)
        .finish();
    format!("?{query}")
}

#[derive(Debug, Deserialize)]
pub struct SendForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

pub(super) async fn owed(state: &Arc<WebState>, session: &UiSession) -> Result<(), StepUpError> {
    require_mailed_code(
        &state.identity,
        state.email.as_ref(),
        &session.realm_id,
        &session.user_id,
        session.signed_in(),
    )
    .await
}

pub(in crate::protocol::web) async fn before_passkey(
    state: &Arc<WebState>,
    session: &UiSession,
    return_to: &str,
) -> Option<String> {
    let owed = owed(state, session).await.is_err();
    owed.then(|| format!("{PAGE}{}", for_passkey(return_to)))
}

pub(super) async fn before_totp(state: &Arc<WebState>, session: &UiSession) -> Option<Response> {
    before(state, session, FOR_TOTP).await
}

pub(super) async fn before_new_address(
    state: &Arc<WebState>,
    session: &UiSession,
) -> Option<Response> {
    before(state, session, FOR_EMAIL).await
}

async fn before(state: &Arc<WebState>, session: &UiSession, query: &str) -> Option<Response> {
    match owed(state, session).await {
        Ok(()) => None,
        Err(StepUpError::MailedCodeRequired) => {
            Some(Redirect::to(&format!("{PAGE}{query}")).into_response())
        }
        Err(_) => Some(handlers_common::server_error()),
    }
}

async fn page(
    state: &Arc<WebState>,
    session: &UiSession,
    next: &NextPage,
) -> Result<MailedCodePage, Response> {
    match owed(state, session).await {
        Ok(()) => return Err(Redirect::to(&next.url()).into_response()),
        Err(StepUpError::MailedCodeRequired) => {}
        Err(_) => return Err(handlers_common::server_error()),
    }
    let (email, csrf) = (&session.user_email, session.csrf.clone());
    let first = MailedCodePage::before_first_factor(state, PAGE, &next.query(), email, csrf);
    let purpose = match next.next.as_deref() {
        Some("email") => "This protects your account before its address changes.",
        _ => first.purpose,
    };
    Ok(MailedCodePage {
        label: "Your account",
        chrome: true,
        active: "account",
        user_email: session.own_email(),
        is_admin: handlers::is_admin(state, session),
        purpose,
        ..first
    })
}

pub async fn mailed_code_page(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Query(next): Query<NextPage>,
) -> Response {
    match page(&state, &session, &next).await {
        Ok(page) => page.show(),
        Err(response) => response,
    }
}

pub async fn mailed_code_send(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Query(next): Query<NextPage>,
    Form(form): Form<SendForm>,
) -> Response {
    if let Err(response) = verify_csrf_form_field(&session, &form.csrf) {
        return response;
    }
    let page = match page(&state, &session, &next).await {
        Ok(page) => page,
        Err(response) => return response,
    };
    match send(
        &state,
        &session.realm_id,
        &session.user_email,
        MailedCodeUse::Address,
    )
    .await
    {
        Ok(nonce) => page.enter(&nonce, None),
        Err(refusal) => page.refused(&refusal),
    }
}

pub async fn mailed_code_verify(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Query(next): Query<NextPage>,
    Form(form): Form<MailedCodeForm>,
) -> Response {
    if let Err(response) = verify_csrf_form_field(&session, &form.csrf) {
        return response;
    }
    let page = match page(&state, &session, &next).await {
        Ok(page) => page,
        Err(response) => return response,
    };
    let (realm, user) = (&session.realm_id, &session.user_id);
    let ip = session.client_ip.as_deref();
    let checked = check(
        &state,
        realm,
        user,
        &session.user_email,
        MailedCodeUse::Address,
        &form,
        ip,
    )
    .await;
    if let Err(refusal) = checked {
        return page.enter(&form.nonce, Some(refusal));
    }
    let recorded = state
        .identity
        .record_mailed_code(realm, &session.session_id)
        .await;
    match recorded {
        Ok(()) => Redirect::to(&next.url()).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "account: mailed code not recorded");
            handlers_common::server_error()
        }
    }
}
