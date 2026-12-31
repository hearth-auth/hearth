use std::sync::Arc;

use askama::Template;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::extract::{Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use data_encoding::BASE64URL_NOPAD;
use serde::Deserialize;

use super::auth::{
    cookie_value_from_headers, sanitize_return_to, spent_mfa_nonce_until, verify_csrf_form_field,
    NewSession, UiSession,
};
use super::handlers::append_cookie;
use super::link_token::keyed_binding;
use super::templates::{render, Flash};
use super::WebState;
use crate::core::{ct_eq_secret_str, FormSecret, RealmId, SessionId, UserId};
use crate::identity::client_metadata::parse_client_id;
use crate::identity::SignedIn;

pub const TICKET_HEADER: &str = "x-passkey-ticket";

const PAGE: &str = "/ui/passkey-prompt";
const OWED_COOKIE: &str = "hearth_ui_passkey_prompt";
const OWED_PURPOSE: &str = "hearth-passkey-prompt";
const OWED_SECS: u32 = 300;
const TICKET_PURPOSE: &str = "hearth-passkey-ticket";

fn count(outcome: &str) {
    crate::metrics::metrics()
        .passkey_prompt_total
        .with_label_values(&[outcome])
        .inc();
}

fn owed_value(state: &WebState, session: &SessionId) -> String {
    let session = session.as_uuid().to_string();
    keyed_binding(&state.cookie_secret, OWED_PURPOSE, &session)
}

fn owed_cookie(value: &str, max_age: u32, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{OWED_COOKIE}={value}; HttpOnly; Path={PAGE}; SameSite=Lax; Max-Age={max_age}{secure_attr}"
    )
}

async fn is_due(state: &WebState, realm: &RealmId, user: &UserId, signed_in: SignedIn) -> bool {
    match state
        .identity
        .passkey_prompt_due(realm, user, signed_in)
        .await
    {
        Ok(due) => due,
        Err(e) => {
            tracing::warn!(error = %e, "passkey prompt: the check failed; continuing without it");
            false
        }
    }
}

fn next_page(resp: &Response) -> Option<String> {
    let headers = resp.headers();
    let target = match headers.get(header::LOCATION) {
        Some(location) => location.to_str().ok()?,
        None => headers
            .get(header::REFRESH)?
            .to_str()
            .ok()?
            .strip_prefix("0;url=")?,
    };
    sanitize_return_to(target)
}

async fn app_will_ask_for_a_second_factor(
    state: &WebState,
    realm: &RealmId,
    user: &UserId,
    signed_in: SignedIn,
    target: &str,
) -> bool {
    let Some((path, query)) = target.split_once('?') else {
        return false;
    };
    if !path.ends_with("/authorize") || signed_in.proof.satisfies_mfa_required() {
        return false;
    }
    let client = form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "client_id")
        .and_then(|(_, id)| parse_client_id(&id));
    let required = state
        .identity
        .effective_mfa_requirement(realm, user, client.as_ref())
        .await;
    required.unwrap_or(true)
}

pub(super) async fn offer_after_sign_in(
    State(state): State<Arc<WebState>>,
    req: Request,
    next: Next,
) -> Response {
    let secure = state.is_secure_request(req.headers());
    let resp = next.run(req).await;
    let Some(NewSession { realm, session }) = resp.extensions().get::<NewSession>().cloned() else {
        return resp;
    };
    let Some(target) = next_page(&resp) else {
        return resp;
    };
    let Ok(Some(started)) = state.identity.get_session(&realm, &session) else {
        return resp;
    };
    let user = started.user_id();
    let signed_in = SignedIn::from(&started);
    if !is_due(&state, &realm, user, signed_in).await
        || app_will_ask_for_a_second_factor(&state, &realm, user, signed_in, &target).await
    {
        return resp;
    }
    count("shown");
    let mut offered = Redirect::to(&page_url(&target, false)).into_response();
    for cookie in resp.headers().get_all(header::SET_COOKIE) {
        offered
            .headers_mut()
            .append(header::SET_COOKIE, cookie.clone());
    }
    let owed = owed_value(&state, &session);
    append_cookie(&mut offered, &owed_cookie(&owed, OWED_SECS, secure));
    offered
}

pub(super) fn page_url(return_to: &str, failed: bool) -> String {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.append_pair("return_to", return_to);
    if failed {
        query.append_pair("failed", "1");
    }
    format!("{PAGE}?{}", query.finish())
}

fn leave(return_to: &str, secure: bool) -> Response {
    let target = sanitize_return_to(return_to).unwrap_or_else(|| "/ui".to_string());
    let mut resp = Redirect::to(&target).into_response();
    append_cookie(&mut resp, &owed_cookie("", 0, secure));
    resp
}

fn ticket_mac(state: &WebState, session: &UiSession, nonce: &str) -> String {
    let bound = format!(
        "{}|{}|{nonce}",
        session.realm_id.as_uuid(),
        session.session_id.as_uuid()
    );
    keyed_binding(&state.cookie_secret, TICKET_PURPOSE, &bound)
}

fn issue_ticket(state: &WebState, session: &UiSession) -> Option<FormSecret> {
    let mut nonce = [0u8; 32];
    SystemRandom::new().fill(&mut nonce).ok()?;
    let nonce = BASE64URL_NOPAD.encode(&nonce);
    let mac = ticket_mac(state, session, &nonce);
    Some(FormSecret::new(format!("{nonce}.{mac}")))
}

pub(super) async fn takes_ticket(
    state: &WebState,
    session: &UiSession,
    headers: &HeaderMap,
) -> bool {
    let ticket = headers.get(TICKET_HEADER).and_then(|v| v.to_str().ok());
    let Some((nonce, mac)) = ticket.and_then(|t| t.split_once('.')) else {
        return false;
    };
    if !ct_eq_secret_str(&ticket_mac(state, session, nonce), mac)
        || !is_due(
            state,
            &session.realm_id,
            &session.user_id,
            session.signed_in(),
        )
        .await
    {
        return false;
    }
    let spent_until = spent_mfa_nonce_until(state.clock.now());
    match state
        .identity
        .redeem_mfa_nonce(
            &session.realm_id,
            &format!("passkey-ticket:{nonce}"),
            spent_until,
        )
        .await
    {
        Ok(first_use) => first_use,
        Err(e) => {
            tracing::warn!(error = %e, "passkey prompt: spending a ticket failed");
            false
        }
    }
}

#[derive(Template)]
#[template(path = "ui/passkey_prompt.html")]
struct PasskeyPromptTemplate {
    ticket: FormSecret,
    return_to: String,
    retry_url: String,
    code_url: Option<String>,
    failed: bool,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Deserialize)]
pub struct PromptQuery {
    #[serde(default)]
    return_to: String,
    #[serde(default)]
    failed: Option<String>,
}

pub async fn page(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    headers: HeaderMap,
    Query(query): Query<PromptQuery>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    let owed = cookie_value_from_headers(&headers, OWED_COOKIE)
        .is_some_and(|v| ct_eq_secret_str(&owed_value(&state, &session.session_id), v));
    if !owed
        || !is_due(
            &state,
            &session.realm_id,
            &session.user_id,
            session.signed_in(),
        )
        .await
    {
        return leave(&query.return_to, secure);
    }
    let Some(ticket) = issue_ticket(&state, &session) else {
        return leave(&query.return_to, secure);
    };
    let code_url = super::account::before_passkey(&state, &session, &query.return_to).await;
    let mut resp = render(&PasskeyPromptTemplate {
        ticket,
        code_url,
        retry_url: page_url(&query.return_to, true),
        return_to: query.return_to,
        failed: query.failed.is_some(),
        chrome: false,
        active: "",
        user_email: Some(session.label()),
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: session.csrf,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    });
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Enrolled,
    Dismissed,
    Unsupported,
}

#[derive(Deserialize)]
pub struct PromptForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    return_to: String,
    outcome: Outcome,
}

pub async fn submit(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    headers: HeaderMap,
    Form(form): Form<PromptForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    match form.outcome {
        Outcome::Dismissed => {
            count("dismissed");
            if let Err(e) = state
                .identity
                .dismiss_passkey_prompt(&session.realm_id, &session.user_id)
                .await
            {
                tracing::warn!(error = %e, "passkey prompt: \"Not now\" was not kept");
            }
        }
        Outcome::Enrolled => count("enrolled"),
        Outcome::Unsupported => count("unsupported"),
    }
    leave(&form.return_to, state.is_secure_request(&headers))
}
