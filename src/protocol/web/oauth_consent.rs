use std::collections::BTreeSet;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{ClientId, RealmId, Timestamp, UserId};
use crate::identity::client_metadata::{parse_client_id, url_host};
use crate::identity::oidc::{has_csrf_protection, ApplicationStatus, NO_CSRF_PROTECTION};
use crate::identity::OAuthClient;
use crate::identity::{
    canonicalize_scopes, IdentityError, MfaProof, PendingAuthorizationRequest, ResponseMode,
    SignInMethod,
};
use crate::rbac::tool_permissions::{
    parse_tool_permission, parse_toolgroup_permission, ToolPermissionKind,
};

use super::auth::{CookieSecret, UiSession};
use super::authorize_gate::{
    issue_code, parse_method, parse_response_mode, run_authorize_gates, AuthorizeParams, Gate,
};
use super::handlers::append_cookie;
use super::handlers_common;
use super::templates::render;
use super::WebState;

pub const CONSENT_TICKET_COOKIE: &str = "hearth_ui_oauth_ticket";

pub const CONSENT_TICKET_TTL_SECS: i64 = 600;

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub response_type: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: String,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub max_age: Option<String>,
    #[serde(default)]
    pub id_token_hint: Option<String>,
    #[serde(default)]
    pub response_mode: Option<String>,
    #[serde(default)]
    pub request: Option<String>,
    #[serde(default)]
    pub request_uri: Option<String>,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
}

struct ConsentScopeRow {
    name: String,
    already_granted: bool,
    tools: Vec<String>,
}

#[derive(Template)]
#[template(path = "ui/oauth/consent.html")]
struct ConsentTemplate {
    client_name: String,
    client_logo_url: Option<String>,
    client_host: Option<String>,
    return_host: String,
    scopes: Vec<ConsentScopeRow>,
    ticket: String,
    csrf: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn authorize_get(
    State(state): State<Arc<WebState>>,
    session: Result<UiSession, Response>,
    headers: axum::http::HeaderMap,
    axum::extract::RawQuery(raw_query): axum::extract::RawQuery,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let (realm, session) = match session {
        Ok(session) => (session.realm_id.clone(), Ok(session)),
        Err(answer) => match signed_out_realm(&state, &headers, &q).await {
            Some(realm) => (realm, Err(network_refusal(answer))),
            None => return answer,
        },
    };
    let raw_query = raw_query.unwrap_or_default();
    authorize_get_impl(&state, session, &realm, &q, &raw_query, &headers).await
}

pub async fn authorize_get_scoped(
    State(state): State<Arc<WebState>>,
    session: Result<UiSession, Response>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    axum::extract::RawQuery(raw_query): axum::extract::RawQuery,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let realm = match state.identity.get_realm_by_name(&realm_name).await {
        Ok(Some(realm)) => realm,
        Ok(None) => return handlers_common::not_found("Realm not found"),
        Err(e) => return handlers_common::lookup_failed(&e),
    };
    let cookie_realm = realm_of_session_cookie(&state, &headers).await;
    let same_realm = cookie_realm.is_some_and(|r| r.id() == realm.id());
    let session = match session {
        Ok(session) if &session.realm_id == realm.id() => Ok(session),
        Err(answer) if same_realm => Err(network_refusal(answer)),
        _ => Err(None),
    };
    let raw_query = raw_query.unwrap_or_default();
    authorize_get_impl(&state, session, realm.id(), &q, &raw_query, &headers).await
}

async fn realm_of_session_cookie(
    state: &WebState,
    headers: &axum::http::HeaderMap,
) -> Option<crate::identity::Realm> {
    let cookie = super::auth::cookie_value_from_headers(headers, super::auth::SESSION_COOKIE)?;
    let (_, realm) = super::auth::parse_session_cookie(&state.cookie_secret, cookie)?;
    state.identity.get_realm(&realm).await.ok().flatten()
}

async fn signed_out_realm(
    state: &Arc<WebState>,
    headers: &axum::http::HeaderMap,
    q: &AuthorizeQuery,
) -> Option<RealmId> {
    let client_id = parse_client_id(&q.client_id)?;
    let last_used = super::auth::cookie_value_from_headers(headers, super::auth::LAST_REALM_COOKIE)
        .filter(|name| !name.is_empty());
    let last_used = super::realm_resolver::resolve(state, last_used).await.ok();
    let of_session = realm_of_session_cookie(state, headers).await;
    for realm in [of_session, last_used].into_iter().flatten() {
        let client = state.identity.get_client(realm.id(), &client_id).await;
        if client.is_ok_and(|c| c.is_some())
            || names_a_metadata_document(state, realm.id(), q).await
        {
            return Some(realm.id().clone());
        }
    }
    None
}

fn network_refusal(answer: Response) -> Option<Response> {
    (answer.status() == axum::http::StatusCode::FORBIDDEN).then_some(answer)
}

async fn names_a_metadata_document(
    state: &Arc<WebState>,
    realm: &RealmId,
    q: &AuthorizeQuery,
) -> bool {
    url_host(&q.client_id).is_some() && accepts_metadata_documents(state, realm).await
}

async fn accepts_metadata_documents(state: &Arc<WebState>, realm: &RealmId) -> bool {
    matches!(
        state.identity.get_realm(realm).await,
        Ok(Some(realm)) if realm.config().client_id_metadata_documents
    )
}

async fn metadata_client(
    state: &Arc<WebState>,
    realm: &RealmId,
    user: &UserId,
    url: &str,
) -> Result<OAuthClient, Response> {
    let http = state.outgoing_http();
    match state
        .identity
        .client_of_metadata_document(realm, user, url, &http)
        .await
    {
        Ok(client) => Ok(client),
        Err(IdentityError::InvalidInput { reason }) => Err(handlers_common::bad_request(&reason)),
        Err(IdentityError::RateLimited) => Err(handlers_common::bad_request(
            "too many new applications were opened; try again in ten minutes",
        )),
        Err(e) => {
            tracing::warn!(error = %e, "client metadata document: the client was not stored");
            Err(handlers_common::server_error())
        }
    }
}

async fn send_to_sign_in(
    state: &Arc<WebState>,
    realm: &RealmId,
    params: &AuthorizeParams,
    raw_query: &str,
    now: Timestamp,
) -> Response {
    if params.prompt != "none" {
        return super::reauthentication::sign_in_redirect(state, realm, raw_query, now).await;
    }
    let error_return = ErrorReturn {
        redirect_uri: &params.redirect_uri,
        state: &params.state,
        response_mode: params.response_mode.as_ref(),
    };
    authorization_error_redirect(
        state,
        realm,
        &error_return,
        "login_required",
        "the user is not signed in",
    )
    .await
}

async fn contradictory_prompt(
    state: &Arc<WebState>,
    realm: &RealmId,
    params: &AuthorizeParams,
) -> Response {
    let error_return = ErrorReturn {
        redirect_uri: &params.redirect_uri,
        state: &params.state,
        response_mode: params.response_mode.as_ref(),
    };
    authorization_error_redirect(
        state,
        realm,
        &error_return,
        "invalid_request",
        "prompt=none cannot be combined with another value",
    )
    .await
}

async fn refuse_another_user(
    state: &Arc<WebState>,
    realm: &RealmId,
    session: &UiSession,
    params: &AuthorizeParams,
) -> Option<Response> {
    let hint = params.id_token_hint.as_deref().filter(|h| !h.is_empty())?;
    if params.prompt != "none" {
        return None;
    }
    let hinted = state.identity.id_token_subject(realm, hint).await;
    if hinted.is_ok_and(|user| user == session.user_id) {
        return None;
    }
    super::authorize_gate::refuse_if_silent(
        state,
        realm,
        &session.user_id,
        params,
        "login_required",
        "the user of id_token_hint is not signed in",
    )
    .await
}

async fn authorize_get_impl(
    state: &Arc<WebState>,
    session: Result<UiSession, Option<Response>>,
    realm: &RealmId,
    q: &AuthorizeQuery,
    raw_query: &str,
    headers: &axum::http::HeaderMap,
) -> Response {
    let now = state.clock.now();
    let (session, refused) = match session {
        Ok(session) => (Some(session), None),
        Err(refused) => (None, refused),
    };
    if session.is_none()
        && q.prompt != "none"
        && q.request.is_none()
        && q.request_uri.is_none()
        && names_a_metadata_document(state, realm, q).await
    {
        return match refused {
            Some(page) => page,
            None => super::reauthentication::sign_in_redirect(state, realm, raw_query, now).await,
        };
    }
    let (mut params, max_age) =
        match authorize_params(state, realm, q, session.as_ref().map(|s| &s.user_id)).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    if crate::identity::oidc::prompt_contradicts_itself(&params.prompt) {
        return contradictory_prompt(state, realm, &params).await;
    }
    params.prompt = params.prompt.trim().to_string();
    let single_use = (q.request.is_some() || q.request_uri.is_some())
        .then(|| super::reauthentication::plain_query(&params, max_age.as_deref()));
    let raw_query = single_use.as_deref().unwrap_or(raw_query);
    let Some(ref session) = session else {
        if let Some(page) = refused.filter(|_| params.prompt != "none") {
            return page;
        }
        return send_to_sign_in(state, realm, &params, raw_query, now).await;
    };
    params.mfa_proof = session.mfa_proof;
    params.sign_in = session.sign_in;
    params.session_id = Some(session.session_id.clone());
    params.resume = Some(raw_query.to_string());
    params.browser_address.clone_from(&session.client_ip);
    let Ok(freshness) =
        super::reauthentication::SignInFreshness::parse(&params.prompt, max_age.as_deref())
    else {
        return super::reauthentication::invalid_max_age(state, realm, &params).await;
    };
    if let Some(refusal) = refuse_another_user(state, realm, session, &params).await {
        return refusal;
    }
    if let Some(resp) = super::reauthentication::reauthentication_gate(
        state, realm, session, &params, freshness, raw_query, now,
    )
    .await
    {
        return resp;
    }
    if let Some(refusal) =
        super::authorize_gate::mfa_use_gate(state, realm, &session.user_id, &params).await
    {
        return refusal;
    }
    run_authorize_gates(
        state,
        realm,
        &session.user_id,
        &params,
        Gate::RequiredActions,
        params.amr_values(),
        state.is_secure_request(headers),
        now,
    )
    .await
}

async fn authorize_params(
    state: &Arc<WebState>,
    realm: &RealmId,
    q: &AuthorizeQuery,
    user: Option<&UserId>,
) -> Result<(AuthorizeParams, Option<String>), Response> {
    if q.request.is_some() && q.request_uri.is_some() {
        return Err(handlers_common::bad_request(
            "request and request_uri must not be used together",
        ));
    }
    if let Some(ref request_uri) = q.request_uri {
        let (params, max_age) = par_params(state, realm, q, request_uri).await?;
        let client_id = params.client_id.as_uuid().to_string();
        let client = current_client(state, realm, user, &client_id).await?;
        if !client.accepts_redirect_uri(&params.redirect_uri) {
            return Err(handlers_common::bad_request("invalid redirect_uri"));
        }
        return Ok((params, max_age));
    }

    let client = current_client(state, realm, user, &q.client_id).await?;

    if let Some(ref request_jwt) = q.request {
        return jar_params(state, realm, &client, request_jwt).await;
    }
    let params = plain_params(state, realm, &client, q).await?;
    Ok((params, q.max_age.clone()))
}

async fn current_client(
    state: &Arc<WebState>,
    realm: &RealmId,
    user: Option<&UserId>,
    named: &str,
) -> Result<OAuthClient, Response> {
    let Some(client_id) = parse_client_id(named) else {
        return Err(handlers_common::bad_request("invalid client_id"));
    };
    let mut client = match state.identity.get_client(realm, &client_id).await {
        Ok(client) => client,
        Err(e) => {
            tracing::warn!(error = %e, "authorize_get: get_client failed");
            return Err(handlers_common::server_error());
        }
    };
    let document = match &client {
        Some(client) => client.metadata_url().map(str::to_string),
        None => url_host(named).map(|_| named.to_string()),
    };
    if let Some(url) = document {
        if let Some(user) = user {
            client = Some(metadata_client(state, realm, user, &url).await?);
        } else if !accepts_metadata_documents(state, realm).await {
            client = None;
        }
    }
    client
        .filter(|c| c.status() == ApplicationStatus::Active)
        .ok_or_else(|| handlers_common::bad_request("unknown client"))
}

fn address_host(address: &str) -> String {
    address
        .parse::<axum::http::Uri>()
        .ok()
        .and_then(|uri| uri.host().map(ToString::to_string))
        .unwrap_or_else(|| address.to_string())
}

async fn plain_params(
    state: &Arc<WebState>,
    realm: &RealmId,
    client: &crate::identity::OAuthClient,
    q: &AuthorizeQuery,
) -> Result<AuthorizeParams, Response> {
    let client_id = client.client_id();
    if q.response_type != "code" {
        return Err(handlers_common::bad_request("response_type must be 'code'"));
    }
    if !has_csrf_protection(&q.state, Some(&q.code_challenge), Some(&q.nonce)) {
        return Err(handlers_common::bad_request(NO_CSRF_PROTECTION));
    }
    if !client.accepts_redirect_uri(&q.redirect_uri) {
        return Err(handlers_common::bad_request("invalid redirect_uri"));
    }

    let Some(response_mode) = parse_response_mode(q.response_mode.as_deref()) else {
        return Err(authorization_error_redirect(
            state,
            realm,
            &ErrorReturn {
                redirect_uri: &q.redirect_uri,
                state: &q.state,
                response_mode: None,
            },
            "invalid_request",
            "unsupported_response_mode",
        )
        .await);
    };
    let error_return = ErrorReturn {
        redirect_uri: &q.redirect_uri,
        state: &q.state,
        response_mode: response_mode.as_ref(),
    };

    let Some(code_challenge_method) = parse_method(&q.code_challenge_method) else {
        return Err(authorization_error_redirect(
            state,
            realm,
            &error_return,
            "invalid_request",
            "unsupported code_challenge_method",
        )
        .await);
    };

    if q.code_challenge.is_empty() && (client.pkce_required() || code_challenge_method.is_some()) {
        return Err(authorization_error_redirect(
            state,
            realm,
            &error_return,
            "invalid_request",
            "PKCE is required: send code_challenge with code_challenge_method=S256",
        )
        .await);
    }

    let resource = match q.resource.as_deref().filter(|r| !r.is_empty()) {
        None => None,
        Some(r) => match state.identity.canonical_protected_resource(realm, r).await {
            Ok(canonical) => Some(canonical),
            Err(IdentityError::InvalidTarget { .. }) => {
                return Err(authorization_error_redirect(
                    state,
                    realm,
                    &error_return,
                    "invalid_target",
                    "resource is not a registered protected resource",
                )
                .await);
            }
            Err(e) => {
                tracing::warn!(error = %e, "authorize_get: resource lookup failed");
                return Err(handlers_common::server_error());
            }
        },
    };

    Ok(AuthorizeParams {
        dpop_jkt: q.dpop_jkt.clone().filter(|j| !j.is_empty()),
        client_id: client_id.clone(),
        redirect_uri: q.redirect_uri.clone(),
        scope: q.scope.clone(),
        state: q.state.clone(),
        code_challenge: optional(&q.code_challenge),
        code_challenge_method,
        nonce: optional(&q.nonce),
        prompt: q.prompt.clone(),
        id_token_hint: q.id_token_hint.clone(),
        response_mode,
        resource,
        organization: q.organization.clone().filter(|o| !o.is_empty()),
        mfa_proof: MfaProof::None,
        sign_in: SignInMethod::Unknown,
        session_id: None,
        resume: None,
        browser_address: None,
    })
}

async fn par_params(
    state: &Arc<WebState>,
    realm: &RealmId,
    q: &AuthorizeQuery,
    request_uri: &str,
) -> Result<(AuthorizeParams, Option<String>), Response> {
    let stored = match state.identity.consume_par(realm, request_uri).await {
        Ok(s) => s,
        Err(IdentityError::InvalidPushedAuthorizationRequest) => {
            return Err(handlers_common::bad_request(
                "invalid or expired request_uri",
            ));
        }
        Err(e) => {
            tracing::warn!(error = %e, "consume_par failed in authorize_get_impl");
            return Err(handlers_common::server_error());
        }
    };

    if !q.client_id.is_empty() {
        let Some(q_client) = parse_client_id(&q.client_id) else {
            return Err(handlers_common::bad_request("invalid client_id"));
        };
        if q_client != stored.client_id {
            return Err(handlers_common::bad_request(
                "client_id mismatch with pushed authorization request",
            ));
        }
    }

    let Some(response_mode) = parse_response_mode(stored.response_mode.as_deref()) else {
        return Err(handlers_common::bad_request("unsupported response_mode"));
    };

    let resource = match stored.resource.as_deref() {
        None => None,
        Some(r) => Some(registered_resource_or_refusal(state, realm, r).await?),
    };

    let max_age = stored.max_age.map(|secs| secs.to_string());
    let params = AuthorizeParams {
        dpop_jkt: stored.dpop_jkt,
        client_id: stored.client_id,
        redirect_uri: stored.redirect_uri,
        scope: stored.scope,
        state: stored.state,
        code_challenge: stored.code_challenge,
        code_challenge_method: stored.code_challenge_method,
        nonce: stored.nonce,
        prompt: stored.prompt.unwrap_or_default(),
        id_token_hint: stored.id_token_hint,
        response_mode,
        resource,
        organization: stored.organization,
        mfa_proof: MfaProof::None,
        sign_in: SignInMethod::Unknown,
        session_id: None,
        resume: None,
        browser_address: None,
    };
    Ok((params, max_age))
}

fn pending_consent_key(
    pending: &PendingAuthorizationRequest,
) -> Option<crate::identity::ConsentKey> {
    let org_id = match pending.organization.as_deref() {
        None => None,
        Some(o) => Some(o.parse::<crate::core::OrganizationId>().ok()?),
    };
    let resource = match pending.resource.as_deref() {
        None => None,
        Some(r) => Some(crate::core::Uri::try_from(r.to_string()).ok()?),
    };
    Some(crate::identity::ConsentKey {
        user_id: pending.user_id.clone(),
        client_id: pending.client_id.clone(),
        org_id,
        resource,
    })
}

pub async fn consent_page(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    headers: axum::http::HeaderMap,
) -> Response {
    let Some(ticket_value) = read_ticket_cookie(&headers) else {
        return handlers_common::bad_request("no pending authorization");
    };
    let Some(ticket) =
        validate_ticket_cookie(&state.cookie_secret, &session.user_id, &ticket_value)
    else {
        return handlers_common::bad_request("consent ticket invalid");
    };

    let pending = match peek_pending(&state, &session.realm_id, &ticket).await {
        Ok(p) => p,
        Err(PeekErr::NotFound | PeekErr::Expired) => {
            return handlers_common::bad_request("consent ticket invalid")
        }
        Err(PeekErr::Storage) => return handlers_common::server_error(),
    };

    if pending.user_id != session.user_id {
        return handlers_common::bad_request("consent ticket invalid");
    }

    if pending.realm_id != session.realm_id {
        return handlers_common::bad_request("consent ticket invalid");
    }

    let client = match state
        .identity
        .get_client(&session.realm_id, &pending.client_id)
        .await
    {
        Ok(Some(c)) => c,
        Ok(None) => return handlers_common::bad_request("unknown client"),
        Err(_) => return handlers_common::server_error(),
    };
    let Some(key) = pending_consent_key(&pending) else {
        return handlers_common::bad_request("consent ticket invalid");
    };
    let existing = state
        .identity
        .get_consent(&session.realm_id, &key)
        .await
        .ok()
        .flatten();

    let rows: Result<Vec<ConsentScopeRow>, _> = pending
        .requested_scopes
        .iter()
        .map(|s| {
            let named = state.rbac.scope_definitions(
                &session.realm_id,
                std::slice::from_ref(s),
                key.resource.as_ref(),
            )?;
            Ok::<_, crate::rbac::RbacError>(ConsentScopeRow {
                name: s.clone(),
                already_granted: existing
                    .as_ref()
                    .is_some_and(|r| r.granted_scopes.iter().any(|g| g == s)),
                tools: named.iter().filter_map(|p| tool_label(p)).collect(),
            })
        })
        .collect();
    let Ok(scopes) = rows else {
        return handlers_common::server_error();
    };

    let admin = super::handlers::is_admin(state.as_ref(), &session);
    let tmpl = ConsentTemplate {
        client_name: client.client_name().to_string(),
        client_logo_url: client.client_logo_url().map(str::to_string),
        client_host: client.metadata_url().and_then(url_host).map(str::to_string),
        return_host: address_host(&pending.redirect_uri),
        scopes,
        ticket,
        csrf: session.csrf.clone(),
        chrome: true,
        active: "account",
        user_email: Some(session.user_email.clone()),
        is_admin: admin,
        narrow: true,
        flash: None,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    let mut resp = render(&tmpl);
    resp.headers_mut().insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static("frame-ancestors 'none'"),
    );
    resp
}

fn tool_label(permission: &str) -> Option<String> {
    let (label, kind) = if let Some((tool, kind)) = parse_tool_permission(permission) {
        (format!("Use the tool {tool}"), kind)
    } else {
        let (group, kind) = parse_toolgroup_permission(permission)?;
        (
            format!("Use every tool in the group {group}, also tools added later"),
            kind,
        )
    };
    match kind {
        ToolPermissionKind::Invoke => Some(label),
        ToolPermissionKind::InvokeWithApproval => {
            Some(format!("{label}, each time after an approval"))
        }
        ToolPermissionKind::Deny => None,
    }
}

struct ConsentSubmitForm {
    pub ticket: String,
    pub decision: String,
    pub scopes: Vec<String>,
    pub csrf: String,
}

fn parse_consent_form(body: &[u8]) -> ConsentSubmitForm {
    let mut ticket = String::new();
    let mut decision = String::new();
    let mut scopes: Vec<String> = Vec::new();
    let mut csrf = String::new();
    for (k, v) in form_urlencoded::parse(body) {
        match k.as_ref() {
            "ticket" => ticket = v.into_owned(),
            "decision" => decision = v.into_owned(),
            "scope" => scopes.push(v.into_owned()),
            "_csrf" => csrf = v.into_owned(),
            _ => {}
        }
    }
    ConsentSubmitForm {
        ticket,
        decision,
        scopes,
        csrf,
    }
}

pub async fn consent_submit(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let form = parse_consent_form(&body);
    if let Err(resp) = super::auth::verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let pending = match take_verified_pending(&state, &session, &headers, &form.ticket).await {
        Ok(pending) => pending,
        Err(response) => return response,
    };

    let clear_cookie =
        format!("{CONSENT_TICKET_COOKIE}=; HttpOnly; Path=/ui; SameSite=Lax; Max-Age=0");

    match form.decision.as_str() {
        "approve" => {
            approve_consent(&state, &session, &headers, &form, &pending, &clear_cookie).await
        }
        _ => deny_consent(&state, &session, &pending, &clear_cookie).await,
    }
}

async fn take_verified_pending(
    state: &Arc<WebState>,
    session: &UiSession,
    headers: &axum::http::HeaderMap,
    ticket: &str,
) -> Result<PendingAuthorizationRequest, Response> {
    let Some(cookie_value) = read_ticket_cookie(headers) else {
        return Err(handlers_common::bad_request("consent ticket invalid"));
    };
    let Some(ticket_from_cookie) =
        validate_ticket_cookie(&state.cookie_secret, &session.user_id, &cookie_value)
    else {
        return Err(handlers_common::bad_request("consent ticket invalid"));
    };
    if !cookie_ticket_matches(&ticket_from_cookie, ticket) {
        return Err(handlers_common::bad_request("consent ticket invalid"));
    }

    let pending = match state
        .identity
        .take_pending_authorization(&session.realm_id, ticket)
        .await
    {
        Ok(p) => p,
        Err(IdentityError::ConsentTicketNotFound | IdentityError::ConsentTicketExpired) => {
            return Err(handlers_common::bad_request("consent ticket invalid"));
        }
        Err(e) => {
            tracing::warn!(error = %e, "take_pending_authorization failed");
            return Err(handlers_common::server_error());
        }
    };

    if pending.user_id != session.user_id {
        return Err(handlers_common::bad_request("consent ticket invalid"));
    }

    if pending.realm_id != session.realm_id {
        return Err(handlers_common::bad_request("consent ticket invalid"));
    }
    Ok(pending)
}

async fn approve_consent(
    state: &Arc<WebState>,
    session: &UiSession,
    headers: &axum::http::HeaderMap,
    form: &ConsentSubmitForm,
    pending: &PendingAuthorizationRequest,
    clear_cookie: &str,
) -> Response {
    let client_id = pending.client_id.as_uuid().to_string();
    let user = Some(&session.user_id);
    if let Err(mut refusal) = current_client(state, &session.realm_id, user, &client_id).await {
        append_cookie(&mut refusal, clear_cookie);
        return refusal;
    }

    let requested: BTreeSet<&String> = pending.requested_scopes.iter().collect();
    let approved = canonicalize_scopes(form.scopes.clone());
    for s in &approved {
        if !requested.contains(&s) {
            return handlers_common::bad_request("scope not in original request");
        }
    }

    let method = parse_method(pending.code_challenge_method.as_deref().unwrap_or(""));
    let response_mode = parse_response_mode(pending.response_mode.as_deref());
    let (Some(code_challenge_method), Some(response_mode)) = (method, response_mode) else {
        let mut err_response = authorization_error_redirect(
            state,
            &session.realm_id,
            &ErrorReturn {
                redirect_uri: &pending.redirect_uri,
                state: &pending.state,
                response_mode: None,
            },
            "invalid_request",
            "unsupported_response_mode",
        )
        .await;
        append_cookie(&mut err_response, clear_cookie);
        return err_response;
    };
    let params = AuthorizeParams {
        dpop_jkt: pending.dpop_jkt.clone(),
        client_id: pending.client_id.clone(),
        redirect_uri: pending.redirect_uri.clone(),
        scope: approved.join(" "),
        state: pending.state.clone(),
        code_challenge: pending.code_challenge.clone(),
        code_challenge_method,
        nonce: pending.nonce.clone(),
        prompt: String::new(),
        id_token_hint: None,
        response_mode,
        resource: pending.resource.clone(),
        organization: pending.organization.clone(),
        mfa_proof: session.mfa_proof,
        sign_in: session.sign_in,
        session_id: Some(session.session_id.clone()),
        resume: None,
        browser_address: session.client_ip.clone(),
    };
    let refusal = consent_gate_refusal(state, session, headers, &params).await;
    if let Some(mut refusal) = refusal {
        append_cookie(&mut refusal, clear_cookie);
        return refusal;
    }

    let Some(key) = pending_consent_key(pending) else {
        return handlers_common::bad_request("consent ticket invalid");
    };
    let grant = crate::identity::ConsentGrant {
        key,
        scopes: approved.clone(),
        via: crate::identity::ConsentSurface::Web,
    };
    if let Err(e) = state
        .identity
        .grant_consent(&session.realm_id, &grant)
        .await
    {
        tracing::warn!(error = %e, "grant_consent failed");
        return handlers_common::server_error();
    }

    let mut response = issue_code(
        state,
        &session.realm_id,
        &session.user_id,
        &params,
        &params.scope,
        pending.amr_values.clone(),
    )
    .await;
    append_cookie(&mut response, clear_cookie);
    response
}

async fn consent_gate_refusal(
    state: &Arc<WebState>,
    session: &UiSession,
    headers: &axum::http::HeaderMap,
    params: &AuthorizeParams,
) -> Option<Response> {
    match super::authorize_gate::mfa_use_gate(state, &session.realm_id, &session.user_id, params)
        .await
    {
        Some(refusal) => Some(refusal),
        None => {
            super::required_action::required_action_intercept(
                state,
                &session.realm_id,
                &session.user_id,
                params,
                state.is_secure_request(headers),
                state.clock.now(),
            )
            .await
        }
    }
}

async fn deny_consent(
    state: &Arc<WebState>,
    session: &UiSession,
    pending: &PendingAuthorizationRequest,
    clear_cookie: &str,
) -> Response {
    audit_consent_event(
        state,
        &session.realm_id,
        &session.user_id,
        &pending.client_id,
        AuditAction::ConsentDenied,
        &pending.requested_scopes,
        "self",
    );
    let response_mode = parse_response_mode(pending.response_mode.as_deref()).flatten();
    let mut response = authorization_error_redirect(
        state,
        &session.realm_id,
        &ErrorReturn {
            redirect_uri: &pending.redirect_uri,
            state: &pending.state,
            response_mode: response_mode.as_ref(),
        },
        "access_denied",
        "user denied authorization",
    )
    .await;
    append_cookie(&mut response, clear_cookie);
    response
}

fn optional(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

pub(super) fn issue_ticket_cookie(
    secret: &CookieSecret,
    user_id: &UserId,
    ticket: &str,
    secure: bool,
) -> String {
    let mac = compute_ticket_mac(secret, user_id, ticket);
    let value = format!("{ticket}.{mac}");
    let secure_flag = if secure { "; Secure" } else { "" };
    format!(
        "{CONSENT_TICKET_COOKIE}={value}; HttpOnly; Path=/ui; SameSite=Lax; Max-Age={CONSENT_TICKET_TTL_SECS}{secure_flag}"
    )
}

fn compute_ticket_mac(secret: &CookieSecret, user_id: &UserId, ticket: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret_as_bytes(secret))
        .expect("HMAC-SHA256 accepts any 32-byte key");
    mac.update(user_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(ticket.as_bytes());
    BASE64URL_NOPAD.encode(&mac.finalize().into_bytes())
}

fn secret_as_bytes(secret: &CookieSecret) -> &[u8] {
    super::auth::cookie_secret_bytes(secret)
}

fn read_ticket_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
    super::auth::cookie_value_from_headers(headers, CONSENT_TICKET_COOKIE).map(str::to_string)
}

fn validate_ticket_cookie(secret: &CookieSecret, user_id: &UserId, value: &str) -> Option<String> {
    let (ticket, mac_str) = value.rsplit_once('.')?;
    let expected = compute_ticket_mac(secret, user_id, ticket);
    let ok: bool = expected.as_bytes().ct_eq(mac_str.as_bytes()).into();
    if ok {
        Some(ticket.to_string())
    } else {
        None
    }
}

fn cookie_ticket_matches(from_cookie: &str, submitted: &str) -> bool {
    crate::core::ct_eq_secret_str(from_cookie, submitted)
}

enum PeekErr {
    NotFound,
    Expired,
    Storage,
}

async fn peek_pending(
    state: &Arc<WebState>,
    realm: &RealmId,
    ticket: &str,
) -> Result<PendingAuthorizationRequest, PeekErr> {
    state
        .identity
        .get_pending_authorization(realm, ticket)
        .await
        .map_err(|e| match e {
            IdentityError::ConsentTicketNotFound => PeekErr::NotFound,
            IdentityError::ConsentTicketExpired => PeekErr::Expired,
            _ => PeekErr::Storage,
        })
        .and_then(|opt| opt.ok_or(PeekErr::NotFound))
}

async fn jar_params(
    state: &Arc<WebState>,
    realm: &RealmId,
    client: &crate::identity::OAuthClient,
    request_jwt: &str,
) -> Result<(AuthorizeParams, Option<String>), Response> {
    let client_id = client.client_id();
    let verified = state
        .identity
        .verify_jar(realm, client_id, request_jwt)
        .await
        .and_then(|jar| {
            let max_age = jar.max_age;
            Ok((jar.into_request(client_id.clone())?, max_age))
        });
    let (signed, max_age) = match verified {
        Ok(verified) => verified,
        Err(e) => {
            tracing::warn!(error = %e, "authorize_get(JAR): request object rejected");
            return Err(handlers_common::bad_request("invalid request object"));
        }
    };

    if signed.response_type != "code" {
        return Err(handlers_common::bad_request("response_type must be 'code'"));
    }
    if !has_csrf_protection(
        &signed.state,
        signed.code_challenge.as_deref(),
        signed.nonce.as_deref(),
    ) {
        return Err(handlers_common::bad_request(NO_CSRF_PROTECTION));
    }
    if !client.accepts_redirect_uri(&signed.redirect_uri) {
        return Err(handlers_common::bad_request("invalid redirect_uri"));
    }
    if signed.code_challenge.is_some() != signed.code_challenge_method.is_some()
        || (signed.code_challenge.is_none() && client.pkce_required())
    {
        return Err(handlers_common::bad_request(
            "PKCE is required (code_challenge with code_challenge_method=S256)",
        ));
    }
    let Some(response_mode) = parse_response_mode(signed.response_mode.as_deref()) else {
        return Err(handlers_common::bad_request("unsupported response_mode"));
    };
    let resource = match signed.resource.as_deref() {
        None => None,
        Some(r) => Some(registered_resource_or_refusal(state, realm, r).await?),
    };

    let params = AuthorizeParams {
        dpop_jkt: signed.dpop_jkt,
        client_id: signed.client_id,
        redirect_uri: signed.redirect_uri,
        scope: signed.scope,
        state: signed.state,
        code_challenge: signed.code_challenge,
        code_challenge_method: signed.code_challenge_method,
        nonce: signed.nonce.filter(|n| !n.is_empty()),
        prompt: signed.prompt.unwrap_or_default(),
        id_token_hint: signed.id_token_hint,
        response_mode,
        resource,
        organization: signed.organization.filter(|o| !o.is_empty()),
        mfa_proof: MfaProof::None,
        sign_in: SignInMethod::Unknown,
        session_id: None,
        resume: None,
        browser_address: None,
    };
    Ok((params, max_age.map(|secs| secs.to_string())))
}

async fn registered_resource_or_refusal(
    state: &Arc<WebState>,
    realm: &RealmId,
    resource: &str,
) -> Result<String, Response> {
    match state
        .identity
        .canonical_protected_resource(realm, resource)
        .await
    {
        Ok(canonical) => Ok(canonical),
        Err(IdentityError::InvalidTarget { .. }) => Err(handlers_common::bad_request(
            "invalid_target: resource is not a registered protected resource",
        )),
        Err(e) => {
            tracing::warn!(error = %e, "authorize_get: resource lookup failed");
            Err(handlers_common::server_error())
        }
    }
}

pub(super) fn build_authorization_redirect(
    redirect_uri: &str,
    resp: &crate::identity::AuthorizationResponse,
) -> String {
    match resp.response_mode() {
        ResponseMode::Fragment => append_fragment(
            redirect_uri,
            &[
                ("code", resp.code()),
                ("state", resp.state()),
                ("iss", resp.iss()),
            ],
        ),
        ResponseMode::Query => append_query(
            redirect_uri,
            &[
                ("code", resp.code()),
                ("state", resp.state()),
                ("iss", resp.iss()),
            ],
        ),
    }
}

pub(super) struct ErrorReturn<'a> {
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub response_mode: Option<&'a ResponseMode>,
}

pub(super) async fn authorization_error_redirect(
    state: &Arc<WebState>,
    realm: &RealmId,
    to: &ErrorReturn<'_>,
    error: &str,
    description: &str,
) -> Response {
    let mode = ResponseMode::effective(to.response_mode);
    let place: fn(&str, &[(&str, &str)]) -> String = if mode.uses_fragment() {
        append_fragment
    } else {
        append_query
    };
    let iss = match state.identity.realm_oidc_discovery(realm).await {
        Ok(doc) if doc.authorization_response_iss_parameter_supported => doc.issuer,
        Ok(_) => String::new(),
        Err(e) => {
            tracing::warn!(error = %e, "authorization error: realm issuer unavailable");
            String::new()
        }
    };
    let location = place(
        to.redirect_uri,
        &[
            ("error", error),
            ("error_description", description),
            ("state", to.state),
            ("iss", &iss),
        ],
    );
    Redirect::to(&location).into_response()
}

pub(super) fn append_query(base: &str, params: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(base.len() + 64);
    out.push_str(base);
    let mut first = !base.contains('?');
    for (k, v) in params {
        if v.is_empty() {
            continue;
        }
        out.push(if first { '?' } else { '&' });
        first = false;
        percent_encode_into(k, &mut out);
        out.push('=');
        percent_encode_into(v, &mut out);
    }
    out
}

pub(super) fn append_fragment(base: &str, params: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(base.len() + 64);
    out.push_str(base);
    let mut first = true;
    for (k, v) in params {
        if v.is_empty() {
            continue;
        }
        out.push(if first { '#' } else { '&' });
        first = false;
        percent_encode_into(k, &mut out);
        out.push('=');
        percent_encode_into(v, &mut out);
    }
    out
}

fn percent_encode_into(value: &str, out: &mut String) {
    use std::fmt::Write as _;
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
}

fn audit_consent_event(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    client_id: &ClientId,
    action: AuditAction,
    scopes: &[String],
    via: &'static str,
) {
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm.clone(),
        actor: user_id.as_uuid().to_string(),
        action,
        resource_type: "oauth_client".to_string(),
        resource_id: client_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
            "via": via,
            "scopes": scopes,
            "client_id": client_id.as_uuid().to_string(),
        }))),
    }) {
        tracing::warn!(error = %e, "consent audit append failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_group_is_shown_as_a_group() {
        for (permission, shown) in [
            ("tool.read_mail.invoke", Some("Use the tool read_mail")),
            (
                "tool.pay.invoke_with_approval",
                Some("Use the tool pay, each time after an approval"),
            ),
            (
                "toolgroup.mail.invoke",
                Some("Use every tool in the group mail, also tools added later"),
            ),
            ("toolgroup.mail.deny", None),
            ("docs.view", None),
        ] {
            assert_eq!(tool_label(permission).as_deref(), shown);
        }
    }

    #[test]
    fn ticket_cookie_detects_user_substitution() {
        let secret = CookieSecret::from_bytes([1u8; 32]);
        let u1 = UserId::generate();
        let u2 = UserId::generate();
        let ticket = "abc-123";
        let cookie_full = issue_ticket_cookie(&secret, &u1, ticket, false);
        let raw = cookie_full
            .strip_prefix(&format!("{CONSENT_TICKET_COOKIE}="))
            .expect("prefix")
            .split(';')
            .next()
            .expect("value");
        assert_eq!(
            validate_ticket_cookie(&secret, &u1, raw).as_deref(),
            Some(ticket)
        );
        assert!(validate_ticket_cookie(&secret, &u2, raw).is_none());
    }

    #[test]
    fn submitted_ticket_matching_the_cookie_is_accepted() {
        assert!(cookie_ticket_matches("ticket-0123", "ticket-0123"));
    }

    #[test]
    fn submitted_ticket_same_length_mismatch_is_rejected() {
        assert!(!cookie_ticket_matches("ticket-0123", "ticket-0124"));
    }

    #[test]
    fn submitted_ticket_different_length_is_rejected() {
        assert!(!cookie_ticket_matches("ticket-0123", "ticket-012"));
        assert!(!cookie_ticket_matches("ticket-0123", "ticket-01234"));
        assert!(!cookie_ticket_matches("ticket-0123", ""));
    }

    #[test]
    fn ticket_cookie_detects_malformed() {
        let secret = CookieSecret::from_bytes([2u8; 32]);
        let u = UserId::generate();
        assert!(validate_ticket_cookie(&secret, &u, "").is_none());
        assert!(validate_ticket_cookie(&secret, &u, "no-dot").is_none());
        assert!(validate_ticket_cookie(&secret, &u, "ticket.badmac").is_none());
    }

    #[test]
    fn append_query_handles_existing_queries() {
        assert_eq!(
            append_query("https://app/cb", &[("code", "abc"), ("state", "xyz")]),
            "https://app/cb?code=abc&state=xyz"
        );
        assert_eq!(
            append_query(
                "https://app/cb?foo=bar",
                &[("code", "abc"), ("state", "xyz")]
            ),
            "https://app/cb?foo=bar&code=abc&state=xyz"
        );
    }

    #[test]
    fn append_query_skips_empty_values() {
        assert_eq!(
            append_query(
                "https://app/cb",
                &[("code", "abc"), ("state", ""), ("other", "v")]
            ),
            "https://app/cb?code=abc&other=v"
        );
    }

    #[test]
    fn append_query_percent_encodes_reserved() {
        let out = append_query("https://app/cb", &[("state", "a b&c=d")]);
        assert!(out.contains("state=a%20b%26c%3Dd"), "got: {out}");
    }

    #[test]
    fn append_fragment_uses_hash() {
        let out = append_fragment("https://app/cb", &[("code", "abc"), ("state", "xyz")]);
        assert_eq!(out, "https://app/cb#code=abc&state=xyz");
    }

    #[test]
    fn append_fragment_skips_empty_values() {
        let out = append_fragment("https://app/cb", &[("response", "jwt123"), ("extra", "")]);
        assert_eq!(out, "https://app/cb#response=jwt123");
    }

    #[test]
    fn build_redirect_plain_query_has_code_state_iss() {
        use crate::identity::oidc::AuthorizationResponse;
        let resp = AuthorizationResponse::new(
            "authcode".to_string(),
            "mystate".to_string(),
            "https://as.example.com".to_string(),
            "https://app/cb".to_string(),
        );
        let location = build_authorization_redirect("https://app/cb", &resp);
        assert!(location.contains("code=authcode"), "got: {location}");
        assert!(location.contains("state=mystate"), "got: {location}");
        assert!(location.contains("iss="), "got: {location}");
        assert!(!location.contains("response="), "got: {location}");
        assert!(
            location.contains('?'),
            "must use query string, got: {location}"
        );
    }
}
