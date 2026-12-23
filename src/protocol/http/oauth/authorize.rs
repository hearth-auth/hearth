use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::core::{ClientId, FormSecret, RealmId, UserId};
use crate::protocol::client_info::PeerAddr;
use crate::protocol::convert::oauth::proto_authorize_to_domain;
use crate::protocol::proto::identity::v1 as pb;

use super::super::{
    extract_realm_id, identity_error_to_response, proto_to_rest_json, resolve_realm_by_name,
    AppState,
};

use super::client_auth::{
    check_claimed_client_rate_limit, client_auth_refusal, invalid_client_response,
    non_empty_credential, resolve_client_credentials, verify_assertion_client, ClientBudget,
};
use super::{is_form_urlencoded, JsonOrForm};

pub(super) async fn authorize_browser_redirect(uri: axum::http::Uri) -> Response {
    ui_authorize_redirect("/ui/oauth/authorize", uri.query())
}

fn ui_authorize_redirect(ui_page: &str, query: Option<&str>) -> Response {
    let target = match query {
        Some(q) if !q.is_empty() => format!("{ui_page}?{q}"),
        _ => ui_page.to_string(),
    };
    match axum::http::HeaderValue::try_from(target) {
        Ok(location) => (
            StatusCode::SEE_OTHER,
            [(axum::http::header::LOCATION, location)],
        )
            .into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

pub(super) enum AuthorizePost {
    Browser(String),
    Json(Box<pb::AuthorizationRequest>),
}

impl<S> axum::extract::FromRequest<S> for AuthorizePost
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        if !is_form_urlencoded(req.headers()) {
            let Json(body) = Json::<pb::AuthorizationRequest>::from_request(req, state)
                .await
                .map_err(IntoResponse::into_response)?;
            return Ok(Self::Json(Box::new(body)));
        }
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let query = serde_urlencoded::from_bytes::<Vec<(String, String)>>(&bytes)
            .ok()
            .and_then(|pairs| serde_urlencoded::to_string(pairs).ok())
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "malformed form body",
                    })),
                )
                    .into_response()
            })?;
        Ok(Self::Browser(query))
    }
}

async fn non_interactive_authorization_request(
    state: &AppState,
    realm_id: &RealmId,
    body: pb::AuthorizationRequest,
    authenticated_user_id: UserId,
    bearer: &crate::identity::TokenClaims,
) -> Result<crate::identity::AuthorizationRequest, Response> {
    use crate::identity::{AuthorizationRequest, IdentityError};

    if bearer.act.is_some() {
        return Err(identity_error_to_response(&IdentityError::ClientMismatch).into_response());
    }

    Ok(if let Some(ref request_uri) = body.request_uri {
        let stored = match state.identity.consume_par(realm_id, request_uri).await {
            Ok(s) => s,
            Err(IdentityError::InvalidPushedAuthorizationRequest) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "invalid or expired request_uri"
                    })),
                )
                    .into_response());
            }
            Err(e) => {
                tracing::warn!(error = %e, "consume_par failed");
                return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
        };

        if !body.client_id.is_empty() {
            let body_client_id = match uuid::Uuid::parse_str(&body.client_id) {
                Ok(u) => ClientId::new(u),
                Err(_) => {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": "invalid_request",
                            "error_description": "invalid client_id"
                        })),
                    )
                        .into_response());
                }
            };
            if body_client_id != stored.client_id {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "client_id mismatch with pushed authorization request"
                    })),
                )
                    .into_response());
            }
        }

        let Ok(response_mode) = stored
            .response_mode
            .as_deref()
            .map(str::parse::<crate::identity::ResponseMode>)
            .transpose()
        else {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid_request",
                    "error_description": "unsupported_response_mode"
                })),
            )
                .into_response());
        };

        AuthorizationRequest {
            organization: stored.organization,
            client_id: stored.client_id,
            redirect_uri: stored.redirect_uri,
            scope: stored.scope,
            state: stored.state,
            resource: stored.resource,
            response_type: stored.response_type,
            user_id: authenticated_user_id,
            code_challenge: stored.code_challenge,
            code_challenge_method: stored.code_challenge_method,
            nonce: stored.nonce,
            amr_values: Vec::new(),
            response_mode,
            request: None,
        }
    } else {
        let r = match proto_authorize_to_domain(body) {
            Ok(r) => r,
            Err(msg) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": msg})),
                )
                    .into_response());
            }
        };
        AuthorizationRequest {
            user_id: authenticated_user_id,
            ..r
        }
    })
}

pub(super) async fn authorize(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: AuthorizePost,
) -> impl IntoResponse {
    let body = match body {
        AuthorizePost::Json(body) => *body,
        AuthorizePost::Browser(query) => {
            return ui_authorize_redirect("/ui/oauth/authorize", Some(&query));
        }
    };
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let (authenticated_user_id, bearer) = match super::auth::extract_user_session_auth(
        &headers,
        &state,
        &realm_id,
        method.as_str(),
        &htu,
    )
    .await
    {
        Ok(auth) => auth,
        Err(e) => return e.into_response(),
    };

    let request = match non_interactive_authorization_request(
        &state,
        &realm_id,
        body,
        authenticated_user_id,
        &bearer,
    )
    .await
    {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    match state
        .identity
        .authorize_non_interactive(&realm_id, &request, &bearer)
        .await
    {
        Ok(response) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::AuthorizationResponse::from(
                &response,
            ))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(serde::Deserialize)]
pub(super) struct HttpParRequest {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    pub(super) client_secret: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    pub(super) client_assertion: Option<FormSecret>,
    redirect_uri: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    state: String,
    resource: Option<String>,
    #[serde(default = "default_response_type")]
    response_type: String,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
    request: Option<String>,
    response_mode: Option<String>,
    prompt: Option<String>,
    #[serde(default)]
    organization: Option<String>,
}

fn default_response_type() -> String {
    "code".to_string()
}

pub(super) async fn pushed_authorization_request(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpParRequest>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    par_handler(&state, &realm_id, &headers, body, peer_addr)
        .await
        .into_response()
}

pub(super) async fn realm_pushed_authorization_request(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpParRequest>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    par_handler(&state, &realm_id, &headers, body, peer_addr)
        .await
        .into_response()
}

async fn verify_par_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body: &HttpParRequest,
) -> Result<ClientId, Response> {
    let assertion_type = body
        .client_assertion_type
        .as_deref()
        .and_then(non_empty_credential);
    let assertion = body
        .client_assertion
        .as_deref()
        .and_then(non_empty_credential);
    if assertion_type.is_some() || assertion.is_some() {
        return verify_assertion_client(
            state,
            realm_id,
            headers,
            Some(body.client_id.as_str()),
            body.client_secret.as_deref(),
            assertion_type,
            assertion,
        )
        .await;
    }

    let (Some(raw_id), secret) = resolve_client_credentials(
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
    )?
    else {
        return Err(invalid_client_response());
    };
    let client_id = raw_id
        .parse::<uuid::Uuid>()
        .map(ClientId::new)
        .map_err(|_| invalid_client_response())?;

    if let Some(secret) = secret {
        return crate::identity::client_auth::authenticate_confidential_client(
            &state.identity,
            realm_id,
            &client_id,
            Some(&secret),
        )
        .await
        .map(|()| client_id)
        .map_err(|e| client_auth_refusal(&e));
    }

    match state.identity.get_client(realm_id, &client_id).await {
        Ok(Some(client)) if client.is_public() => Ok(client_id),
        Ok(_) => Err(invalid_client_response()),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

async fn par_handler(
    state: &AppState,
    realm_id: &crate::core::RealmId,
    headers: &HeaderMap,
    body: HttpParRequest,
    peer_addr: std::net::SocketAddr,
) -> impl IntoResponse {
    use crate::identity::{CodeChallengeMethod, PushedAuthorizationRequest};

    if let Err(resp) = check_claimed_client_rate_limit(
        state,
        realm_id,
        headers,
        Some(body.client_id.as_str()),
        peer_addr,
        ClientBudget::Par,
    ) {
        return resp;
    }

    let client_id = match verify_par_client(state, realm_id, headers, &body).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let code_challenge_method = match body.code_challenge_method.as_deref() {
        Some("S256") => Some(CodeChallengeMethod::S256),
        Some(m) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_request", "error_description": format!("unsupported code_challenge_method: {m}")})),
            )
                .into_response();
        }
        None => None,
    };

    let request = PushedAuthorizationRequest {
        organization: body.organization.filter(|o| !o.is_empty()),
        client_id,
        redirect_uri: body.redirect_uri,
        scope: body.scope,
        state: body.state,
        resource: body.resource,
        response_type: body.response_type,
        code_challenge: body.code_challenge,
        code_challenge_method,
        nonce: body.nonce,
        request: body.request,
        response_mode: body.response_mode,
        prompt: body.prompt,
    };

    match state
        .identity
        .push_authorization_request(realm_id, &request)
        .await
    {
        Ok(resp) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "request_uri": resp.request_uri,
                "expires_in": resp.expires_in,
            })),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn realm_authorize_browser_redirect(
    Path(realm_name): Path<String>,
    uri: axum::http::Uri,
) -> Response {
    ui_authorize_redirect(
        &format!("/ui/realms/{realm_name}/oauth/authorize"),
        uri.query(),
    )
}

pub(super) async fn realm_authorize(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Path(realm_name): Path<String>,
    body: AuthorizePost,
) -> impl IntoResponse {
    let body = match body {
        AuthorizePost::Json(body) => *body,
        AuthorizePost::Browser(query) => {
            return ui_authorize_redirect(
                &format!("/ui/realms/{realm_name}/oauth/authorize"),
                Some(&query),
            );
        }
    };
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };

    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let (authenticated_user_id, bearer) = match super::auth::extract_user_session_auth(
        &headers,
        &state,
        &realm_id,
        method.as_str(),
        &htu,
    )
    .await
    {
        Ok(auth) => auth,
        Err(e) => return e.into_response(),
    };

    let request = match non_interactive_authorization_request(
        &state,
        &realm_id,
        body,
        authenticated_user_id,
        &bearer,
    )
    .await
    {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match state
        .identity
        .authorize_non_interactive(&realm_id, &request, &bearer)
        .await
    {
        Ok(response) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::AuthorizationResponse::from(
                &response,
            ))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
