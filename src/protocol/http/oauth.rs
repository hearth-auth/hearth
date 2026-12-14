#![allow(clippy::too_many_lines)]

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::audit::CreateAuditEvent;
use crate::core::{ClientId, FormSecret, RealmId, UserId};
use crate::identity::JwtBearerRequest;
use crate::protocol::client_info::{extract_client_ip, PeerAddr};
use crate::protocol::convert::oauth::{
    proto_authorize_to_domain, proto_client_creds_to_domain, proto_token_exchange_to_domain,
};
use crate::protocol::proto::identity::v1 as pb;

use super::{
    check_anonymous_token_rate_limit, check_token_rate_limit, extract_bearer_token,
    extract_realm_id, identity_error_response, identity_error_to_response, kdf_shed_json_response,
    proto_to_rest_json, resolve_realm_by_name, validate_user_token_with_dpop, AppState,
};

async fn allow_any_origin(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        axum::http::HeaderValue::from_static("*"),
    );
    response
}

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::{get, post};
    let metadata = axum::Router::new()
        .route("/.well-known/openid-configuration", get(oidc_discovery))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route("/jwks", get(jwks))
        .route("/certs", get(jwks))
        .route("/.well-known/jwks.json", get(jwks))
        .route_layer(axum::middleware::map_response(allow_any_origin));
    axum::Router::new()
        .merge(metadata)
        .route(
            "/register",
            post(register_client_dynamic)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/authorize",
            get(authorize_browser_redirect).post(authorize),
        )
        .route(
            "/as/par",
            post(pushed_authorization_request)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/token",
            post(token_exchange)
                .options(token_preflight)
                .route_layer(axum::middleware::from_fn(token_response_not_cached)),
        )
        .route(
            "/revoke",
            post(token_revocation)
                .options(token_preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/introspect",
            post(token_introspection)
                .options(token_preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/device_authorization",
            post(device_authorization).options(token_preflight),
        )
        .route("/userinfo", get(userinfo).post(userinfo))
        .route("/v1/me/permissions", get(me_permissions))
        .route(
            "/oauth/authorize",
            post(oauth_decide_permission)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route("/oauth/consents", get(self_list_consents))
        .route(
            "/oauth/consents/{client_id}",
            axum::routing::delete(self_revoke_consent),
        )
}

pub(super) fn admin_routes() -> axum::Router<Arc<AppState>> {
    axum::Router::new().route("/clients", axum::routing::post(register_client))
}

pub(super) fn realm_routes() -> axum::Router<Arc<AppState>> {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::{get, post};
    let metadata = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(realm_oidc_discovery),
        )
        .route("/.well-known/jwks.json", get(realm_jwks))
        .route_layer(axum::middleware::map_response(allow_any_origin));
    axum::Router::new()
        .merge(metadata)
        .route(
            "/authorize",
            get(realm_authorize_browser_redirect).post(realm_authorize),
        )
        .route(
            "/as/par",
            post(realm_pushed_authorization_request)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/token",
            post(realm_token_exchange)
                .options(realm_token_preflight)
                .route_layer(axum::middleware::from_fn(token_response_not_cached)),
        )
        .route(
            "/revoke",
            post(realm_token_revocation)
                .options(realm_token_preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/introspect",
            post(realm_token_introspection)
                .options(realm_token_preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/device_authorization",
            post(realm_device_authorization).options(realm_token_preflight),
        )
        .route("/userinfo", get(realm_userinfo).post(realm_userinfo))
        .route(
            "/register",
            post(realm_register_client_dynamic)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
}

#[derive(Debug, Serialize)]
struct MePermissionsResponse {
    roles: Vec<String>,
    groups: Vec<String>,
    permissions: Vec<String>,
    scope: Option<String>,
}

async fn oidc_discovery(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let now_micros = state.clock.now().as_micros();
    if !state.jwks_rate_limiter.check(&client_ip, now_micros) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            Json(serde_json::json!({"error": "too_many_requests"})),
        )
            .into_response();
    }
    match state.identity.oidc_discovery().await {
        Ok(doc) => (StatusCode::OK, Json(doc)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn protected_resource_metadata(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let discovery = match state.identity.oidc_discovery().await {
        Ok(discovery) => discovery,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let doc = serde_json::json!({
        "resource": discovery.issuer,
        "authorization_servers": [discovery.issuer],
        "jwks_uri": discovery.jwks_uri,
        "scopes_supported": [
            "openid",
            "profile",
            "email",
            "mcp:tools:invoke",
            "mcp:tools:list",
            "mcp:resources:read",
            "mcp:resources:write",
            "mcp:prompts:read",
        ],
        "bearer_methods_supported": ["header"],
        "resource_signing_alg_values_supported": ["EdDSA"],
    });
    (StatusCode::OK, Json(doc)).into_response()
}

async fn jwks(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let now_micros = state.clock.now().as_micros();
    if !state.jwks_rate_limiter.check(&client_ip, now_micros) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            Json(serde_json::json!({"error": "too_many_requests"})),
        )
            .into_response();
    }
    let doc = match state.identity.jwks().await {
        Ok(doc) => doc,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    (
        StatusCode::OK,
        [(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("max-age=3600, must-revalidate"),
        )],
        Json(doc),
    )
        .into_response()
}

fn is_form_urlencoded(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.trim_start()
                .to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
        })
}

pub(super) struct JsonOrForm<T>(pub(super) T);

impl<T, S> axum::extract::FromRequest<S> for JsonOrForm<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        if is_form_urlencoded(req.headers()) {
            let bytes = axum::body::Bytes::from_request(req, state)
                .await
                .map_err(axum::response::IntoResponse::into_response)?;
            let value = serde_urlencoded::from_bytes::<T>(&bytes).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": e.to_string(),
                    })),
                )
                    .into_response()
            })?;
            Ok(JsonOrForm(value))
        } else {
            let Json(value) = Json::<T>::from_request(req, state)
                .await
                .map_err(axum::response::IntoResponse::into_response)?;
            Ok(JsonOrForm(value))
        }
    }
}

const MAGIC_LINK_GRANT_TYPE: &str = "urn:hearth:grant-type:magic-link";

async fn exchange_magic_link(
    state: &Arc<AppState>,
    realm_id: &crate::core::RealmId,
    token: &str,
    client_ip: Option<&str>,
    user_agent: Option<&str>,
) -> Result<serde_json::Value, crate::identity::IdentityError> {
    state
        .identity
        .check_realm_network_policy(realm_id, client_ip)
        .await?;
    let user_id = state.identity.validate_magic_link(realm_id, token).await?;
    let user = state
        .identity
        .get_user(realm_id, &user_id)?
        .ok_or(crate::identity::IdentityError::MagicLinkTokenInvalid)?;
    if !user.required_actions().is_empty() {
        return Err(crate::identity::IdentityError::RequiredActionsBlocking {
            actions: user.required_actions().to_vec(),
        });
    }
    let session = state
        .identity
        .create_session(
            realm_id,
            &user_id,
            &crate::identity::SessionContext {
                ip_address: client_ip.map(str::to_string),
                user_agent_raw: user_agent.map(str::to_string),
                sign_in: crate::identity::SignInMethod::Inbox,
                ..crate::identity::SessionContext::default()
            },
        )
        .await?;
    let tokens = state
        .identity
        .issue_tokens(realm_id, &user_id, session.id())
        .await?;
    crate::metrics::metrics()
        .tokens_issued_total
        .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "magic_link"])
        .inc();
    Ok(serde_json::json!({
        "access_token": tokens.access_token(),
        "refresh_token": tokens.refresh_token(),
        "token_type": "Bearer",
        "expires_in": 900,
    }))
}

#[derive(Deserialize)]
struct HttpTokenRequest {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    grant_type: Option<String>,
    #[serde(default)]
    code: Option<FormSecret>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<FormSecret>,
    #[serde(default)]
    refresh_token: Option<FormSecret>,
    #[serde(default)]
    client_secret: Option<FormSecret>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    device_code: Option<FormSecret>,
    #[serde(default)]
    assertion: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<FormSecret>,
    #[serde(default)]
    token: Option<FormSecret>,
    #[serde(default)]
    subject_token: Option<FormSecret>,
    #[serde(default)]
    subject_token_type: Option<String>,
    #[serde(default)]
    actor_token: Option<FormSecret>,
    #[serde(default)]
    actor_token_type: Option<String>,
    #[serde(default)]
    requested_token_type: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    audience: Option<String>,
}

impl std::fmt::Debug for HttpTokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTokenRequest")
            .field("client_id", &self.client_id)
            .field("grant_type", &self.grant_type)
            .field("code", &self.code)
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &self.code_verifier)
            .field("refresh_token", &self.refresh_token)
            .field("client_secret", &self.client_secret)
            .field("scope", &self.scope)
            .field("device_code", &self.device_code)
            .field("assertion", &self.assertion)
            .field("client_assertion_type", &self.client_assertion_type)
            .field("client_assertion", &self.client_assertion)
            .field("token", &self.token)
            .field("subject_token", &self.subject_token)
            .field("subject_token_type", &self.subject_token_type)
            .field("actor_token", &self.actor_token)
            .field("actor_token_type", &self.actor_token_type)
            .field("requested_token_type", &self.requested_token_type)
            .field("resource", &self.resource)
            .field("audience", &self.audience)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct HttpRevocationBody {
    token: FormSecret,
    #[serde(default)]
    token_type_hint: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<FormSecret>,
}

#[derive(Debug, Deserialize)]
struct HttpDeviceAuthorizationBody {
    #[serde(default, alias = "clientId")]
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default, alias = "clientSecret")]
    client_secret: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<FormSecret>,
}

#[derive(Debug, Deserialize)]
struct HttpIntrospectionBody {
    token: FormSecret,
    #[serde(default)]
    token_type_hint: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<FormSecret>,
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let decoded_str = String::from_utf8(decoded).ok()?;
    let (id, secret) = decoded_str.split_once(':')?;
    Some((form_urldecode_lenient(id), form_urldecode_lenient(secret)))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn form_urldecode_lenient(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push((hi << 4) | lo);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn body_secret_agrees(body_secret: Option<&str>, basic_secret: &str) -> bool {
    body_secret.is_none_or(|b| crate::core::ct_eq_secret_str(b, basic_secret))
}

fn basic_body_mismatch_response() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid_request",
            "error_description":
                "client credentials in Authorization header and request body disagree"
        })),
    )
        .into_response()
}

fn resolve_client_credentials(
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
) -> Result<(Option<String>, Option<String>), Response> {
    let body_client_id = body_client_id.and_then(non_empty_credential);
    let body_client_secret = body_client_secret.and_then(non_empty_credential);

    if let Some((id, sec)) = parse_basic_auth(headers) {
        let sec = non_empty_credential(&sec).map(str::to_string);
        let agrees = match (&sec, body_client_secret) {
            (Some(basic), body) => body_secret_agrees(body, basic),
            (None, body) => body.is_none(),
        };
        if body_client_id.is_some_and(|b| b != id) || !agrees {
            return Err(basic_body_mismatch_response());
        }
        return Ok((Some(id), sec));
    }
    Ok((
        body_client_id.map(str::to_string),
        body_client_secret.map(str::to_string),
    ))
}

async fn verify_endpoint_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
) -> Result<ClientId, Response> {
    let (raw_id, secret) =
        match resolve_client_credentials(headers, body_client_id, body_client_secret)? {
            (Some(id), secret) => (id, secret),
            (None, _) => return Err(invalid_client_response()),
        };

    let client_uuid = raw_id.parse::<uuid::Uuid>().map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_client"})),
        )
            .into_response()
    })?;
    let client_id = ClientId::new(client_uuid);

    crate::identity::client_auth::authenticate_client(
        &state.identity,
        realm_id,
        &client_id,
        secret.as_deref(),
    )
    .await
    .map(|()| client_id)
    .map_err(|e| client_auth_refusal(&e))
}

fn client_auth_refusal(err: &crate::identity::IdentityError) -> Response {
    match err {
        crate::identity::IdentityError::KdfOverloaded { retry_after } => {
            kdf_shed_json_response(*retry_after)
        }
        _ => invalid_client_response(),
    }
}

#[derive(Clone, Copy)]
enum ClientBudget {
    Token,
    Par,
}

fn check_claimed_client_rate_limit(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    peer_addr: std::net::SocketAddr,
    budget: ClientBudget,
) -> Result<(), Response> {
    let claimed = body_client_id
        .and_then(non_empty_credential)
        .map(str::to_string)
        .or_else(|| parse_basic_auth(headers).map(|(id, _)| id));
    let claimed = claimed
        .and_then(|raw| raw.parse::<uuid::Uuid>().ok())
        .map(ClientId::new);
    match (budget, claimed) {
        (ClientBudget::Par, claimed) => {
            let client_ip = extract_client_ip(headers, peer_addr, &state.trusted_proxies);
            super::auth::check_client_or_ip_rate_limit(
                &state.par_rate_limiter,
                realm_id,
                claimed.as_ref(),
                &client_ip,
                state.clock.now(),
            )
        }
        (ClientBudget::Token, Some(client_id)) => {
            check_token_rate_limit(state, realm_id, &client_id)
        }
        (ClientBudget::Token, None) => {
            let client_ip = extract_client_ip(headers, peer_addr, &state.trusted_proxies);
            check_anonymous_token_rate_limit(state, realm_id, &client_ip)
        }
    }
}

async fn verify_endpoint_client_or_assertion(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
    assertion_type: Option<&str>,
    assertion: Option<&str>,
) -> Result<ClientId, Response> {
    let assertion_type = assertion_type.and_then(non_empty_credential);
    let assertion = assertion.and_then(non_empty_credential);
    if assertion_type.is_some() || assertion.is_some() {
        return verify_assertion_client(
            state,
            realm_id,
            headers,
            body_client_id,
            body_client_secret,
            assertion_type,
            assertion,
        )
        .await;
    }
    verify_endpoint_client(state, realm_id, headers, body_client_id, body_client_secret).await
}

fn invalid_client_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [("www-authenticate", "Basic realm=\"hearth\"")],
        Json(serde_json::json!({"error": "invalid_client"})),
    )
        .into_response()
}

async fn verify_introspection_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body: &HttpIntrospectionBody,
) -> Result<ClientId, Response> {
    let assertion_type = body
        .client_assertion_type
        .as_deref()
        .and_then(non_empty_credential);
    let assertion = body
        .client_assertion
        .as_deref()
        .and_then(non_empty_credential);

    if assertion_type.is_none() && assertion.is_none() {
        let (raw_id, secret) = match resolve_client_credentials(
            headers,
            body.client_id.as_deref(),
            body.client_secret.as_deref(),
        )? {
            (Some(id), secret) => (id, secret),
            (None, _) => return Err(invalid_client_response()),
        };
        let client_id = raw_id
            .parse::<uuid::Uuid>()
            .map(ClientId::new)
            .map_err(|_| invalid_client_response())?;
        return crate::identity::client_auth::authenticate_confidential_client(
            &state.identity,
            realm_id,
            &client_id,
            secret.as_deref(),
        )
        .await
        .map(|()| client_id)
        .map_err(|e| client_auth_refusal(&e));
    }
    verify_assertion_client(
        state,
        realm_id,
        headers,
        body.client_id.as_deref(),
        body.client_secret.as_deref(),
        assertion_type,
        assertion,
    )
    .await
}

async fn verify_revocation_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body: &HttpRevocationBody,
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
            body.client_id.as_deref(),
            body.client_secret.as_deref(),
            assertion_type,
            assertion,
        )
        .await;
    }

    let client_id = verify_endpoint_client(
        state,
        realm_id,
        headers,
        body.client_id.as_deref(),
        body.client_secret.as_deref(),
    )
    .await?;
    match state.identity.get_client(realm_id, &client_id).await {
        Ok(Some(client)) if client.requires_client_assertion() => Err(invalid_client_response()),
        Ok(_) => Ok(client_id),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

#[derive(Clone, Copy)]
pub(super) struct ClientAssertion<'a> {
    pub(super) assertion_type: Option<&'a str>,
    pub(super) assertion: Option<&'a str>,
    pub(super) check: AssertionCheck,
}

#[cfg(test)]
impl ClientAssertion<'_> {
    pub(super) const NONE: Self = ClientAssertion {
        assertion_type: None,
        assertion: None,
        check: AssertionCheck::Here,
    };
}

#[derive(Clone, Copy)]
pub(super) enum AssertionCheck {
    ByEngine,
    Here,
}

fn multiple_auth_methods_response() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid_request",
            "error_description": "more than one client authentication method was used"
        })),
    )
        .into_response()
}

async fn token_response_not_cached(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        axum::http::header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    resp
}

fn token_error_to_response(
    err: &crate::identity::IdentityError,
) -> (StatusCode, Json<serde_json::Value>) {
    use crate::identity::IdentityError;
    let (status, body) = identity_error_to_response(err);
    match err {
        IdentityError::InvalidDPopProof { .. }
        | IdentityError::DPopProofReplay
        | IdentityError::DPopNonceInvalid => (StatusCode::BAD_REQUEST, body),
        _ => (status, body),
    }
}

fn refresh_error_to_response(
    err: &crate::identity::IdentityError,
) -> (StatusCode, Json<serde_json::Value>) {
    use crate::identity::IdentityError;
    let (status, Json(mut body)) = token_error_to_response(err);
    match err {
        IdentityError::InvalidToken | IdentityError::TokenExpired | IdentityError::TokenRevoked => {
            body["error"] = serde_json::Value::from("invalid_grant");
            (StatusCode::BAD_REQUEST, Json(body))
        }
        _ => (status, Json(body)),
    }
}

const GRANTS_CHECKING_DPOP_BINDING: [&str; 2] = [
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

const GRANTS_AUTHENTICATING_CLIENT: [&str; 5] = [
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

fn screen_presented_assertion<'a>(
    headers: &HeaderMap,
    body_client_secret: Option<&str>,
    assertion_type: Option<&'a str>,
    assertion: Option<&'a str>,
) -> Result<Option<&'a str>, Response> {
    let presented =
        crate::identity::client_auth::presented_client_assertion(assertion_type, assertion);
    if matches!(presented, Ok(None)) {
        return Ok(None);
    }
    if parse_basic_auth(headers).is_some()
        || body_client_secret.and_then(non_empty_credential).is_some()
    {
        return Err(multiple_auth_methods_response());
    }
    presented.map_err(|_| invalid_client_response())
}

async fn verify_assertion_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
    assertion_type: Option<&str>,
    assertion: Option<&str>,
) -> Result<ClientId, Response> {
    let Some(assertion) =
        screen_presented_assertion(headers, body_client_secret, assertion_type, assertion)?
    else {
        return Err(invalid_client_response());
    };
    let client_id = match body_client_id.and_then(non_empty_credential) {
        Some(raw) => raw.parse::<uuid::Uuid>().ok().map(ClientId::new),
        None => crate::identity::client_auth::assertion_named_client(
            Some(crate::identity::client_auth::CLIENT_ASSERTION_TYPE_JWT_BEARER),
            Some(assertion),
        ),
    }
    .ok_or_else(invalid_client_response)?;
    state
        .identity
        .verify_client_assertion(realm_id, &client_id, assertion)
        .await
        .map(|()| client_id)
        .map_err(|_| invalid_client_response())
}

fn backfill_client_id(
    headers: &HeaderMap,
    client_id: &mut String,
    assertion_type: Option<&str>,
    assertion: Option<&str>,
) {
    if !client_id.trim().is_empty() {
        return;
    }
    if let Some((basic_id, _)) = parse_basic_auth(headers) {
        *client_id = basic_id;
    } else if let Some(named) =
        crate::identity::client_auth::assertion_named_client(assertion_type, assertion)
    {
        *client_id = named.as_uuid().to_string();
    }
}

fn non_empty_credential(field: &str) -> Option<&str> {
    let trimmed = field.trim();
    (!trimmed.is_empty()).then_some(field)
}

pub(super) async fn enforce_confidential_client_auth(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body_client_id: &str,
    body_client_secret: Option<&str>,
    assertion: ClientAssertion<'_>,
) -> Result<(), Response> {
    let body_client_secret = body_client_secret.and_then(non_empty_credential);

    if screen_presented_assertion(
        headers,
        body_client_secret,
        assertion.assertion_type,
        assertion.assertion,
    )?
    .is_some()
    {
        return match assertion.check {
            AssertionCheck::ByEngine => Ok(()),
            AssertionCheck::Here => verify_assertion_client(
                state,
                realm_id,
                headers,
                Some(body_client_id),
                body_client_secret,
                assertion.assertion_type,
                assertion.assertion,
            )
            .await
            .map(|_| ()),
        };
    }

    let basic = parse_basic_auth(headers)
        .map(|(id, secret)| (id, non_empty_credential(&secret).map(str::to_string)));
    if let Some((basic_id, basic_secret)) = &basic {
        let secrets_agree = match basic_secret {
            Some(basic_secret) => body_secret_agrees(body_client_secret, basic_secret),
            None => body_client_secret.is_none(),
        };
        if non_empty_credential(body_client_id).is_some_and(|b| basic_id != b) || !secrets_agree {
            return Err(basic_body_mismatch_response());
        }
    }
    let Ok(uuid) = body_client_id.parse::<uuid::Uuid>() else {
        return Ok(());
    };
    let client_id = ClientId::new(uuid);
    let client = match state.identity.get_client(realm_id, &client_id).await {
        Ok(c) => c,
        Err(e) => return Err(identity_error_to_response(&e).into_response()),
    };
    let secret = basic
        .and_then(|(_, s)| s)
        .or_else(|| body_client_secret.map(str::to_string));

    let verified = match secret.as_deref() {
        Some(s) => Some(
            crate::identity::client_auth::authenticate_client(
                &state.identity,
                realm_id,
                &client_id,
                Some(s),
            )
            .await,
        ),
        None => None,
    };

    if let Some(Err(e @ crate::identity::IdentityError::KdfOverloaded { .. })) = &verified {
        return Err(client_auth_refusal(e));
    }
    let Some(client) = client else {
        return Ok(());
    };
    if client.is_public() {
        return Ok(());
    }
    match verified {
        Some(Ok(())) => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", "Basic realm=\"hearth\"")],
            Json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "client authentication failed"
            })),
        )
            .into_response()),
    }
}

async fn cors_origin_for_client(
    state: &AppState,
    realm_id: &RealmId,
    client_id: &ClientId,
    request_origin: &str,
) -> Option<axum::http::HeaderValue> {
    let client = state
        .identity
        .get_client(realm_id, client_id)
        .await
        .ok()??;
    let origin_base = extract_origin_base(request_origin)?;
    let allowed = client.cors_origins().iter().any(|allowed_origin| {
        extract_origin_base(allowed_origin)
            .map(|base| base == origin_base)
            .unwrap_or(false)
    });
    if allowed {
        axum::http::HeaderValue::from_str(request_origin).ok()
    } else {
        None
    }
}

fn extract_origin_base(uri: &str) -> Option<String> {
    let after_scheme = uri.find("://")?;
    let rest = &uri[after_scheme + 3..];
    let host_end = rest.find('/').unwrap_or(rest.len());
    let host = &rest[..host_end];
    Some(format!("{}://{host}", &uri[..after_scheme]))
}

async fn apply_cors_to_response(
    resp: &mut Response,
    state: &AppState,
    realm_id: &RealmId,
    client_id: &ClientId,
    request_headers: &HeaderMap,
) {
    let Some(origin_val) = request_headers.get(axum::http::header::ORIGIN) else {
        return;
    };
    let Ok(origin_str) = origin_val.to_str() else {
        return;
    };
    if let Some(allow_origin) = cors_origin_for_client(state, realm_id, client_id, origin_str).await
    {
        let h = resp.headers_mut();
        h.insert(
            axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
            allow_origin,
        );
    }
}

async fn token_options_preflight(
    State(_state): State<Arc<AppState>>,
    headers: HeaderMap,
    _realm_id: RealmId,
) -> Response {
    build_cors_preflight_response(headers.get(axum::http::header::ORIGIN))
}

fn build_cors_preflight_response(origin: Option<&axum::http::HeaderValue>) -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    let h = resp.headers_mut();
    h.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
        axum::http::HeaderValue::from_static("POST, OPTIONS"),
    );
    h.insert(
        axum::http::HeaderName::from_static("access-control-allow-headers"),
        axum::http::HeaderValue::from_static("Authorization, Content-Type"),
    );
    h.insert(
        axum::http::HeaderName::from_static("access-control-max-age"),
        axum::http::HeaderValue::from_static("86400"),
    );
    if let Some(origin_hv) = origin {
        if let Ok(hv) = axum::http::HeaderValue::try_from(origin_hv.as_bytes()) {
            h.insert(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_identical_for_any_origin() {
        let registered = axum::http::HeaderValue::from_static("https://registered.example.com");
        let unregistered = axum::http::HeaderValue::from_static("https://unknown.attacker.com");

        let r_reg = build_cors_preflight_response(Some(&registered));
        let r_unreg = build_cors_preflight_response(Some(&unregistered));
        let r_none = build_cors_preflight_response(None);

        assert_eq!(r_reg.status(), StatusCode::NO_CONTENT);
        assert_eq!(r_unreg.status(), StatusCode::NO_CONTENT);
        assert_eq!(r_none.status(), StatusCode::NO_CONTENT);

        for name in &[
            "access-control-allow-methods",
            "access-control-allow-headers",
            "access-control-max-age",
        ] {
            assert_eq!(
                r_reg.headers().get(*name),
                r_unreg.headers().get(*name),
                "header {name} must be identical for registered and unregistered origins"
            );
        }

        assert_eq!(
            r_reg
                .headers()
                .get(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .map(|v| v.as_bytes()),
            Some(registered.as_bytes()),
        );
        assert_eq!(
            r_unreg
                .headers()
                .get(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .map(|v| v.as_bytes()),
            Some(unregistered.as_bytes()),
        );
        assert!(
            r_none
                .headers()
                .get(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
            "no-origin request must not get Access-Control-Allow-Origin"
        );
    }

    #[test]
    fn form_urldecode_decodes_escapes_and_plus() {
        assert_eq!(
            form_urldecode_lenient("sec+ret%25%2B%3A%26%3D"),
            "sec ret%+:&="
        );
        assert_eq!(form_urldecode_lenient("plain-secret"), "plain-secret");
        assert_eq!(form_urldecode_lenient(""), "");
    }

    #[test]
    fn form_urldecode_passes_invalid_escapes_through() {
        assert_eq!(form_urldecode_lenient("100%legit"), "100%legit");
        assert_eq!(form_urldecode_lenient("trailing%"), "trailing%");
        assert_eq!(form_urldecode_lenient("short%2"), "short%2");
    }

    #[test]
    fn form_urldecode_falls_back_to_raw_on_invalid_utf8() {
        assert_eq!(form_urldecode_lenient("bad%FFseq"), "bad%FFseq");
    }

    #[test]
    fn parse_basic_auth_form_urldecodes_both_credentials() {
        use base64::Engine as _;
        let mut headers = HeaderMap::new();
        let encoded = base64::engine::general_purpose::STANDARD.encode("client%2Did:sec+ret%25end");
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Basic {encoded}")).expect("valid header"),
        );
        let (id, secret) = parse_basic_auth(&headers).expect("must parse");
        assert_eq!(id, "client-id");
        assert_eq!(secret, "sec ret%end");
    }

    fn basic_headers(id: &str, secret: &str) -> HeaderMap {
        use base64::Engine as _;
        let mut headers = HeaderMap::new();
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Basic {encoded}")).expect("valid header"),
        );
        headers
    }

    #[test]
    fn body_secret_agreement_accepts_a_match_or_an_absent_body() {
        assert!(body_secret_agrees(Some("s3cret-value"), "s3cret-value"));
        assert!(body_secret_agrees(None, "s3cret-value"));
    }

    #[test]
    fn body_secret_agreement_rejects_a_same_length_mismatch() {
        assert!(!body_secret_agrees(Some("s3cret-valuf"), "s3cret-value"));
    }

    #[test]
    fn body_secret_agreement_rejects_a_different_length() {
        assert!(!body_secret_agrees(Some("s3cret-valu"), "s3cret-value"));
        assert!(!body_secret_agrees(Some("s3cret-value0"), "s3cret-value"));
    }

    #[test]
    fn resolve_client_credentials_checks_the_body_secret_against_basic() {
        let headers = basic_headers("cid", "s3cret-value");
        let (id, sec) = resolve_client_credentials(&headers, Some("cid"), Some("s3cret-value"))
            .expect("agreeing Basic and body credentials must resolve");
        assert_eq!(id.as_deref(), Some("cid"));
        assert_eq!(sec.as_deref(), Some("s3cret-value"));

        for wrong in ["s3cret-valuf", "s3cret-valu", "s3cret-value0"] {
            let err = resolve_client_credentials(&headers, Some("cid"), Some(wrong))
                .expect_err("a disagreeing body secret must be refused");
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "wrong = {wrong}");
        }
    }
}

async fn token_preflight(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Ok(realm_id) = extract_realm_id(&headers) else {
        return StatusCode::NO_CONTENT.into_response();
    };
    token_options_preflight(State(state), headers, realm_id).await
}

async fn realm_token_preflight(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(_) => return StatusCode::NO_CONTENT.into_response(),
    };
    token_options_preflight(State(state), headers, realm_id).await
}

#[derive(Default)]
struct RegistrationExtras {
    jwks: Option<String>,
    jwks_uri: Option<String>,
    dpop_bound_access_tokens: bool,
    token_endpoint_auth_method: Option<String>,
}

fn split_registration_body(
    raw: serde_json::Value,
) -> Result<(pb::RegisterClientRequest, RegistrationExtras), String> {
    let serde_json::Value::Object(mut map) = raw else {
        return Err("the registration body must be a JSON object".to_string());
    };
    let optional_string = |value: Option<serde_json::Value>, field: &str| match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("{field} must be a string")),
    };
    let jwks = match map.remove("jwks") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s),
        Some(object @ serde_json::Value::Object(_)) => Some(object.to_string()),
        Some(_) => return Err("jwks must be a JSON Web Key Set object".to_string()),
    };
    let jwks_uri = optional_string(map.remove("jwks_uri"), "jwks_uri")?;
    let dpop_bound_access_tokens = match map.remove("dpop_bound_access_tokens") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => b,
        Some(_) => return Err("dpop_bound_access_tokens must be a boolean".to_string()),
    };
    let token_endpoint_auth_method = optional_string(
        map.remove("token_endpoint_auth_method"),
        "token_endpoint_auth_method",
    )?;
    if let Some(types) = map.remove("response_types") {
        let only_code = types
            .as_array()
            .is_some_and(|t| t.iter().all(|v| v.as_str() == Some("code")));
        if !only_code {
            return Err("response_types must be [\"code\"]".to_string());
        }
    }
    let body: pb::RegisterClientRequest = serde_json::from_value(serde_json::Value::Object(map))
        .map_err(|e| format!("invalid registration metadata: {e}"))?;
    Ok((
        body,
        RegistrationExtras {
            jwks,
            jwks_uri,
            dpop_bound_access_tokens,
            token_endpoint_auth_method,
        },
    ))
}

pub(super) fn admin_registration_request(
    raw: serde_json::Value,
) -> Result<crate::identity::RegisterClientRequest, Response> {
    let unprocessable = |description: &str| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": description})),
        )
            .into_response()
    };
    let mut raw = raw;
    let require_pkce = match raw.as_object_mut().and_then(|m| m.remove("require_pkce")) {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Bool(b)) => b,
        Some(_) => return Err(unprocessable("require_pkce must be a boolean")),
    };
    let (body, extras) =
        split_registration_body(raw).map_err(|description| unprocessable(&description))?;
    if body.client_secret.is_some() {
        return Err(unprocessable(
            "client_secret must not be supplied: set token_endpoint_auth_method to \
             client_secret_basic or client_secret_post and Hearth returns a generated \
             secret once",
        ));
    }
    let mut request = crate::identity::RegisterClientRequest::from(body);
    request.jwks = extras.jwks;
    request.jwks_uri = extras.jwks_uri;
    request.dpop_bound_access_tokens = extras.dpop_bound_access_tokens;
    request.require_pkce = require_pkce;
    request
        .apply_token_endpoint_auth_method(extras.token_endpoint_auth_method.as_deref())
        .map_err(|e| match e {
            crate::identity::IdentityError::InvalidInput { reason } => unprocessable(&reason),
            e => identity_error_to_response(&e).into_response(),
        })?;
    Ok(request)
}

pub(super) fn admin_created_client_json(
    client: &crate::identity::OAuthClient,
    request: &crate::identity::RegisterClientRequest,
) -> serde_json::Value {
    proto_to_rest_json(&crate::protocol::client_admin::created_client_record(
        client, request,
    ))
}

pub(super) fn admin_client_error(err: &crate::identity::IdentityError) -> Response {
    identity_error_to_response(err).into_response()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DcrAuthMethod {
    SecretBasic,
    SecretPost,
    PrivateKeyJwt,
    None,
}

impl DcrAuthMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::SecretBasic => "client_secret_basic",
            Self::SecretPost => "client_secret_post",
            Self::PrivateKeyJwt => "private_key_jwt",
            Self::None => "none",
        }
    }

    fn mints_secret(self) -> bool {
        matches!(self, Self::SecretBasic | Self::SecretPost)
    }
}

fn resolve_dcr_auth_method(
    extras: &RegistrationExtras,
    default: DcrAuthMethod,
) -> Result<DcrAuthMethod, Response> {
    if extras.jwks.is_some() && extras.jwks_uri.is_some() {
        return Err(dcr_invalid_metadata(
            "jwks and jwks_uri must not both be present",
        ));
    }
    if let Some(jwks) = extras.jwks.as_deref() {
        if let Err(reason) = crate::identity::validate_client_jwks(jwks) {
            return Err(dcr_invalid_metadata(&format!("invalid jwks: {reason}")));
        }
    }
    let method = match extras.token_endpoint_auth_method.as_deref() {
        None if extras.jwks.is_some() => DcrAuthMethod::PrivateKeyJwt,
        None => default,
        Some("client_secret_basic") => DcrAuthMethod::SecretBasic,
        Some("client_secret_post") => DcrAuthMethod::SecretPost,
        Some("private_key_jwt") => DcrAuthMethod::PrivateKeyJwt,
        Some("none") => DcrAuthMethod::None,
        Some(_) => {
            return Err(dcr_invalid_metadata(
                "token_endpoint_auth_method must be client_secret_basic, client_secret_post, \
                 private_key_jwt or none",
            ))
        }
    };
    if method == DcrAuthMethod::PrivateKeyJwt && extras.jwks.is_none() {
        return Err(dcr_invalid_metadata(
            "private_key_jwt requires the client's public keys inline in jwks; \
             jwks_uri is not fetched",
        ));
    }
    Ok(method)
}

fn dcr_engine_refusal(err: &crate::identity::IdentityError) -> Response {
    match err {
        crate::identity::IdentityError::InvalidInput { reason } => dcr_invalid_metadata(reason),
        _ => identity_error_to_response(err).into_response(),
    }
}

async fn register_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let auth = match super::extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = super::require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    let request = match admin_registration_request(body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    match state
        .identity
        .register_client(&auth.realm_id, &request)
        .await
    {
        Ok(client) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::ClientRegistered,
                    resource_type: "client".to_string(),
                    resource_id: client.client_id().as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "clients_api"}),
                    )),
                },
            );
            (
                StatusCode::CREATED,
                Json(admin_created_client_json(&client, &request)),
            )
                .into_response()
        }
        Err(e) => admin_client_error(&e),
    }
}

#[derive(Debug, Serialize)]
struct DcrResponse {
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret_expires_at: Option<u64>,
    token_endpoint_auth_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    dpop_bound_access_tokens: bool,
    client_id_issued_at: i64,
    id_token_signed_response_alg: String,
}

const DCR_UNSUPPORTED_ID_TOKEN_ALG: &str = "id_token_signed_response_alg must be RS256 or EdDSA";

fn resolve_dcr_id_token_alg(requested: Option<&str>) -> Result<String, &'static str> {
    use crate::identity::IdTokenSigningAlg;
    let alg = match requested {
        None => IdTokenSigningAlg::Rs256,
        Some(alg) => IdTokenSigningAlg::parse(alg).map_err(|_| DCR_UNSUPPORTED_ID_TOKEN_ALG)?,
    };
    Ok(alg.as_str().to_string())
}

const DCR_INITIAL_ACCESS_PERMISSION: &str = "hearth.clients.admin";

async fn require_dcr_initial_access(
    state: &AppState,
    realm_id: &RealmId,
    claims: &crate::identity::TokenClaims,
) -> Result<(), Response> {
    if claims
        .permissions
        .iter()
        .any(|p| p == "hearth.admin" || p == DCR_INITIAL_ACCESS_PERMISSION)
        && crate::protocol::admin_auth::token_client_may_administer(
            &state.identity,
            realm_id,
            claims,
        )
        .await
        .map_err(|e| super::auth::identity_error_to_response(&e).into_response())?
    {
        return Ok(());
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "insufficient_scope",
            "error_description": "the initial access token must carry the hearth.clients.admin permission"
        })),
    )
        .into_response())
}

async fn register_client_dynamic(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    let realm = match state.identity.get_realm(&realm_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "realm not found"})),
            )
                .into_response();
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let dcr_policy = realm.config().dcr_policy.clone().unwrap_or_default();

    match dcr_policy {
        crate::identity::DcrPolicy::Disabled => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "dynamic client registration is disabled for this realm"})),
            )
                .into_response();
        }
        crate::identity::DcrPolicy::Open => {
            tracing::warn!(
                realm_id = %realm_id.as_uuid(),
                "Open DCR policy allows unauthenticated client registration; \
                 consider switching to `authenticated` mode"
            );
        }
        crate::identity::DcrPolicy::Authenticated => {
            let token = match extract_bearer_token(&headers) {
                Ok(t) => t,
                Err((status, body)) => return (status, body).into_response(),
            };
            let htu = match super::auth::issuer(&state.identity).await {
                Ok(issuer) => format!("{issuer}{}", uri.path()),
                Err(response) => return response,
            };
            let claims = match validate_user_token_with_dpop(
                &headers,
                &state,
                &realm_id,
                &token,
                method.as_str(),
                &htu,
            )
            .await
            {
                Ok(claims) => claims,
                Err(unavailable) if unavailable.0 == StatusCode::SERVICE_UNAVAILABLE => {
                    return unavailable.into_response();
                }
                Err(_) => {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({
                            "error": "unauthorized",
                            "error_description": "a valid bearer token is required to register clients in this realm"
                        })),
                    )
                        .into_response();
                }
            };
            if let Err(resp) = require_dcr_initial_access(&state, &realm_id, &claims).await {
                return resp;
            }
        }
    }

    let (body, extras) = match split_registration_body(body) {
        Ok(split) => split,
        Err(description) => return dcr_invalid_metadata(&description),
    };
    let auth_method = match resolve_dcr_auth_method(&extras, DcrAuthMethod::SecretBasic) {
        Ok(m) => m,
        Err(resp) => return resp,
    };

    let grant_types_omitted = body.grant_types.is_empty();
    let mut request = crate::identity::RegisterClientRequest::from(body);
    if grant_types_omitted {
        request.grant_types = vec![crate::identity::oidc::GRANT_AUTHORIZATION_CODE.to_string()];
    }
    request.client_secret = None;
    request.trust_level = crate::identity::ClientTrustLevel::ThirdParty;
    request.jwks = extras.jwks.clone();
    request.jwks_uri = extras.jwks_uri.clone();
    request.dpop_bound_access_tokens = extras.dpop_bound_access_tokens;

    match resolve_dcr_id_token_alg(request.id_token_signed_response_alg.as_deref()) {
        Ok(alg) => request.id_token_signed_response_alg = Some(alg),
        Err(description) => return dcr_invalid_metadata(description),
    }

    let generated_secret = if auth_method.mints_secret() {
        let generated = crate::identity::GeneratedClientSecret::generate();
        let exposed = generated.expose().to_string();
        request.generated_client_secret = Some(generated);
        Some(exposed)
    } else {
        None
    };

    request.trust_level = crate::identity::ClientTrustLevel::ThirdParty;
    request.require_consent = true;

    let base_slug = request.client_name.to_lowercase().replace(' ', "-");
    let slug = generate_unique_slug(state.clone(), &realm_id, &base_slug).await;
    request.slug = Some(slug);

    match state.identity.register_client(&realm_id, &request).await {
        Ok(client) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: "anonymous".to_string(),
                    action: crate::audit::AuditAction::ClientRegistered,
                    resource_type: "client".to_string(),
                    resource_id: client.client_id().as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "dynamic_registration"}),
                    )),
                },
            );

            let response = DcrResponse {
                client_id: client.client_id().as_uuid().to_string(),
                client_secret_expires_at: generated_secret.as_ref().map(|_| 0),
                client_secret: generated_secret,
                client_name: client.client_name().to_string(),
                redirect_uris: client.redirect_uris().to_vec(),
                grant_types: client.grant_types().to_vec(),
                token_endpoint_auth_method: auth_method.as_str().to_string(),
                jwks: client.jwks().and_then(|j| serde_json::from_str(j).ok()),
                dpop_bound_access_tokens: client.dpop_bound_access_tokens(),
                #[allow(clippy::cast_possible_truncation)]
                client_id_issued_at: client.created_at().as_micros() / 1_000_000,
                id_token_signed_response_alg: client
                    .id_token_signed_response_alg()
                    .as_str()
                    .to_string(),
            };

            (
                StatusCode::CREATED,
                Json(serde_json::to_value(response).unwrap_or_default()),
            )
                .into_response()
        }
        Err(e) => dcr_engine_refusal(&e),
    }
}

#[allow(dead_code)]
async fn generate_unique_slug(state: Arc<AppState>, realm_id: &RealmId, base: &str) -> String {
    for _ in 0..5 {
        let suffix = uuid::Uuid::new_v4().to_string();
        let candidate = format!("{base}-{}", &suffix[..8]);

        match state
            .identity
            .list_clients(
                realm_id,
                &crate::core::PageRequest::new(0, crate::core::MAX_PAGE_LIMIT),
            )
            .await
        {
            Ok(page) => {
                let collision = page.items.iter().any(|c| c.slug() == candidate);
                if !collision {
                    return candidate;
                }
            }
            Err(_) => {
                return candidate;
            }
        }
    }

    let suffix = uuid::Uuid::new_v4().to_string();
    format!("{base}-{}", &suffix[..8])
}

async fn authorize_browser_redirect(uri: axum::http::Uri) -> Response {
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

enum AuthorizePost {
    Browser(String),
    Json(pb::AuthorizationRequest),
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
            return Ok(Self::Json(body));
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
) -> Result<crate::identity::AuthorizationRequest, Response> {
    use crate::identity::{AuthorizationRequest, IdentityError};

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

async fn authorize(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: AuthorizePost,
) -> impl IntoResponse {
    let body = match body {
        AuthorizePost::Json(body) => body,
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

    let request =
        match non_interactive_authorization_request(&state, &realm_id, body, authenticated_user_id)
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
struct HttpParRequest {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<FormSecret>,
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

async fn pushed_authorization_request(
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

async fn realm_pushed_authorization_request(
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

    let (raw_id, secret) = match resolve_client_credentials(
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
    )? {
        (Some(id), secret) => (id, secret),
        (None, _) => return Err(invalid_client_response()),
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

async fn token_exchange(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(mut body): JsonOrForm<HttpTokenRequest>,
) -> Response {
    backfill_client_id(
        &headers,
        &mut body.client_id,
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    );

    let maybe_client_id = body.client_id.parse::<uuid::Uuid>().ok().map(ClientId::new);
    let maybe_realm_id = extract_realm_id(&headers).ok();

    let mut resp = token_exchange_impl(Arc::clone(&state), headers.clone(), body, peer_addr).await;

    if let (Some(ref realm_id), Some(ref client_id)) = (&maybe_realm_id, &maybe_client_id) {
        apply_cors_to_response(&mut resp, &state, realm_id, client_id, &headers).await;
    }

    let now_secs = state.clock.now().as_secs();
    let realm_secret = match maybe_realm_id.as_ref() {
        Some(rid) => state.identity.get_realm_dpop_nonce_secret(rid).await.ok(),
        None => None,
    };
    let nonce = realm_secret
        .map(|s| crate::identity::dpop::current_dpop_nonce(&s, now_secs))
        .unwrap_or_else(|| state.dpop.current_nonce(now_secs));
    if let Ok(val) = axum::http::HeaderValue::from_str(&nonce) {
        resp.headers_mut().insert("DPoP-Nonce", val);
    }

    resp
}

#[allow(clippy::too_many_lines)]
async fn token_exchange_impl(
    state: Arc<AppState>,
    headers: HeaderMap,
    body: HttpTokenRequest,
    peer_addr: std::net::SocketAddr,
) -> Response {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);

    let rate_limited = match body.client_id.parse::<uuid::Uuid>() {
        Ok(client_uuid) => check_token_rate_limit(&state, &realm_id, &ClientId::new(client_uuid)),
        Err(_) => check_anonymous_token_rate_limit(&state, &realm_id, &client_ip),
    };
    if let Err(resp) = rate_limited {
        return resp;
    }

    let assertion_presented = match screen_presented_assertion(
        &headers,
        body.client_secret.as_deref(),
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    ) {
        Ok(presented) => presented.is_some(),
        Err(resp) => return resp,
    };

    let grant_type = body.grant_type.as_deref().unwrap_or("authorization_code");

    if assertion_presented && !GRANTS_AUTHENTICATING_CLIENT.contains(&grant_type) {
        if let Err(resp) = verify_assertion_client(
            &state,
            &realm_id,
            &headers,
            Some(body.client_id.as_str()),
            body.client_secret.as_deref(),
            body.client_assertion_type.as_deref(),
            body.client_assertion.as_deref(),
        )
        .await
        {
            return resp;
        }
    }

    let now_secs = state.clock.now().as_secs();
    let dpop_proof: Option<(String, Option<String>)> =
        if let Some(proof) = headers.get("DPoP").and_then(|v| v.to_str().ok()) {
            let expected_htu = match state.identity.oidc_discovery().await {
                Ok(discovery) => discovery.token_endpoint,
                Err(e) => return identity_error_to_response(&e).into_response(),
            };
            match crate::identity::dpop::validate_dpop_proof(
                proof,
                "POST",
                &expected_htu,
                now_secs,
                None,
                None,
            ) {
                Ok(validated) => {
                    let nonce_valid = match validated.nonce.as_deref() {
                        None => false,
                        Some(n) => state
                            .identity
                            .get_realm_dpop_nonce_secret(&realm_id)
                            .await
                            .ok()
                            .map(|s| crate::identity::dpop::is_valid_dpop_nonce(&s, n, now_secs))
                            .unwrap_or_else(|| state.dpop.is_valid_nonce(n, now_secs)),
                    };
                    if !nonce_valid {
                        return token_error_to_response(
                            &crate::identity::error::IdentityError::DPopNonceInvalid,
                        )
                        .into_response();
                    }
                    let engine_jti = if GRANTS_CHECKING_DPOP_BINDING.contains(&grant_type) {
                        Some(validated.jti)
                    } else {
                        if let Err(e) = state
                            .identity
                            .check_and_record_dpop_jti(&realm_id, &validated.jti, now_secs)
                            .await
                        {
                            return token_error_to_response(&e).into_response();
                        }
                        None
                    };
                    Some((validated.jkt, engine_jti))
                }
                Err(e) => return token_error_to_response(&e).into_response(),
            }
        } else {
            None
        };
    let (dpop_jkt, dpop_jti) = dpop_proof.map_or((None, None), |(jkt, jti)| (Some(jkt), jti));

    match grant_type {
        "authorization_code" => {
            if let Err(resp) = enforce_confidential_client_auth(
                &state,
                &realm_id,
                &headers,
                &body.client_id,
                body.client_secret.as_deref(),
                ClientAssertion {
                    assertion_type: body.client_assertion_type.as_deref(),
                    assertion: body.client_assertion.as_deref(),
                    check: AssertionCheck::ByEngine,
                },
            )
            .await
            {
                return resp;
            }

            let (Some(code), Some(redirect_uri)) = (body.code, body.redirect_uri) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "code and redirect_uri required for authorization_code grant"})),
                )
                    .into_response();
            };

            let proto_req = pb::TokenExchangeRequest {
                client_id: body.client_id,
                code: code.expose().to_string(),
                redirect_uri,
                code_verifier: body.code_verifier.as_deref().map(str::to_string),
            };

            let mut request = match proto_token_exchange_to_domain(&proto_req) {
                Ok(r) => r,
                Err(_) => return invalid_client_response(),
            };
            request.resource.clone_from(&body.resource);
            request.dpop_jkt = dpop_jkt.clone();
            request.client_assertion_type = body.client_assertion_type;
            request.client_assertion = body.client_assertion.as_deref().map(str::to_string);

            match state
                .identity
                .exchange_authorization_code(&realm_id, &request)
                .await
            {
                Ok(response) => {
                    crate::metrics::metrics()
                        .tokens_issued_total
                        .with_label_values(&[
                            realm_id.as_uuid().to_string().as_str(),
                            "authorization_code",
                        ])
                        .inc();
                    crate::metrics::metrics().active_sessions.inc();
                    let mut token_resp = pb::OidcTokenResponse::from(&response);
                    if dpop_jkt.is_some() {
                        token_resp.token_type = "DPoP".to_string();
                    }
                    (StatusCode::OK, Json(proto_to_rest_json(&token_resp))).into_response()
                }
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        "refresh_token" => {
            let Some(refresh_token) = body.refresh_token else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "refresh_token required for refresh_token grant"})),
                )
                    .into_response();
            };

            let authenticated_client_id = if parse_basic_auth(&headers).is_some()
                || !body.client_id.trim().is_empty()
                || assertion_presented
            {
                match verify_endpoint_client_or_assertion(
                    &state,
                    &realm_id,
                    &headers,
                    Some(body.client_id.as_str()),
                    body.client_secret.as_deref(),
                    body.client_assertion_type.as_deref(),
                    body.client_assertion.as_deref(),
                )
                .await
                {
                    Ok(cid) => Some(cid),
                    Err(resp) => return resp,
                }
            } else {
                None
            };

            let refresh_bind = crate::identity::RefreshBindContext {
                authenticated_client_id,
                dpop_jti,
            };

            match state
                .identity
                .refresh_tokens_for_resource(
                    &realm_id,
                    &refresh_token,
                    dpop_jkt.as_deref(),
                    Some(&refresh_bind),
                    body.resource.as_deref(),
                )
                .await
            {
                Ok(tokens) => {
                    crate::metrics::metrics()
                        .tokens_issued_total
                        .with_label_values(&[
                            realm_id.as_uuid().to_string().as_str(),
                            "refresh_token",
                        ])
                        .inc();
                    let resp = pb::OidcTokenResponse {
                        access_token: tokens.access_token().to_string(),
                        id_token: String::new(),
                        token_type: if dpop_jkt.is_some() { "DPoP" } else { "Bearer" }.to_string(),
                        expires_in: 900,
                        refresh_token: tokens.refresh_token().to_string(),
                    };
                    (StatusCode::OK, Json(proto_to_rest_json(&resp))).into_response()
                }
                Err(e) => refresh_error_to_response(&e).into_response(),
            }
        }
        "client_credentials" => {
            let (cc_client_id, cc_client_secret) = match resolve_client_credentials(
                &headers,
                Some(body.client_id.as_str()),
                body.client_secret.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(resp) => return resp,
            };
            let proto_req = pb::ClientCredentialsRequest {
                client_id: cc_client_id.unwrap_or_default(),
                client_secret: cc_client_secret.unwrap_or_default(),
                scope: body.scope,
            };

            let mut request = match proto_client_creds_to_domain(&proto_req) {
                Ok(r) => r,
                Err(_) => return invalid_client_response(),
            };
            request.resource.clone_from(&body.resource);
            request.dpop_jkt = dpop_jkt.clone();
            request.client_assertion_type = body.client_assertion_type;
            request.client_assertion = body.client_assertion.as_deref().map(str::to_string);

            let realm_str = realm_id.as_uuid().to_string();
            match crate::identity::client_auth::client_credentials_token(
                &state.identity,
                &realm_id,
                request,
            )
            .await
            {
                Ok(response) => {
                    crate::metrics::metrics()
                        .auth_attempts_total
                        .with_label_values(&[realm_str.as_str(), "success"])
                        .inc();
                    crate::metrics::metrics()
                        .tokens_issued_total
                        .with_label_values(&[realm_str.as_str(), "client_credentials"])
                        .inc();
                    let mut cc_resp = pb::ClientCredentialsResponse::from(&response);
                    if dpop_jkt.is_some() {
                        cc_resp.token_type = "DPoP".to_string();
                    }
                    (StatusCode::OK, Json(proto_to_rest_json(&cc_resp))).into_response()
                }
                Err(e) => {
                    crate::metrics::metrics()
                        .auth_attempts_total
                        .with_label_values(&[realm_str.as_str(), "failure"])
                        .inc();
                    identity_error_response(&e)
                }
            }
        }
        "urn:ietf:params:oauth:grant-type:device_code" => {
            if let Err(resp) = enforce_confidential_client_auth(
                &state,
                &realm_id,
                &headers,
                &body.client_id,
                body.client_secret.as_deref(),
                ClientAssertion {
                    assertion_type: body.client_assertion_type.as_deref(),
                    assertion: body.client_assertion.as_deref(),
                    check: AssertionCheck::Here,
                },
            )
            .await
            {
                return resp;
            }

            let Some(device_code) = body.device_code else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(
                        serde_json::json!({"error": "device_code required for device_code grant"}),
                    ),
                )
                    .into_response();
            };

            let oauth_client_id = match body.client_id.parse::<uuid::Uuid>() {
                Ok(u) => ClientId::new(u),
                Err(_) => return invalid_client_response(),
            };

            match state
                .identity
                .poll_device_token(
                    &realm_id,
                    &device_code,
                    &oauth_client_id,
                    dpop_jkt.as_deref(),
                )
                .await
            {
                Ok(response) => {
                    crate::metrics::metrics()
                        .tokens_issued_total
                        .with_label_values(&[
                            realm_id.as_uuid().to_string().as_str(),
                            "urn:ietf:params:oauth:grant-type:device_code",
                        ])
                        .inc();
                    crate::metrics::metrics().active_sessions.inc();
                    (
                        StatusCode::OK,
                        Json(proto_to_rest_json(&pb::OidcTokenResponse::from(&response))),
                    )
                        .into_response()
                }
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        "urn:ietf:params:oauth:grant-type:jwt-bearer" => {
            let Some(assertion) = body.assertion else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "assertion required for jwt-bearer grant"})),
                )
                    .into_response();
            };
            let oauth_client_id = match body.client_id.parse::<uuid::Uuid>() {
                Ok(u) => ClientId::new(u),
                Err(_) => return invalid_client_response(),
            };
            let request = JwtBearerRequest {
                client_id: oauth_client_id,
                assertion: assertion.expose().to_string(),
                scope: body.scope,
                dpop_jkt: dpop_jkt.clone(),
            };
            match state.identity.jwt_bearer_token(&realm_id, &request).await {
                Ok(response) => {
                    crate::metrics::metrics()
                        .tokens_issued_total
                        .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "jwt_bearer"])
                        .inc();
                    let token_resp = pb::OidcTokenResponse {
                        access_token: response.access_token().to_string(),
                        id_token: String::new(),
                        token_type: if dpop_jkt.is_some() {
                            "DPoP".to_string()
                        } else {
                            "Bearer".to_string()
                        },
                        expires_in: response.expires_in(),
                        refresh_token: String::new(),
                    };
                    (StatusCode::OK, Json(proto_to_rest_json(&token_resp))).into_response()
                }
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        "urn:ietf:params:oauth:grant-type:token-exchange" => {
            let authenticated_client_id = match verify_endpoint_client_or_assertion(
                &state,
                &realm_id,
                &headers,
                Some(body.client_id.as_str()),
                body.client_secret.as_deref(),
                body.client_assertion_type.as_deref(),
                body.client_assertion.as_deref(),
            )
            .await
            {
                Ok(id) => id,
                Err(resp) => return resp,
            };

            let subject_token = match body.subject_token {
                Some(t) => t,
                None => return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "subject_token is required for token-exchange grant"
                    })),
                )
                    .into_response(),
            };
            let request = crate::identity::Rfc8693Request {
                client_id: authenticated_client_id,
                subject_token: subject_token.expose().to_string(),
                subject_token_type: body
                    .subject_token_type
                    .unwrap_or_else(|| "urn:ietf:params:oauth:token-type:access_token".to_string()),
                actor_token: body.actor_token.as_deref().map(str::to_string),
                actor_token_type: body.actor_token_type,
                requested_token_type: body.requested_token_type,
                scope: body.scope,
                resource: body.resource,
                audience: body.audience,
                dpop_jkt: dpop_jkt.clone(),
                dpop_jti,
            };
            match state
                .identity
                .rfc8693_token_exchange(&realm_id, &request)
                .await
            {
                Ok(resp) => {
                    crate::metrics::metrics()
                        .tokens_issued_total
                        .with_label_values(&[
                            realm_id.as_uuid().to_string().as_str(),
                            "token_exchange",
                        ])
                        .inc();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "access_token": resp.access_token,
                            "issued_token_type": resp.issued_token_type,
                            "token_type": resp.token_type,
                            "expires_in": resp.expires_in,
                            "scope": resp.scope,
                        })),
                    )
                        .into_response()
                }
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        MAGIC_LINK_GRANT_TYPE => {
            let Some(link_token) = body.token.clone() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "token is required for the magic-link grant"
                    })),
                )
                    .into_response();
            };
            let user_agent = headers
                .get(axum::http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            match exchange_magic_link(
                &state,
                &realm_id,
                &link_token,
                Some(client_ip.as_str()),
                user_agent,
            )
            .await
            {
                Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "unsupported_grant_type",
                "error_code": crate::protocol::error_codes::UNSUPPORTED_GRANT_TYPE,
            })),
        )
            .into_response(),
    }
}

async fn token_revocation(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpRevocationBody>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    if let Err(resp) = check_claimed_client_rate_limit(
        &state,
        &realm_id,
        &headers,
        body.client_id.as_deref(),
        peer_addr,
        ClientBudget::Token,
    ) {
        return resp;
    }
    let client_id = match verify_revocation_client(&state, &realm_id, &headers, &body).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let request = crate::identity::TokenRevocationRequest {
        token: body.token.expose().to_string(),
        token_type_hint: body.token_type_hint,
        revoking_client_id: Some(client_id.clone()),
    };

    let mut resp = match state.identity.revoke_token(&realm_id, &request).await {
        Ok(()) => {
            crate::metrics::metrics().active_sessions.dec();
            StatusCode::OK.into_response()
        }
        Err(crate::identity::IdentityError::InvalidToken) => StatusCode::OK.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    };
    apply_cors_to_response(&mut resp, &state, &realm_id, &client_id, &headers).await;
    resp
}

async fn token_introspection(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpIntrospectionBody>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    if let Err(resp) = check_claimed_client_rate_limit(
        &state,
        &realm_id,
        &headers,
        body.client_id.as_deref(),
        peer_addr,
        ClientBudget::Token,
    ) {
        return resp;
    }
    let client_id = match verify_introspection_client(&state, &realm_id, &headers, &body).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let request = crate::identity::TokenIntrospectionRequest {
        token: body.token.expose().to_string(),
        token_type_hint: body.token_type_hint,
        introspecting_client_id: Some(client_id.clone()),
    };

    let mut resp = match state.identity.introspect_token(&realm_id, &request).await {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    };
    apply_cors_to_response(&mut resp, &state, &realm_id, &client_id, &headers).await;
    resp
}

async fn oauth_decide_permission(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    let token = match headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        Some(t) => t.to_string(),
        None => {
            return (StatusCode::OK, Json(serde_json::json!({"allowed": false}))).into_response()
        }
    };

    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    match validate_user_token_with_dpop(&headers, &state, &realm_id, &token, method.as_str(), &htu)
        .await
    {
        Ok(_) => {}
        Err(unavailable) if unavailable.0 == StatusCode::SERVICE_UNAVAILABLE => {
            return unavailable.into_response();
        }
        Err(_) => {
            return (StatusCode::OK, Json(serde_json::json!({"allowed": false}))).into_response();
        }
    }

    let permission = match body.get("permission").and_then(|v| v.as_str()) {
        Some(p) => p.to_string(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "permission field required"})),
            )
                .into_response()
        }
    };

    let organization_id = body
        .get("organization_id")
        .and_then(|v| v.as_str())
        .map(String::from);
    let resource = body
        .get("resource")
        .and_then(|v| v.as_str())
        .map(String::from);

    let request = crate::identity::oidc::DecidePermissionRequest {
        token,
        permission,
        organization_id,
        resource,
    };

    match state
        .identity
        .decide_token_permission(&realm_id, &request)
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn device_authorization(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    JsonOrForm(mut body): JsonOrForm<HttpDeviceAuthorizationBody>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    backfill_client_id(
        &headers,
        &mut body.client_id,
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    );
    let client_id = match body.client_id.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return invalid_client_response(),
    };
    if let Err(resp) = check_token_rate_limit(&state, &realm_id, &client_id) {
        return resp;
    }

    if let Err(resp) = enforce_confidential_client_auth(
        &state,
        &realm_id,
        &headers,
        &body.client_id,
        body.client_secret.as_deref(),
        ClientAssertion {
            assertion_type: body.client_assertion_type.as_deref(),
            assertion: body.client_assertion.as_deref(),
            check: AssertionCheck::Here,
        },
    )
    .await
    {
        return resp;
    }

    let request = crate::identity::DeviceAuthorizationRequest {
        client_id,
        scope: body.scope,
    };

    match state.identity.device_authorize(&realm_id, &request).await {
        Ok(response) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::DeviceAuthorizationResponse::from(
                &response,
            ))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn userinfo(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_token"})),
        )
            .into_response();
    };

    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    if let Err(e) =
        validate_user_token_with_dpop(&headers, &state, &realm_id, token, method.as_str(), &htu)
            .await
    {
        return e.into_response();
    }

    match state.identity.userinfo(&realm_id, token).await {
        Ok(info) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::UserInfoResponse::from(&info))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn me_permissions(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };

    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_token"})),
        )
            .into_response();
    };

    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let claims = match validate_user_token_with_dpop(
        &headers,
        &state,
        &realm_id,
        token,
        method.as_str(),
        &htu,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };

    let Ok(user_id) = claims.sub.parse::<UserId>() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_token"})),
        )
            .into_response();
    };

    let parse_org = |raw: &str| {
        uuid::Uuid::parse_str(raw.strip_prefix("org_").unwrap_or(raw))
            .ok()
            .map(crate::core::OrganizationId::new)
    };
    let requested = match params.get("org_id") {
        None => claims.oid.as_deref().and_then(parse_org),
        Some(raw) => {
            let Some(org) = parse_org(raw) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "org_id is not an organization ID",
                    })),
                )
                    .into_response();
            };
            match state
                .identity
                .get_membership(&realm_id, &org, &user_id)
                .await
            {
                Ok(Some(_)) => Some(org),
                Ok(None) | Err(crate::identity::IdentityError::OrganizationNotFound) => {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "error": "forbidden",
                            "error_description": "not a member of this organization",
                        })),
                    )
                        .into_response();
                }
                Err(e) => return identity_error_to_response(&e).into_response(),
            }
        }
    };

    let org_id = match state
        .identity
        .active_org_context(&realm_id, requested)
        .await
    {
        Ok(org_id) => org_id,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let scope = params.get("scope").cloned();

    let authority = match state
        .identity
        .live_token_authority(&realm_id, &claims, org_id.as_ref(), scope.as_deref())
        .await
    {
        Ok(a) => a,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    (
        StatusCode::OK,
        Json(MePermissionsResponse {
            roles: authority.roles,
            groups: authority.groups,
            permissions: authority.permissions,
            scope,
        }),
    )
        .into_response()
}

async fn self_list_consents(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let user_id = match super::auth::extract_first_party_user_auth(
        &headers,
        &state,
        &realm_id,
        method.as_str(),
        &htu,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    match state
        .identity
        .list_consents_by_user(&realm_id, &user_id)
        .await
    {
        Ok(entries) => {
            let body = serde_json::json!({
                "items": entries.iter().map(|e| serde_json::json!({
                    "client_id": e.record.client_id.as_uuid().to_string(),
                    "client_name": e.client_name,
                    "client_logo_url": e.client_logo_url,
                    "scopes": e.record.granted_scopes,
                    "granted_at": e.record.granted_at.as_micros(),
                    "updated_at": e.record.updated_at.as_micros(),
                })).collect::<Vec<_>>(),
            });
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn self_revoke_consent(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    axum::extract::Path(client_id_str): axum::extract::Path<String>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let (user_id, claims) = match super::auth::extract_user_auth_claims(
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
    let Ok(uuid) = client_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid client_id"})),
        )
            .into_response();
    };
    let client_id = crate::core::ClientId::new(uuid);
    let own_consent = claims
        .client_id()
        .and_then(|raw| raw.parse::<crate::core::ClientId>().ok())
        .is_some_and(|issued_to| issued_to == client_id);
    if !own_consent {
        match crate::protocol::admin_auth::token_client_may_administer(
            &state.identity,
            &realm_id,
            &claims,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => return super::auth::third_party_token_forbidden().into_response(),
            Err(e) => return super::auth::identity_error_to_response(&e).into_response(),
        }
    }
    match state
        .identity
        .revoke_consent(
            &realm_id,
            &user_id,
            &client_id,
            &crate::audit::Actor::User(user_id.clone()),
        )
        .await
    {
        Ok(_) => (StatusCode::NO_CONTENT, ()).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn realm_oidc_discovery(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let now_micros = state.clock.now().as_micros();
    if !state.jwks_rate_limiter.check(&client_ip, now_micros) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            Json(serde_json::json!({"error": "too_many_requests"})),
        )
            .into_response();
    }
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    match state.identity.realm_oidc_discovery(&realm_id).await {
        Ok(doc) => (StatusCode::OK, Json(doc)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn realm_jwks(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let now_micros = state.clock.now().as_micros();
    if !state.jwks_rate_limiter.check(&client_ip, now_micros) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            Json(serde_json::json!({"error": "too_many_requests"})),
        )
            .into_response();
    }
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    match state.identity.realm_jwks(&realm_id).await {
        Ok(doc) => (StatusCode::OK, Json(doc)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn realm_authorize_browser_redirect(
    Path(realm_name): Path<String>,
    uri: axum::http::Uri,
) -> Response {
    ui_authorize_redirect(
        &format!("/ui/realms/{realm_name}/oauth/authorize"),
        uri.query(),
    )
}

async fn realm_authorize(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Path(realm_name): Path<String>,
    body: AuthorizePost,
) -> impl IntoResponse {
    let body = match body {
        AuthorizePost::Json(body) => body,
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

    let request =
        match non_interactive_authorization_request(&state, &realm_id, body, authenticated_user_id)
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

#[allow(clippy::too_many_lines)]
async fn realm_token_exchange(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
    JsonOrForm(mut body): JsonOrForm<HttpTokenRequest>,
) -> Response {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    backfill_client_id(
        &headers,
        &mut body.client_id,
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    );

    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);

    let rate_limited = match body.client_id.parse::<uuid::Uuid>() {
        Ok(client_uuid) => check_token_rate_limit(&state, &realm_id, &ClientId::new(client_uuid)),
        Err(_) => check_anonymous_token_rate_limit(&state, &realm_id, &client_ip),
    };
    if let Err(resp) = rate_limited {
        return resp;
    }

    let assertion_presented = match screen_presented_assertion(
        &headers,
        body.client_secret.as_deref(),
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    ) {
        Ok(presented) => presented.is_some(),
        Err(resp) => return resp,
    };
    let grant_type = body.grant_type.as_deref().unwrap_or("authorization_code");

    if assertion_presented && !GRANTS_AUTHENTICATING_CLIENT.contains(&grant_type) {
        if let Err(resp) = verify_assertion_client(
            &state,
            &realm_id,
            &headers,
            Some(body.client_id.as_str()),
            body.client_secret.as_deref(),
            body.client_assertion_type.as_deref(),
            body.client_assertion.as_deref(),
        )
        .await
        {
            return resp;
        }
    }

    let now_secs = state.clock.now().as_secs();
    let dpop_proof: Option<(String, Option<String>)> =
        if let Some(proof) = headers.get("DPoP").and_then(|v| v.to_str().ok()) {
            let base_issuer = match super::auth::issuer(&state.identity).await {
                Ok(issuer) => issuer,
                Err(response) => return response,
            };
            let expected_htu = format!("{base_issuer}/realms/{realm_name}/token");
            match crate::identity::dpop::validate_dpop_proof(
                proof,
                "POST",
                &expected_htu,
                now_secs,
                None,
                None,
            ) {
                Ok(validated) => {
                    let nonce_valid = match validated.nonce.as_deref() {
                        None => false,
                        Some(n) => state
                            .identity
                            .get_realm_dpop_nonce_secret(&realm_id)
                            .await
                            .ok()
                            .map(|s| crate::identity::dpop::is_valid_dpop_nonce(&s, n, now_secs))
                            .unwrap_or_else(|| state.dpop.is_valid_nonce(n, now_secs)),
                    };
                    if !nonce_valid {
                        let mut err_resp = token_error_to_response(
                            &crate::identity::error::IdentityError::DPopNonceInvalid,
                        )
                        .into_response();
                        let current_nonce = state
                            .identity
                            .get_realm_dpop_nonce_secret(&realm_id)
                            .await
                            .ok()
                            .map(|s| crate::identity::dpop::current_dpop_nonce(&s, now_secs))
                            .unwrap_or_else(|| state.dpop.current_nonce(now_secs));
                        if let Ok(val) = axum::http::HeaderValue::from_str(&current_nonce) {
                            err_resp.headers_mut().insert("DPoP-Nonce", val);
                        }
                        return err_resp;
                    }
                    let engine_jti = if GRANTS_CHECKING_DPOP_BINDING.contains(&grant_type) {
                        Some(validated.jti)
                    } else {
                        if let Err(e) = state
                            .identity
                            .check_and_record_dpop_jti(&realm_id, &validated.jti, now_secs)
                            .await
                        {
                            return token_error_to_response(&e).into_response();
                        }
                        None
                    };
                    Some((validated.jkt, engine_jti))
                }
                Err(e) => return token_error_to_response(&e).into_response(),
            }
        } else {
            None
        };
    let (dpop_jkt, dpop_jti) = dpop_proof.map_or((None, None), |(jkt, jti)| (Some(jkt), jti));

    let mut resp = match grant_type {
        "authorization_code" => {
            if let Err(resp) = enforce_confidential_client_auth(
                &state,
                &realm_id,
                &headers,
                &body.client_id,
                body.client_secret.as_deref(),
                ClientAssertion {
                    assertion_type: body.client_assertion_type.as_deref(),
                    assertion: body.client_assertion.as_deref(),
                    check: AssertionCheck::ByEngine,
                },
            )
            .await
            {
                return resp;
            }
            let (Some(code), Some(redirect_uri)) = (body.code, body.redirect_uri) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "code and redirect_uri required"})),
                )
                    .into_response();
            };
            let proto_req = pb::TokenExchangeRequest {
                client_id: body.client_id,
                code: code.expose().to_string(),
                redirect_uri,
                code_verifier: body.code_verifier.as_deref().map(str::to_string),
            };
            let mut request = match proto_token_exchange_to_domain(&proto_req) {
                Ok(r) => r,
                Err(_) => return invalid_client_response(),
            };
            request.resource.clone_from(&body.resource);
            request.dpop_jkt = dpop_jkt.clone();
            request.client_assertion_type = body.client_assertion_type;
            request.client_assertion = body.client_assertion.as_deref().map(str::to_string);
            match state
                .identity
                .exchange_authorization_code(&realm_id, &request)
                .await
            {
                Ok(response) => {
                    let mut token_resp = pb::OidcTokenResponse::from(&response);
                    if dpop_jkt.is_some() {
                        token_resp.token_type = "DPoP".to_string();
                    }
                    (StatusCode::OK, Json(proto_to_rest_json(&token_resp))).into_response()
                }
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        "refresh_token" => {
            let Some(refresh_token) = body.refresh_token else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "refresh_token required"})),
                )
                    .into_response();
            };
            let authenticated_client_id = if parse_basic_auth(&headers).is_some()
                || !body.client_id.trim().is_empty()
                || assertion_presented
            {
                match verify_endpoint_client_or_assertion(
                    &state,
                    &realm_id,
                    &headers,
                    Some(body.client_id.as_str()),
                    body.client_secret.as_deref(),
                    body.client_assertion_type.as_deref(),
                    body.client_assertion.as_deref(),
                )
                .await
                {
                    Ok(cid) => Some(cid),
                    Err(resp) => return resp,
                }
            } else {
                None
            };
            let refresh_bind = crate::identity::RefreshBindContext {
                authenticated_client_id,
                dpop_jti,
            };
            match state
                .identity
                .refresh_tokens_for_resource(
                    &realm_id,
                    &refresh_token,
                    dpop_jkt.as_deref(),
                    Some(&refresh_bind),
                    body.resource.as_deref(),
                )
                .await
            {
                Ok(tokens) => {
                    let resp = pb::OidcTokenResponse {
                        access_token: tokens.access_token().to_string(),
                        id_token: String::new(),
                        token_type: if dpop_jkt.is_some() { "DPoP" } else { "Bearer" }.to_string(),
                        expires_in: 900,
                        refresh_token: tokens.refresh_token().to_string(),
                    };
                    (StatusCode::OK, Json(proto_to_rest_json(&resp))).into_response()
                }
                Err(e) => refresh_error_to_response(&e).into_response(),
            }
        }
        "client_credentials" => {
            let (cc_client_id, cc_client_secret) = match resolve_client_credentials(
                &headers,
                Some(body.client_id.as_str()),
                body.client_secret.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(resp) => return resp,
            };
            let proto_req = pb::ClientCredentialsRequest {
                client_id: cc_client_id.unwrap_or_default(),
                client_secret: cc_client_secret.unwrap_or_default(),
                scope: body.scope,
            };
            let mut request = match proto_client_creds_to_domain(&proto_req) {
                Ok(r) => r,
                Err(_) => return invalid_client_response(),
            };
            request.resource.clone_from(&body.resource);
            request.dpop_jkt = dpop_jkt.clone();
            request.client_assertion_type = body.client_assertion_type;
            request.client_assertion = body.client_assertion.as_deref().map(str::to_string);
            match crate::identity::client_auth::client_credentials_token(
                &state.identity,
                &realm_id,
                request,
            )
            .await
            {
                Ok(response) => {
                    let resp = pb::OidcTokenResponse {
                        access_token: response.access_token().to_string(),
                        id_token: String::new(),
                        token_type: if dpop_jkt.is_some() {
                            "DPoP".to_string()
                        } else {
                            "Bearer".to_string()
                        },
                        expires_in: response.expires_in(),
                        refresh_token: String::new(),
                    };
                    (StatusCode::OK, Json(proto_to_rest_json(&resp))).into_response()
                }
                Err(e) => identity_error_response(&e),
            }
        }
        "urn:ietf:params:oauth:grant-type:device_code" => {
            if let Err(resp) = enforce_confidential_client_auth(
                &state,
                &realm_id,
                &headers,
                &body.client_id,
                body.client_secret.as_deref(),
                ClientAssertion {
                    assertion_type: body.client_assertion_type.as_deref(),
                    assertion: body.client_assertion.as_deref(),
                    check: AssertionCheck::Here,
                },
            )
            .await
            {
                return resp;
            }

            let Some(device_code) = body.device_code else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "device_code required"})),
                )
                    .into_response();
            };
            let oauth_client_id = match body.client_id.parse::<uuid::Uuid>() {
                Ok(u) => ClientId::new(u),
                Err(_) => return invalid_client_response(),
            };
            match state
                .identity
                .poll_device_token(
                    &realm_id,
                    &device_code,
                    &oauth_client_id,
                    dpop_jkt.as_deref(),
                )
                .await
            {
                Ok(response) => (
                    StatusCode::OK,
                    Json(proto_to_rest_json(&pb::OidcTokenResponse::from(&response))),
                )
                    .into_response(),
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        "urn:ietf:params:oauth:grant-type:jwt-bearer" => {
            let Some(assertion) = body.assertion else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "assertion required for jwt-bearer grant"})),
                )
                    .into_response();
            };
            let oauth_client_id = match body.client_id.parse::<uuid::Uuid>() {
                Ok(u) => ClientId::new(u),
                Err(_) => return invalid_client_response(),
            };
            let request = JwtBearerRequest {
                client_id: oauth_client_id,
                assertion: assertion.expose().to_string(),
                scope: body.scope,
                dpop_jkt: dpop_jkt.clone(),
            };
            match state.identity.jwt_bearer_token(&realm_id, &request).await {
                Ok(response) => {
                    crate::metrics::metrics()
                        .tokens_issued_total
                        .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "jwt_bearer"])
                        .inc();
                    let token_resp = pb::OidcTokenResponse {
                        access_token: response.access_token().to_string(),
                        id_token: String::new(),
                        token_type: if dpop_jkt.is_some() {
                            "DPoP".to_string()
                        } else {
                            "Bearer".to_string()
                        },
                        expires_in: response.expires_in(),
                        refresh_token: String::new(),
                    };
                    (StatusCode::OK, Json(proto_to_rest_json(&token_resp))).into_response()
                }
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        "urn:ietf:params:oauth:grant-type:token-exchange" => {
            let authenticated_client_id = match verify_endpoint_client_or_assertion(
                &state,
                &realm_id,
                &headers,
                Some(body.client_id.as_str()),
                body.client_secret.as_deref(),
                body.client_assertion_type.as_deref(),
                body.client_assertion.as_deref(),
            )
            .await
            {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            let subject_token = match body.subject_token {
                Some(t) => t,
                None => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": "invalid_request",
                            "error_description": "subject_token is required"
                        })),
                    )
                        .into_response();
                }
            };
            let request = crate::identity::Rfc8693Request {
                client_id: authenticated_client_id,
                subject_token: subject_token.expose().to_string(),
                subject_token_type: body
                    .subject_token_type
                    .unwrap_or_else(|| "urn:ietf:params:oauth:token-type:access_token".to_string()),
                actor_token: body.actor_token.as_deref().map(str::to_string),
                actor_token_type: body.actor_token_type,
                requested_token_type: body.requested_token_type,
                scope: body.scope,
                resource: body.resource,
                audience: body.audience,
                dpop_jkt: dpop_jkt.clone(),
                dpop_jti,
            };
            match state
                .identity
                .rfc8693_token_exchange(&realm_id, &request)
                .await
            {
                Ok(resp) => {
                    crate::metrics::metrics()
                        .tokens_issued_total
                        .with_label_values(&[
                            realm_id.as_uuid().to_string().as_str(),
                            "token_exchange",
                        ])
                        .inc();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "access_token": resp.access_token,
                            "issued_token_type": resp.issued_token_type,
                            "token_type": resp.token_type,
                            "expires_in": resp.expires_in,
                            "scope": resp.scope,
                        })),
                    )
                        .into_response()
                }
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        MAGIC_LINK_GRANT_TYPE => {
            let Some(link_token) = body.token.clone() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "token is required for the magic-link grant"
                    })),
                )
                    .into_response();
            };
            let user_agent = headers
                .get(axum::http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            match exchange_magic_link(
                &state,
                &realm_id,
                &link_token,
                Some(client_ip.as_str()),
                user_agent,
            )
            .await
            {
                Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
                Err(e) => token_error_to_response(&e).into_response(),
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "unsupported_grant_type",
                "error_code": crate::protocol::error_codes::UNSUPPORTED_GRANT_TYPE,
            })),
        )
            .into_response(),
    };

    let nonce = state
        .identity
        .get_realm_dpop_nonce_secret(&realm_id)
        .await
        .ok()
        .map(|s| crate::identity::dpop::current_dpop_nonce(&s, now_secs))
        .unwrap_or_else(|| state.dpop.current_nonce(now_secs));
    if let Ok(val) = axum::http::HeaderValue::from_str(&nonce) {
        resp.headers_mut().insert("DPoP-Nonce", val);
    }

    resp
}

async fn realm_token_revocation(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpRevocationBody>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    if let Err(resp) = check_claimed_client_rate_limit(
        &state,
        &realm_id,
        &headers,
        body.client_id.as_deref(),
        peer_addr,
        ClientBudget::Token,
    ) {
        return resp;
    }
    let client_id = match verify_revocation_client(&state, &realm_id, &headers, &body).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let request = crate::identity::TokenRevocationRequest {
        token: body.token.expose().to_string(),
        token_type_hint: body.token_type_hint,
        revoking_client_id: Some(client_id.clone()),
    };
    let mut resp = match state.identity.revoke_token(&realm_id, &request).await {
        Ok(()) => {
            crate::metrics::metrics().active_sessions.dec();
            StatusCode::OK.into_response()
        }
        Err(crate::identity::IdentityError::InvalidToken) => StatusCode::OK.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    };
    apply_cors_to_response(&mut resp, &state, &realm_id, &client_id, &headers).await;
    resp
}

async fn realm_token_introspection(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpIntrospectionBody>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    if let Err(resp) = check_claimed_client_rate_limit(
        &state,
        &realm_id,
        &headers,
        body.client_id.as_deref(),
        peer_addr,
        ClientBudget::Token,
    ) {
        return resp;
    }
    let client_id = match verify_introspection_client(&state, &realm_id, &headers, &body).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let request = crate::identity::TokenIntrospectionRequest {
        token: body.token.expose().to_string(),
        token_type_hint: body.token_type_hint,
        introspecting_client_id: Some(client_id.clone()),
    };
    let mut resp = match state.identity.introspect_token(&realm_id, &request).await {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    };
    apply_cors_to_response(&mut resp, &state, &realm_id, &client_id, &headers).await;
    resp
}

async fn realm_userinfo(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_token"})),
        )
            .into_response();
    };
    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    if let Err(e) =
        validate_user_token_with_dpop(&headers, &state, &realm_id, token, method.as_str(), &htu)
            .await
    {
        return e.into_response();
    }
    match state.identity.userinfo(&realm_id, token).await {
        Ok(info) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::UserInfoResponse::from(&info))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn realm_device_authorization(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<serde_json::Value>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut client_id_str = body
        .get("client_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    backfill_client_id(
        &headers,
        &mut client_id_str,
        body.get("client_assertion_type").and_then(|v| v.as_str()),
        body.get("client_assertion").and_then(|v| v.as_str()),
    );
    let client_id = match client_id_str.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return invalid_client_response(),
    };
    if let Err(resp) = check_token_rate_limit(&state, &realm_id, &client_id) {
        return resp;
    }
    if let Err(resp) = enforce_confidential_client_auth(
        &state,
        &realm_id,
        &headers,
        &client_id_str,
        body.get("client_secret").and_then(|v| v.as_str()),
        ClientAssertion {
            assertion_type: body.get("client_assertion_type").and_then(|v| v.as_str()),
            assertion: body.get("client_assertion").and_then(|v| v.as_str()),
            check: AssertionCheck::Here,
        },
    )
    .await
    {
        return resp;
    }
    let request = crate::identity::DeviceAuthorizationRequest {
        client_id,
        scope: body
            .get("scope")
            .and_then(|v| v.as_str())
            .map(str::to_string),
    };
    match state.identity.device_authorize(&realm_id, &request).await {
        Ok(response) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::DeviceAuthorizationResponse::from(
                &response,
            ))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

fn dcr_invalid_metadata(description: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid_client_metadata",
            "error_description": description,
        })),
    )
        .into_response()
}

async fn realm_register_client_dynamic(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let realm = match state.identity.get_realm(&realm_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "realm not found"})),
            )
                .into_response()
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let dcr_policy = realm.config().dcr_policy.clone().unwrap_or_default();
    match dcr_policy {
        crate::identity::DcrPolicy::Disabled => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "dynamic client registration is disabled for this realm"})),
            )
                .into_response();
        }
        crate::identity::DcrPolicy::Open => {
            tracing::warn!(
                realm_id = %realm_id.as_uuid(),
                "Open DCR policy allows unauthenticated client registration; \
                 consider switching to `authenticated` mode"
            );
        }
        crate::identity::DcrPolicy::Authenticated => {
            let token = match extract_bearer_token(&headers) {
                Ok(t) => t,
                Err((status, body)) => return (status, body).into_response(),
            };
            let htu = match super::auth::issuer(&state.identity).await {
                Ok(issuer) => format!("{issuer}{}", uri.path()),
                Err(response) => return response,
            };
            let claims = match validate_user_token_with_dpop(
                &headers,
                &state,
                &realm_id,
                &token,
                method.as_str(),
                &htu,
            )
            .await
            {
                Ok(claims) => claims,
                Err(unavailable) if unavailable.0 == StatusCode::SERVICE_UNAVAILABLE => {
                    return unavailable.into_response();
                }
                Err(_) => {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({
                            "error": "unauthorized",
                            "error_description": "a valid bearer token is required to register clients in this realm"
                        })),
                    )
                        .into_response();
                }
            };
            if let Err(resp) = require_dcr_initial_access(&state, &realm_id, &claims).await {
                return resp;
            }
        }
    }
    let mut body = body;
    let extras = {
        let mut keys_only = serde_json::Map::new();
        if let serde_json::Value::Object(map) = &mut body {
            for field in [
                "jwks",
                "jwks_uri",
                "token_endpoint_auth_method",
                "dpop_bound_access_tokens",
            ] {
                if let Some(v) = map.remove(field) {
                    keys_only.insert(field.to_string(), v);
                }
            }
        }
        match split_registration_body(serde_json::Value::Object(keys_only)) {
            Ok((_, extras)) => extras,
            Err(description) => return dcr_invalid_metadata(&description),
        }
    };
    let auth_method = match resolve_dcr_auth_method(&extras, DcrAuthMethod::None) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let generated = auth_method
        .mints_secret()
        .then(crate::identity::GeneratedClientSecret::generate);
    let generated_secret = generated.as_ref().map(|g| g.expose().to_string());
    let client_name = body
        .get("client_name")
        .and_then(|v| v.as_str())
        .unwrap_or("Dynamic Client")
        .to_string();
    let redirect_uris: Vec<String> = body
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let grant_types: Vec<String> = match body.get("grant_types") {
        None | Some(serde_json::Value::Null) => vec!["authorization_code".to_string()],
        Some(serde_json::Value::Array(items)) => {
            let supported = match state.identity.oidc_discovery().await {
                Ok(discovery) => discovery.grant_types_supported,
                Err(e) => return identity_error_to_response(&e).into_response(),
            };
            let mut requested = Vec::with_capacity(items.len());
            for item in items {
                let Some(name) = item.as_str() else {
                    return dcr_invalid_metadata("grant_types entries must be strings");
                };
                if !supported.iter().any(|s| s == name) {
                    return dcr_invalid_metadata(&format!(
                        "grant_type '{name}' is not supported by this authorization server"
                    ));
                }
                if !requested.iter().any(|g: &String| g == name) {
                    requested.push(name.to_string());
                }
            }
            if requested.is_empty() {
                return dcr_invalid_metadata("grant_types must not be empty");
            }
            requested
        }
        Some(_) => return dcr_invalid_metadata("grant_types must be an array of strings"),
    };
    let requested_id_token_alg = match body.get("id_token_signed_response_alg") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(alg)) => Some(alg.as_str()),
        Some(_) => return dcr_invalid_metadata(DCR_UNSUPPORTED_ID_TOKEN_ALG),
    };
    let id_token_signed_response_alg = match resolve_dcr_id_token_alg(requested_id_token_alg) {
        Ok(alg) => alg,
        Err(description) => return dcr_invalid_metadata(description),
    };
    let base_slug = client_name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect::<String>();
    let slug = generate_unique_slug(state.clone(), &realm_id, &base_slug).await;
    let request = crate::identity::RegisterClientRequest {
        client_name,
        redirect_uris,
        cors_origins: Vec::new(),
        client_secret: None,
        generated_client_secret: generated,
        grant_types,
        require_consent: true,
        client_logo_url: None,
        slug: Some(slug),
        trust_level: crate::identity::ClientTrustLevel::ThirdParty,
        declared_scopes: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ],
        consent_spans_orgs: false,
        access_token_authorization: crate::identity::AccessTokenAuthorization::Embedded,
        jwks: extras.jwks.clone(),
        jwks_uri: extras.jwks_uri.clone(),
        id_token_signed_response_alg: Some(id_token_signed_response_alg),
        dpop_bound_access_tokens: extras.dpop_bound_access_tokens,
        mfa_required: None,
        require_pkce: true,
    };
    match state.identity.register_client(&realm_id, &request).await {
        Ok(client) => {
            let mut resp = serde_json::json!({
                "client_id": client.client_id().as_uuid().to_string(),
                "client_name": client.client_name(),
                "redirect_uris": client.redirect_uris(),
                "grant_types": client.grant_types(),
                "id_token_signed_response_alg": client.id_token_signed_response_alg().as_str(),
                "token_endpoint_auth_method": auth_method.as_str(),
            });
            if let Some(secret) = generated_secret {
                resp["client_secret"] = serde_json::json!(secret);
                resp["client_secret_expires_at"] = serde_json::json!(0);
            }
            if client.dpop_bound_access_tokens() {
                resp["dpop_bound_access_tokens"] = serde_json::json!(true);
            }
            if let Some(jwks) = client
                .jwks()
                .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok())
            {
                resp["jwks"] = jwks;
            }
            (StatusCode::CREATED, Json(resp)).into_response()
        }
        Err(e) => dcr_engine_refusal(&e),
    }
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    const CLIENT_AUTH: &str = "client_id=c&client_secret=CANARY-sec\
         &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion=CANARY-asr";

    fn assert_redacted(dbg: &str) {
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }

    #[test]
    fn revocation_body_is_zeroized_and_redacted() {
        let body: HttpRevocationBody =
            serde_urlencoded::from_str(&format!("token=CANARY-tok&{CLIENT_AUTH}"))
                .expect("form parses");
        assert_zeroize_on_drop(&body.token);
        assert_zeroize_on_drop(&body.client_secret);
        assert_zeroize_on_drop(&body.client_assertion);
        assert_eq!(body.token.expose(), "CANARY-tok");
        let dbg = format!("{body:?}");
        assert_redacted(&dbg);
        assert!(
            dbg.contains("client_id: Some(\"c\")"),
            "shape still prints: {dbg}"
        );
    }

    #[test]
    fn introspection_body_is_zeroized_and_redacted() {
        let body: HttpIntrospectionBody =
            serde_urlencoded::from_str(&format!("token=CANARY-tok&{CLIENT_AUTH}"))
                .expect("form parses");
        assert_zeroize_on_drop(&body.token);
        assert_zeroize_on_drop(&body.client_secret);
        assert_zeroize_on_drop(&body.client_assertion);
        assert_eq!(body.token.expose(), "CANARY-tok");
        assert_redacted(&format!("{body:?}"));
    }

    #[test]
    fn token_request_credentials_are_zeroized_and_redacted() {
        let body: HttpTokenRequest = serde_urlencoded::from_str(&format!(
            "grant_type=password&code=CANARY-code&code_verifier=CANARY-ver\
             &refresh_token=CANARY-rt&device_code=CANARY-dc&assertion=CANARY-jwt&token=CANARY-ml\
             &subject_token=CANARY-st&actor_token=CANARY-at&{CLIENT_AUTH}"
        ))
        .expect("form parses");
        assert_zeroize_on_drop(&body.code);
        assert_zeroize_on_drop(&body.code_verifier);
        assert_zeroize_on_drop(&body.refresh_token);
        assert_zeroize_on_drop(&body.client_secret);
        assert_zeroize_on_drop(&body.device_code);
        assert_zeroize_on_drop(&body.assertion);
        assert_zeroize_on_drop(&body.client_assertion);
        assert_zeroize_on_drop(&body.token);
        assert_zeroize_on_drop(&body.subject_token);
        assert_zeroize_on_drop(&body.actor_token);
        assert_redacted(&format!("{body:?}"));
    }

    #[test]
    fn par_request_client_credentials_are_zeroized() {
        let body: HttpParRequest = serde_urlencoded::from_str(&format!(
            "redirect_uri=https%3A%2F%2Fapp.test%2Fcb&{CLIENT_AUTH}"
        ))
        .expect("form parses");
        assert_zeroize_on_drop(&body.client_secret);
        assert_zeroize_on_drop(&body.client_assertion);
        assert_eq!(
            body.client_secret
                .as_ref()
                .map(crate::core::FormSecret::expose),
            Some("CANARY-sec")
        );
    }
}
