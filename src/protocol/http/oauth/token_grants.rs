use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::core::{ClientId, RealmId};
use crate::identity::JwtBearerRequest;
use crate::protocol::client_info::{extract_client_ip, PeerAddr};
use crate::protocol::convert::oauth::{
    proto_client_creds_to_domain, proto_token_exchange_to_domain,
};
use crate::protocol::proto::identity::v1 as pb;

use super::{
    apply_cors_to_response, backfill_client_id, check_anonymous_token_rate_limit,
    check_token_rate_limit, enforce_confidential_client_auth, exchange_magic_link,
    extract_realm_id, identity_error_response, identity_error_to_response, invalid_client_response,
    parse_basic_auth, proto_to_rest_json, refresh_error_to_response, resolve_client_credentials,
    resolve_realm_by_name, screen_presented_assertion, token_error_to_response,
    verify_assertion_client, verify_endpoint_client_or_assertion, AppState, AssertionCheck,
    ClientAssertion, HttpTokenRequest, JsonOrForm, GRANTS_AUTHENTICATING_CLIENT,
    GRANTS_CHECKING_DPOP_BINDING, MAGIC_LINK_GRANT_TYPE,
};

type GrantOutcome = Result<Response, Response>;

struct GrantContext<'a> {
    state: &'a Arc<AppState>,
    realm_id: &'a RealmId,
    headers: &'a HeaderMap,
    client_ip: &'a str,
    assertion_presented: bool,
    dpop_jkt: Option<String>,
    dpop_jti: Option<String>,
}

pub(super) async fn token_exchange(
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
    let nonce = realm_secret.map_or_else(
        || state.dpop.current_nonce(now_secs),
        |s| crate::identity::dpop::current_dpop_nonce(&s, now_secs),
    );
    if let Ok(val) = axum::http::HeaderValue::from_str(&nonce) {
        resp.headers_mut().insert("DPoP-Nonce", val);
    }

    resp
}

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

    let assertion_presented =
        match screen_token_client(&state, &realm_id, &headers, &body, &client_ip).await {
            Ok(presented) => presented,
            Err(resp) => return resp,
        };
    let grant_type = body.grant_type.as_deref().unwrap_or("authorization_code");

    let now_secs = state.clock.now().as_secs();
    let dpop_proof =
        match token_endpoint_dpop(&state, &realm_id, &headers, grant_type, now_secs).await {
            Ok(proof) => proof,
            Err(resp) => return resp,
        };
    let (dpop_jkt, dpop_jti) = dpop_proof.map_or((None, None), |(jkt, jti)| (Some(jkt), jti));

    let ctx = GrantContext {
        state: &state,
        realm_id: &realm_id,
        headers: &headers,
        client_ip: &client_ip,
        assertion_presented,
        dpop_jkt,
        dpop_jti,
    };
    let outcome = match grant_type {
        "authorization_code" => authorization_code_grant(ctx, body).await,
        "refresh_token" => refresh_token_grant(ctx, body).await,
        "client_credentials" => client_credentials_grant(ctx, body).await,
        "urn:ietf:params:oauth:grant-type:device_code" => device_code_grant(ctx, body).await,
        "urn:ietf:params:oauth:grant-type:jwt-bearer" => jwt_bearer_grant(ctx, body).await,
        "urn:ietf:params:oauth:grant-type:token-exchange" => token_exchange_grant(ctx, body).await,
        MAGIC_LINK_GRANT_TYPE => magic_link_grant(ctx, body).await,
        _ => Ok(unsupported_grant_type_response()),
    };
    match outcome {
        Ok(resp) | Err(resp) => resp,
    }
}

pub(super) async fn realm_token_exchange(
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

    let assertion_presented =
        match screen_token_client(&state, &realm_id, &headers, &body, &client_ip).await {
            Ok(presented) => presented,
            Err(resp) => return resp,
        };
    let grant_type = body.grant_type.as_deref().unwrap_or("authorization_code");

    let now_secs = state.clock.now().as_secs();
    let dpop_proof = match realm_token_endpoint_dpop(
        &state,
        &realm_id,
        &realm_name,
        &headers,
        grant_type,
        now_secs,
    )
    .await
    {
        Ok(proof) => proof,
        Err(resp) => return resp,
    };
    let (dpop_jkt, dpop_jti) = dpop_proof.map_or((None, None), |(jkt, jti)| (Some(jkt), jti));

    let ctx = GrantContext {
        state: &state,
        realm_id: &realm_id,
        headers: &headers,
        client_ip: &client_ip,
        assertion_presented,
        dpop_jkt,
        dpop_jti,
    };
    let outcome = match grant_type {
        "authorization_code" => realm_authorization_code_grant(ctx, body).await,
        "refresh_token" => realm_refresh_token_grant(ctx, body).await,
        "client_credentials" => realm_client_credentials_grant(ctx, body).await,
        "urn:ietf:params:oauth:grant-type:device_code" => realm_device_code_grant(ctx, body).await,
        "urn:ietf:params:oauth:grant-type:jwt-bearer" => jwt_bearer_grant(ctx, body).await,
        "urn:ietf:params:oauth:grant-type:token-exchange" => {
            realm_token_exchange_grant(ctx, body).await
        }
        MAGIC_LINK_GRANT_TYPE => magic_link_grant(ctx, body).await,
        _ => Ok(unsupported_grant_type_response()),
    };
    let mut resp = match outcome {
        Ok(resp) => resp,
        Err(refused) => return refused,
    };

    let nonce = current_token_dpop_nonce(&state, &realm_id, now_secs).await;
    if let Ok(val) = axum::http::HeaderValue::from_str(&nonce) {
        resp.headers_mut().insert("DPoP-Nonce", val);
    }

    resp
}

async fn screen_token_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body: &HttpTokenRequest,
    client_ip: &str,
) -> Result<bool, Response> {
    let rate_limited = match body.client_id.parse::<uuid::Uuid>() {
        Ok(client_uuid) => check_token_rate_limit(state, realm_id, &ClientId::new(client_uuid)),
        Err(_) => check_anonymous_token_rate_limit(state, realm_id, client_ip),
    };
    rate_limited?;

    let assertion_presented = match screen_presented_assertion(
        headers,
        body.client_secret.as_deref(),
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    ) {
        Ok(presented) => presented.is_some(),
        Err(resp) => return Err(resp),
    };
    let grant_type = body.grant_type.as_deref().unwrap_or("authorization_code");

    if assertion_presented && !GRANTS_AUTHENTICATING_CLIENT.contains(&grant_type) {
        verify_assertion_client(
            state,
            realm_id,
            headers,
            Some(body.client_id.as_str()),
            body.client_secret.as_deref(),
            body.client_assertion_type.as_deref(),
            body.client_assertion.as_deref(),
        )
        .await?;
    }
    Ok(assertion_presented)
}

async fn token_endpoint_dpop(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    grant_type: &str,
    now_secs: i64,
) -> Result<Option<(String, Option<String>)>, Response> {
    let Some(proof) = headers.get("DPoP").and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let expected_htu = match state.identity.oidc_discovery().await {
        Ok(discovery) => discovery.token_endpoint,
        Err(e) => return Err(identity_error_to_response(&e).into_response()),
    };
    let validated = match crate::identity::dpop::validate_dpop_proof(
        proof,
        "POST",
        &expected_htu,
        now_secs,
        None,
        None,
    ) {
        Ok(validated) => validated,
        Err(e) => return Err(token_error_to_response(&e).into_response()),
    };
    if !dpop_nonce_is_valid(state, realm_id, validated.nonce.as_deref(), now_secs).await {
        return Err(token_error_to_response(
            &crate::identity::error::IdentityError::DPopNonceInvalid,
        )
        .into_response());
    }
    let engine_jti = dpop_engine_jti(state, realm_id, grant_type, validated.jti, now_secs).await?;
    Ok(Some((validated.jkt, engine_jti)))
}

async fn realm_token_endpoint_dpop(
    state: &AppState,
    realm_id: &RealmId,
    realm_name: &str,
    headers: &HeaderMap,
    grant_type: &str,
    now_secs: i64,
) -> Result<Option<(String, Option<String>)>, Response> {
    let Some(proof) = headers.get("DPoP").and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let base_issuer = match super::super::auth::issuer(&state.identity).await {
        Ok(issuer) => issuer,
        Err(response) => return Err(response),
    };
    let expected_htu = format!("{base_issuer}/realms/{realm_name}/token");
    let validated = match crate::identity::dpop::validate_dpop_proof(
        proof,
        "POST",
        &expected_htu,
        now_secs,
        None,
        None,
    ) {
        Ok(validated) => validated,
        Err(e) => return Err(token_error_to_response(&e).into_response()),
    };
    if !dpop_nonce_is_valid(state, realm_id, validated.nonce.as_deref(), now_secs).await {
        let mut err_resp =
            token_error_to_response(&crate::identity::error::IdentityError::DPopNonceInvalid)
                .into_response();
        let current_nonce = current_token_dpop_nonce(state, realm_id, now_secs).await;
        if let Ok(val) = axum::http::HeaderValue::from_str(&current_nonce) {
            err_resp.headers_mut().insert("DPoP-Nonce", val);
        }
        return Err(err_resp);
    }
    let engine_jti = dpop_engine_jti(state, realm_id, grant_type, validated.jti, now_secs).await?;
    Ok(Some((validated.jkt, engine_jti)))
}

async fn dpop_nonce_is_valid(
    state: &AppState,
    realm_id: &RealmId,
    nonce: Option<&str>,
    now_secs: i64,
) -> bool {
    match nonce {
        None => false,
        Some(n) => state
            .identity
            .get_realm_dpop_nonce_secret(realm_id)
            .await
            .ok()
            .map_or_else(
                || state.dpop.is_valid_nonce(n, now_secs),
                |s| crate::identity::dpop::is_valid_dpop_nonce(&s, n, now_secs),
            ),
    }
}

async fn dpop_engine_jti(
    state: &AppState,
    realm_id: &RealmId,
    grant_type: &str,
    jti: String,
    now_secs: i64,
) -> Result<Option<String>, Response> {
    if GRANTS_CHECKING_DPOP_BINDING.contains(&grant_type) {
        return Ok(Some(jti));
    }
    if let Err(e) = state
        .identity
        .check_and_record_dpop_jti(realm_id, &jti, now_secs)
        .await
    {
        return Err(token_error_to_response(&e).into_response());
    }
    Ok(None)
}

async fn current_token_dpop_nonce(state: &AppState, realm_id: &RealmId, now_secs: i64) -> String {
    state
        .identity
        .get_realm_dpop_nonce_secret(realm_id)
        .await
        .ok()
        .map_or_else(
            || state.dpop.current_nonce(now_secs),
            |s| crate::identity::dpop::current_dpop_nonce(&s, now_secs),
        )
}

fn unsupported_grant_type_response() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "unsupported_grant_type",
            "error_code": crate::protocol::error_codes::UNSUPPORTED_GRANT_TYPE,
        })),
    )
        .into_response()
}

async fn authorization_code_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    enforce_confidential_client_auth(
        state,
        realm_id,
        headers,
        &body.client_id,
        body.client_secret.as_deref(),
        ClientAssertion {
            assertion_type: body.client_assertion_type.as_deref(),
            assertion: body.client_assertion.as_deref(),
            check: AssertionCheck::ByEngine,
        },
    )
    .await?;

    let (Some(code), Some(redirect_uri)) = (body.code, body.redirect_uri) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "code and redirect_uri required for authorization_code grant"})),
        )
            .into_response());
    };

    let proto_req = pb::TokenExchangeRequest {
        client_id: body.client_id,
        code: code.expose().to_string(),
        redirect_uri,
        code_verifier: body.code_verifier.as_deref().map(str::to_string),
    };

    let Ok(mut request) = proto_token_exchange_to_domain(&proto_req) else {
        return Err(invalid_client_response());
    };
    request.resource.clone_from(&body.resource);
    request.dpop_jkt = dpop_jkt.clone();
    request.client_assertion_type = body.client_assertion_type;
    request.client_assertion = body.client_assertion.as_deref().map(str::to_string);

    Ok(
        match state
            .identity
            .exchange_authorization_code(realm_id, &request)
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
        },
    )
}

async fn realm_authorization_code_grant(
    ctx: GrantContext<'_>,
    body: HttpTokenRequest,
) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    enforce_confidential_client_auth(
        state,
        realm_id,
        headers,
        &body.client_id,
        body.client_secret.as_deref(),
        ClientAssertion {
            assertion_type: body.client_assertion_type.as_deref(),
            assertion: body.client_assertion.as_deref(),
            check: AssertionCheck::ByEngine,
        },
    )
    .await?;
    let (Some(code), Some(redirect_uri)) = (body.code, body.redirect_uri) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "code and redirect_uri required"})),
        )
            .into_response());
    };
    let proto_req = pb::TokenExchangeRequest {
        client_id: body.client_id,
        code: code.expose().to_string(),
        redirect_uri,
        code_verifier: body.code_verifier.as_deref().map(str::to_string),
    };
    let Ok(mut request) = proto_token_exchange_to_domain(&proto_req) else {
        return Err(invalid_client_response());
    };
    request.resource.clone_from(&body.resource);
    request.dpop_jkt = dpop_jkt.clone();
    request.client_assertion_type = body.client_assertion_type;
    request.client_assertion = body.client_assertion.as_deref().map(str::to_string);
    Ok(
        match state
            .identity
            .exchange_authorization_code(realm_id, &request)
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
        },
    )
}

async fn refresh_token_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        assertion_presented,
        dpop_jkt,
        dpop_jti,
        ..
    } = ctx;
    let Some(refresh_token) = body.refresh_token else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "refresh_token required for refresh_token grant"})),
        )
            .into_response());
    };

    let authenticated_client_id = if parse_basic_auth(headers).is_some()
        || !body.client_id.trim().is_empty()
        || assertion_presented
    {
        match verify_endpoint_client_or_assertion(
            state,
            realm_id,
            headers,
            Some(body.client_id.as_str()),
            body.client_secret.as_deref(),
            body.client_assertion_type.as_deref(),
            body.client_assertion.as_deref(),
        )
        .await
        {
            Ok(cid) => Some(cid),
            Err(resp) => return Err(resp),
        }
    } else {
        None
    };

    let refresh_bind = crate::identity::RefreshBindContext {
        authenticated_client_id,
        dpop_jti,
    };

    Ok(
        match state
            .identity
            .refresh_tokens_for_resource(
                realm_id,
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
                    .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "refresh_token"])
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
        },
    )
}

async fn realm_refresh_token_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        assertion_presented,
        dpop_jkt,
        dpop_jti,
        ..
    } = ctx;
    let Some(refresh_token) = body.refresh_token else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "refresh_token required"})),
        )
            .into_response());
    };
    let authenticated_client_id = if parse_basic_auth(headers).is_some()
        || !body.client_id.trim().is_empty()
        || assertion_presented
    {
        match verify_endpoint_client_or_assertion(
            state,
            realm_id,
            headers,
            Some(body.client_id.as_str()),
            body.client_secret.as_deref(),
            body.client_assertion_type.as_deref(),
            body.client_assertion.as_deref(),
        )
        .await
        {
            Ok(cid) => Some(cid),
            Err(resp) => return Err(resp),
        }
    } else {
        None
    };
    let refresh_bind = crate::identity::RefreshBindContext {
        authenticated_client_id,
        dpop_jti,
    };
    Ok(
        match state
            .identity
            .refresh_tokens_for_resource(
                realm_id,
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
        },
    )
}

async fn client_credentials_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    let (cc_client_id, cc_client_secret) = match resolve_client_credentials(
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
    ) {
        Ok(pair) => pair,
        Err(resp) => return Err(resp),
    };
    let proto_req = pb::ClientCredentialsRequest {
        client_id: cc_client_id.unwrap_or_default(),
        client_secret: cc_client_secret.unwrap_or_default(),
        scope: body.scope,
    };

    let Ok(mut request) = proto_client_creds_to_domain(&proto_req) else {
        return Err(invalid_client_response());
    };
    request.resource.clone_from(&body.resource);
    request.dpop_jkt.clone_from(&dpop_jkt);
    request.client_assertion_type = body.client_assertion_type;
    request.client_assertion = body.client_assertion.as_deref().map(str::to_string);

    let realm_str = realm_id.as_uuid().to_string();
    Ok(
        match crate::identity::client_auth::client_credentials_token(
            &state.identity,
            realm_id,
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
        },
    )
}

async fn realm_client_credentials_grant(
    ctx: GrantContext<'_>,
    body: HttpTokenRequest,
) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    let (cc_client_id, cc_client_secret) = match resolve_client_credentials(
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
    ) {
        Ok(pair) => pair,
        Err(resp) => return Err(resp),
    };
    let proto_req = pb::ClientCredentialsRequest {
        client_id: cc_client_id.unwrap_or_default(),
        client_secret: cc_client_secret.unwrap_or_default(),
        scope: body.scope,
    };
    let Ok(mut request) = proto_client_creds_to_domain(&proto_req) else {
        return Err(invalid_client_response());
    };
    request.resource.clone_from(&body.resource);
    request.dpop_jkt.clone_from(&dpop_jkt);
    request.client_assertion_type = body.client_assertion_type;
    request.client_assertion = body.client_assertion.as_deref().map(str::to_string);
    Ok(
        match crate::identity::client_auth::client_credentials_token(
            &state.identity,
            realm_id,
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
        },
    )
}

async fn device_code_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    enforce_confidential_client_auth(
        state,
        realm_id,
        headers,
        &body.client_id,
        body.client_secret.as_deref(),
        ClientAssertion {
            assertion_type: body.client_assertion_type.as_deref(),
            assertion: body.client_assertion.as_deref(),
            check: AssertionCheck::Here,
        },
    )
    .await?;

    let Some(device_code) = body.device_code else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "device_code required for device_code grant"})),
        )
            .into_response());
    };

    let oauth_client_id = match body.client_id.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return Err(invalid_client_response()),
    };

    Ok(
        match state
            .identity
            .poll_device_token(
                realm_id,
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
        },
    )
}

async fn realm_device_code_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    enforce_confidential_client_auth(
        state,
        realm_id,
        headers,
        &body.client_id,
        body.client_secret.as_deref(),
        ClientAssertion {
            assertion_type: body.client_assertion_type.as_deref(),
            assertion: body.client_assertion.as_deref(),
            check: AssertionCheck::Here,
        },
    )
    .await?;

    let Some(device_code) = body.device_code else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "device_code required"})),
        )
            .into_response());
    };
    let oauth_client_id = match body.client_id.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return Err(invalid_client_response()),
    };
    Ok(
        match state
            .identity
            .poll_device_token(
                realm_id,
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
        },
    )
}

async fn jwt_bearer_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        dpop_jkt,
        ..
    } = ctx;
    let Some(assertion) = body.assertion else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "assertion required for jwt-bearer grant"})),
        )
            .into_response());
    };
    let oauth_client_id = match body.client_id.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return Err(invalid_client_response()),
    };
    let request = JwtBearerRequest {
        client_id: oauth_client_id,
        assertion: assertion.expose().to_string(),
        scope: body.scope,
        dpop_jkt: dpop_jkt.clone(),
    };
    Ok(
        match state.identity.jwt_bearer_token(realm_id, &request).await {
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
        },
    )
}

async fn token_exchange_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        dpop_jti,
        ..
    } = ctx;
    let authenticated_client_id = match verify_endpoint_client_or_assertion(
        state,
        realm_id,
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    )
    .await
    {
        Ok(id) => id,
        Err(resp) => return Err(resp),
    };

    let Some(subject_token) = body.subject_token else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_request",
                "error_description": "subject_token is required for token-exchange grant"
            })),
        )
            .into_response());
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
    Ok(
        match state
            .identity
            .rfc8693_token_exchange(realm_id, &request)
            .await
        {
            Ok(resp) => {
                crate::metrics::metrics()
                    .tokens_issued_total
                    .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "token_exchange"])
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
            Err(e @ crate::identity::IdentityError::AgentNotReady { .. }) => {
                identity_error_response(&e)
            }
            Err(e) => token_error_to_response(&e).into_response(),
        },
    )
}

async fn realm_token_exchange_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        dpop_jti,
        ..
    } = ctx;
    let authenticated_client_id = match verify_endpoint_client_or_assertion(
        state,
        realm_id,
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    )
    .await
    {
        Ok(id) => id,
        Err(resp) => return Err(resp),
    };
    let Some(subject_token) = body.subject_token else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_request",
                "error_description": "subject_token is required"
            })),
        )
            .into_response());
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
    Ok(
        match state
            .identity
            .rfc8693_token_exchange(realm_id, &request)
            .await
        {
            Ok(resp) => {
                crate::metrics::metrics()
                    .tokens_issued_total
                    .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "token_exchange"])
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
            Err(e @ crate::identity::IdentityError::AgentNotReady { .. }) => {
                identity_error_response(&e)
            }
            Err(e) => token_error_to_response(&e).into_response(),
        },
    )
}

async fn magic_link_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        client_ip,
        ..
    } = ctx;
    let Some(link_token) = body.token.clone() else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_request",
                "error_description": "token is required for the magic-link grant"
            })),
        )
            .into_response());
    };
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    Ok(
        match exchange_magic_link(state, realm_id, &link_token, Some(client_ip), user_agent).await {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(e) => token_error_to_response(&e).into_response(),
        },
    )
}
