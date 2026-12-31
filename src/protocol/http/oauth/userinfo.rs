use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::core::UserId;
use crate::identity::client_metadata::parse_client_id;

use super::super::auth::{invalid_token, token_refusal};
use super::super::{
    extract_realm_id, identity_error_to_response, validate_user_token_with_dpop, AppState,
};
use super::cors::apply_cors_to_response;

#[derive(Debug, Serialize)]
struct MePermissionsResponse {
    roles: Vec<String>,
    groups: Vec<String>,
    permissions: Vec<String>,
    scope: Option<String>,
}

pub(super) async fn userinfo(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
) -> Response {
    let resp = userinfo_answer(&state, &method, &uri, &headers).await;
    readable_by_its_app(resp, &state, &headers).await
}

async fn readable_by_its_app(
    mut resp: Response,
    state: &AppState,
    headers: &HeaderMap,
) -> Response {
    let app = super::auth::access_token(headers)
        .and_then(|(_, token)| crate::identity::tokens::decode_claims_unverified(token).ok())
        .and_then(|claims| parse_client_id(claims.client_id()?));
    if let (Ok(realm_id), Some(app)) = (extract_realm_id(headers), app) {
        apply_cors_to_response(&mut resp, state, &realm_id, &app, headers).await;
    }
    resp
}

async fn userinfo_answer(
    state: &AppState,
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Response {
    let realm_id = match extract_realm_id(headers) {
        Ok(t) => t,
        Err(e) => return token_refusal(headers, e),
    };

    let Some((_, token)) = super::auth::access_token(headers) else {
        return token_refusal(headers, invalid_token());
    };

    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    if let Err(e) =
        validate_user_token_with_dpop(headers, state, &realm_id, token, method.as_str(), &htu).await
    {
        return token_refusal(headers, e);
    }

    match state.identity.userinfo(&realm_id, token).await {
        Ok(info) => (StatusCode::OK, Json(info)).into_response(),
        Err(e) => token_refusal(headers, identity_error_to_response(&e)),
    }
}

pub(super) async fn me_permissions(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let resp = me_permissions_answer(&state, &method, &uri, &headers, &params).await;
    readable_by_its_app(resp, &state, &headers).await
}

async fn me_permissions_answer(
    state: &AppState,
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    params: &std::collections::HashMap<String, String>,
) -> Response {
    let realm_id = match extract_realm_id(headers) {
        Ok(r) => r,
        Err(e) => return token_refusal(headers, e),
    };

    let Some((_, token)) = super::auth::access_token(headers) else {
        return token_refusal(headers, invalid_token());
    };

    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let claims = match validate_user_token_with_dpop(
        headers,
        state,
        &realm_id,
        token,
        method.as_str(),
        &htu,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return token_refusal(headers, e),
    };

    let Ok(user_id) = claims.sub.parse::<UserId>() else {
        return token_refusal(headers, invalid_token());
    };

    let requested = match requested_permissions_org(claims.oid.as_deref(), params) {
        Ok(org) => org,
        Err(resp) => return resp,
    };

    let org_id = match state
        .identity
        .active_org_context(&realm_id, &user_id, requested)
        .await
    {
        Ok(org_id) => org_id,
        Err(e) => return token_refusal(headers, identity_error_to_response(&e)),
    };
    let scope = params.get("scope").cloned();

    let authority = match state
        .identity
        .live_token_authority(&realm_id, &claims, org_id.as_ref(), scope.as_deref())
        .await
    {
        Ok(a) => a,
        Err(e) => return token_refusal(headers, identity_error_to_response(&e)),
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

fn parse_org_id(raw: &str) -> Option<crate::core::OrganizationId> {
    uuid::Uuid::parse_str(raw.strip_prefix("org_").unwrap_or(raw))
        .ok()
        .map(crate::core::OrganizationId::new)
}

fn requested_permissions_org(
    token_org: Option<&str>,
    params: &std::collections::HashMap<String, String>,
) -> Result<Option<crate::core::OrganizationId>, Response> {
    let token_oid = token_org.and_then(parse_org_id);
    match params.get("org_id") {
        None => Ok(token_oid),
        Some(raw) => {
            let Some(org) = parse_org_id(raw) else {
                return Err(super::invalid_request("org_id is not an organization ID"));
            };
            if token_oid.as_ref() == Some(&org) {
                Ok(token_oid)
            } else {
                Err((
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "forbidden",
                        "error_description": "permissions resolve only for the token's own organization context",
                        "error_code": crate::protocol::error_codes::FORBIDDEN,
                    })),
                )
                    .into_response())
            }
        }
    }
}

pub(super) async fn self_list_consents(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return token_refusal(&headers, e),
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
        Err(e) => return token_refusal(&headers, e),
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

#[derive(serde::Deserialize)]
pub(super) struct ConsentPath {
    client_id: String,
}

pub(super) async fn self_revoke_consent(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Path(ConsentPath {
        client_id: client_id_str,
    }): Path<ConsentPath>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return token_refusal(&headers, e),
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
        Err(e) => return token_refusal(&headers, e),
    };
    if let Err(refused) = super::auth::refuse_delegated_token(&claims) {
        return refused.into_response();
    }
    let Ok(uuid) = client_id_str.parse::<uuid::Uuid>() else {
        return super::invalid_request("invalid client_id");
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
