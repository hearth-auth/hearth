use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::core::{RealmId, UserId};
use crate::protocol::proto::identity::v1 as pb;

use super::super::{
    extract_realm_id, identity_error_to_response, proto_to_rest_json, resolve_realm_by_name,
    validate_user_token_with_dpop, AppState,
};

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

pub(super) async fn me_permissions(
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

    let requested = match requested_permissions_org(
        &state,
        &realm_id,
        &user_id,
        claims.oid.as_deref(),
        &params,
    )
    .await
    {
        Ok(org) => org,
        Err(resp) => return resp,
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

fn parse_org_id(raw: &str) -> Option<crate::core::OrganizationId> {
    uuid::Uuid::parse_str(raw.strip_prefix("org_").unwrap_or(raw))
        .ok()
        .map(crate::core::OrganizationId::new)
}

async fn requested_permissions_org(
    state: &AppState,
    realm_id: &RealmId,
    user_id: &UserId,
    token_org: Option<&str>,
    params: &std::collections::HashMap<String, String>,
) -> Result<Option<crate::core::OrganizationId>, Response> {
    match params.get("org_id") {
        None => Ok(token_org.and_then(parse_org_id)),
        Some(raw) => {
            let Some(org) = parse_org_id(raw) else {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "org_id is not an organization ID",
                    })),
                )
                    .into_response());
            };
            match state.identity.get_membership(realm_id, &org, user_id).await {
                Ok(Some(_)) => Ok(Some(org)),
                Ok(None) | Err(crate::identity::IdentityError::OrganizationNotFound) => Err((
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "forbidden",
                        "error_description": "not a member of this organization",
                    })),
                )
                    .into_response()),
                Err(e) => Err(identity_error_to_response(&e).into_response()),
            }
        }
    }
}

pub(super) async fn self_list_consents(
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

pub(super) async fn self_revoke_consent(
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
    if let Err(refused) = super::auth::refuse_delegated_token(&claims) {
        return refused.into_response();
    }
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

pub(super) async fn realm_userinfo(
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
