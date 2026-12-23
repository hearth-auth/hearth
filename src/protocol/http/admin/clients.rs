use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::audit::CreateAuditEvent;
use crate::core::ClientId;
use crate::protocol::convert::oauth::client_page_to_proto;
use crate::protocol::proto::identity::v1 as pb;

use super::super::{
    extract_admin_auth, identity_error_to_response, proto_to_rest_json, require_admin_permission,
    require_app_admin, AdminAuth, AppState,
};
use super::common::PaginationParams;

async fn require_admin_of_app(
    state: &AppState,
    auth: &AdminAuth,
    client_id: &ClientId,
) -> Result<(), Response> {
    match state.identity.get_client(&auth.realm_id, client_id).await {
        Ok(Some(client)) => {
            require_app_admin(auth, client.trust_level()).map_err(IntoResponse::into_response)
        }
        Ok(None) => Ok(()),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

pub(super) async fn admin_list_clients(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    match state
        .identity
        .list_clients(&auth.realm_id, &params.as_page_request())
        .await
    {
        Ok(page) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&client_page_to_proto(&page))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_register_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    let request = match super::oauth::admin_registration_request(body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(e) = require_app_admin(&auth, request.trust_level) {
        return e.into_response();
    }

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
                        &serde_json::json!({"via": "admin_api"}),
                    )),
                },
            );
            (
                StatusCode::CREATED,
                Json(super::oauth::admin_created_client_json(&client, &request)),
            )
                .into_response()
        }
        Err(e) => super::oauth::admin_client_error(&e),
    }
}

pub(super) async fn admin_regenerate_client_secret(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }
    let Ok(client_uuid) = id.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid client ID"})),
        )
            .into_response();
    };
    let client_id = ClientId::new(client_uuid);
    if let Err(e) = require_admin_of_app(&state, &auth, &client_id).await {
        return e;
    }
    match crate::protocol::client_admin::regenerate_client_secret(
        &state.identity,
        state.audit.as_ref(),
        &auth.realm_id,
        &auth.user_id,
        &client_id,
        "admin_api",
    )
    .await
    {
        Ok(record) => (StatusCode::OK, Json(proto_to_rest_json(&record))).into_response(),
        Err(e) => super::oauth::admin_client_error(&e),
    }
}

pub(super) async fn admin_get_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    let client_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid client ID"})),
            )
                .into_response()
        }
    };

    match state
        .identity
        .get_client(&auth.realm_id, &ClientId::new(client_uuid))
        .await
    {
        Ok(Some(client)) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::OAuthClient::from(&client))),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct AdminUpdateClientBody {
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    backchannel_logout_uri: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    frontchannel_logout_uri: Option<Option<String>>,
    post_logout_redirect_uris: Option<Vec<String>>,
    require_consent: Option<bool>,
    access_token_authorization: Option<String>,
    #[serde(default)]
    mfa_required: Option<bool>,
    cors_origins: Option<Vec<String>>,
    trust_level: Option<String>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    assertion_public_key: Option<Option<String>>,
    id_token_signed_response_alg: Option<String>,
    #[serde(default, deserialize_with = "deserialize_nullable_jwks")]
    jwks: Option<Option<String>>,
    dpop_bound_access_tokens: Option<bool>,
    require_pkce: Option<bool>,
}

fn deserialize_nullable_jwks<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    use serde::Deserialize;
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Null => Ok(Some(None)),
        serde_json::Value::String(s) => Ok(Some(Some(s))),
        object @ serde_json::Value::Object(_) => Ok(Some(Some(object.to_string()))),
        _ => Err(D::Error::custom("jwks must be a JSON Web Key Set object")),
    }
}

fn deserialize_nullable_string<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    Ok(Some(Option::<String>::deserialize(d)?))
}

fn update_request(
    body: AdminUpdateClientBody,
) -> Result<crate::identity::UpdateClientRequest, axum::response::Response> {
    use crate::identity::oidc::AccessTokenAuthorization;
    let access_token_authorization = match body.access_token_authorization.as_deref() {
        None => None,
        Some("embedded" | "EMBEDDED") => Some(AccessTokenAuthorization::Embedded),
        Some("introspection" | "INTROSPECTION") => Some(AccessTokenAuthorization::Introspection),
        Some("decision" | "DECISION") => Some(AccessTokenAuthorization::Decision),
        Some(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "access_token_authorization must be one of: \
                              embedded, introspection, decision"
                })),
            )
                .into_response())
        }
    };
    let trust_level = body
        .trust_level
        .as_deref()
        .map(super::oauth::parse_trust_level)
        .transpose()
        .map_err(IntoResponse::into_response)?;
    Ok(crate::identity::UpdateClientRequest {
        client_name: body.client_name,
        redirect_uris: if body.redirect_uris.is_empty() {
            None
        } else {
            Some(body.redirect_uris)
        },
        grant_types: if body.grant_types.is_empty() {
            None
        } else {
            Some(body.grant_types)
        },
        backchannel_logout_uri: body.backchannel_logout_uri,
        frontchannel_logout_uri: body.frontchannel_logout_uri,
        post_logout_redirect_uris: body.post_logout_redirect_uris,
        require_consent: body.require_consent,
        access_token_authorization,
        trust_level,
        mfa_required: body.mfa_required.map(Some),
        cors_origins: body.cors_origins,
        assertion_public_key: body.assertion_public_key,
        id_token_signed_response_alg: body.id_token_signed_response_alg,
        jwks: body.jwks,
        dpop_bound_access_tokens: body.dpop_bound_access_tokens,
        require_pkce: body.require_pkce,
        ..Default::default()
    })
}

pub(super) async fn admin_update_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<AdminUpdateClientBody>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    let client_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid client ID"})),
            )
                .into_response()
        }
    };

    let request = match update_request(body) {
        Ok(request) => request,
        Err(resp) => return resp,
    };
    let client_id = ClientId::new(client_uuid);
    let before = match state.identity.get_client(&auth.realm_id, &client_id).await {
        Ok(before) => before,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let levels = [
        before
            .as_ref()
            .map(crate::identity::OAuthClient::trust_level),
        request.trust_level,
    ];
    for level in levels.into_iter().flatten() {
        if let Err(e) = require_app_admin(&auth, level) {
            return e.into_response();
        }
    }
    match state
        .identity
        .update_client(&auth.realm_id, &client_id, &request)
        .await
    {
        Ok(client) if before.as_ref() == Some(&client) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::OAuthClient::from(&client))),
        )
            .into_response(),
        Ok(client) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::ClientUpdated,
                    resource_type: "client".to_string(),
                    resource_id: client_uuid.to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "admin_api"}),
                    )),
                },
            );
            (
                StatusCode::OK,
                Json(proto_to_rest_json(&pb::OAuthClient::from(&client))),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_delete_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    let client_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid client ID"})),
            )
                .into_response()
        }
    };

    let client_id = ClientId::new(client_uuid);
    if let Err(e) = require_admin_of_app(&state, &auth, &client_id).await {
        return e;
    }

    match state
        .identity
        .delete_client(&auth.realm_id, &client_id)
        .await
    {
        Ok(()) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::ClientDeleted,
                    resource_type: "client".to_string(),
                    resource_id: client_uuid.to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "admin_api"}),
                    )),
                },
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
