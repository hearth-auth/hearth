use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::audit::{Actor, AuditContext};
use crate::core::{FormSecret, RealmId, UserId};
use crate::protocol::proto::identity::v1 as pb;

use super::common::PaginationParams;
use super::users::UserFieldFilter;

use super::super::{
    check_export_capability, check_export_rate_limit, emit_export_watermark, extract_admin_auth,
    identity_error_to_response, proto_to_rest_json, require_admin_permission, AppState,
    BODY_LIMIT_USER_IMPORT,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportUsersBody {
    users: Vec<ImportUserEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportUserEntry {
    email: String,
    display_name: String,
    #[serde(default)]
    first_name: String,
    #[serde(default)]
    last_name: String,
    status: Option<String>,
    #[serde(default)]
    attributes: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    password_hash: Option<FormSecret>,
}

async fn read_import_body(
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<ImportUsersBody, Response> {
    let is_json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"));
    if !is_json {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(serde_json::json!({"error": "expected Content-Type: application/json"})),
        )
            .into_response());
    }
    let bytes = axum::body::to_bytes(body, BODY_LIMIT_USER_IMPORT)
        .await
        .map_err(|_| {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({"error": "request body too large"})),
            )
                .into_response()
        })?;
    crate::abuse::guards::check_json_depth(&bytes).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response()
    })?;
    Json::<ImportUsersBody>::from_bytes(&bytes)
        .map(|Json(body)| body)
        .map_err(IntoResponse::into_response)
}

pub(super) async fn admin_import_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let body = match read_import_body(&headers, body).await {
        Ok(body) => body,
        Err(response) => return response,
    };

    if body.users.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "users array must not be empty"})),
        )
            .into_response();
    }

    const MAX_BULK_IMPORT: usize = 10_000;
    if body.users.len() > MAX_BULK_IMPORT {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": format!("batch size {n} exceeds maximum of {MAX_BULK_IMPORT}", n = body.users.len())})),
        )
            .into_response();
    }

    let identity = auth.identity(&state);
    let realm_id = auth.realm_id.clone();
    let users = body.users;
    let audit_ctx = AuditContext {
        actor: Actor::User(auth.user_id.clone()),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({"via": "admin_api", "source": "import"}),
        )),
    };
    match super::run_user_create_admitted(
        async move { import_users_blocking(&identity, &realm_id, &users, &audit_ctx).await },
        |e| {
            tracing::error!(error = %e, "admin_import_users task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        },
    )
    .await
    {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn import_users_blocking(
    identity: &crate::identity::IdentityFacade,
    realm_id: &RealmId,
    users: &[ImportUserEntry],
    audit_ctx: &AuditContext,
) -> Response {
    let mut entry_errors: Vec<Option<String>> = Vec::with_capacity(users.len());
    let mut requests = Vec::with_capacity(users.len());
    for entry in users {
        let status = match entry.status.as_deref().unwrap_or("active") {
            "active" => crate::identity::UserStatus::Active,
            "disabled" => crate::identity::UserStatus::Disabled,
            "pending_verification" => crate::identity::UserStatus::PendingVerification,
            other => {
                entry_errors.push(Some(format!("unknown status: {other}")));
                continue;
            }
        };
        let credential = match entry.password_hash.as_deref() {
            None => None,
            Some(hash) => match crate::identity::credentials::check_importable_hash(hash) {
                Ok(()) => Some(crate::identity::RawCredential {
                    phc_string: hash.to_string(),
                    created_at_micros: None,
                    pepper_version: None,
                }),
                Err(e) => {
                    entry_errors.push(Some(format!("password_hash: {e}")));
                    continue;
                }
            },
        };
        entry_errors.push(None);
        requests.push(crate::identity::ImportUserRequest {
            id: None,
            email: entry.email.clone(),
            display_name: entry.display_name.clone(),
            first_name: entry.first_name.clone(),
            last_name: entry.last_name.clone(),
            status,
            credential,
            attributes: entry.attributes.clone(),
            restored: None,
        });
    }

    let mut outcomes = match identity.import_users(realm_id, &requests, audit_ctx).await {
        Ok(outcomes) => outcomes.into_iter(),
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let mut imported = 0u32;
    let mut failed = 0u32;
    let mut results = Vec::with_capacity(users.len());
    for (entry, entry_error) in users.iter().zip(entry_errors) {
        let outcome = match entry_error {
            Some(reason) => Err(reason),
            None => match outcomes.next() {
                Some(Ok(user)) => Ok(user),
                Some(Err(e)) => Err(e.to_string()),
                None => Err("no import result".to_string()),
            },
        };
        match outcome {
            Ok(user) => {
                imported += 1;
                results.push(serde_json::json!({
                    "email": entry.email,
                    "id": user.id().as_uuid().to_string(),
                    "error": null
                }));
            }
            Err(reason) => {
                failed += 1;
                results.push(serde_json::json!({
                    "email": entry.email,
                    "error": reason
                }));
            }
        }
    }

    let total = imported + failed;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "imported": imported,
            "failed": failed,
            "total": total,
            "results": results
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExportParams {
    format: Option<String>,
    email: Option<String>,
    username: Option<String>,
    status: Option<String>,
    attr: Option<String>,
}

pub(super) async fn admin_export_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<ExportParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    if let Err(e) = check_export_capability(&auth) {
        return e.into_response();
    }
    let filter = match UserFieldFilter::from_params(&PaginationParams {
        email: params.email,
        username: params.username,
        status: params.status,
        attr: params.attr,
        ..PaginationParams::default()
    }) {
        Ok(filter) => filter,
        Err(refused) => return refused,
    };
    if let Err(e) = check_export_rate_limit(&state, &auth.user_id) {
        return e.into_response();
    }
    let export_id = uuid::Uuid::new_v4().to_string();
    emit_export_watermark(
        &state,
        &auth.realm_id,
        &auth.user_id,
        "users",
        None,
        &export_id,
    );

    let mut all_users: Vec<crate::identity::User> = Vec::new();
    let mut after: Option<UserId> = None;
    loop {
        let step = match state
            .identity
            .walk_users(
                &auth.realm_id,
                filter.walk(),
                after.as_ref(),
                crate::core::MAX_PAGE_LIMIT,
            )
            .await
        {
            Ok(step) => step,
            Err(e) => return identity_error_to_response(&e).into_response(),
        };
        all_users.extend(step.users.into_iter().filter(|u| filter.matches(u)));
        if !step.more {
            break;
        }
        after = step.last;
    }

    let user_to_json = |u: &crate::identity::User| proto_to_rest_json(&pb::User::from(u));

    let ndjson = params.format.as_deref() == Some("ndjson");
    if ndjson {
        let mut body = String::new();
        for u in &all_users {
            body.push_str(&serde_json::to_string(&user_to_json(u)).unwrap_or_default());
            body.push('\n');
        }
        return (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
            body,
        )
            .into_response();
    }

    let users: Vec<serde_json::Value> = all_users.iter().map(user_to_json).collect();
    let count = users.len();
    (
        StatusCode::OK,
        Json(serde_json::json!({"count": count, "users": users})),
    )
        .into_response()
}
