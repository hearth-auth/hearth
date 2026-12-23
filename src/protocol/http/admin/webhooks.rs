use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use tracing::error;

use crate::core::{FormSecret, WebhookId};
use crate::webhook::{
    off_thread, CreateWebhookRequest, DeliveryQuery, UpdateWebhookRequest, WebhookEngine,
    WebhookQuery,
};

use super::super::{extract_admin_auth, require_admin_permission, AdminAuth, AppState};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateWebhookBody {
    url: String,
    secret: FormSecret,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    event_filters: Vec<String>,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateWebhookBody {
    url: Option<String>,
    secret: Option<FormSecret>,
    enabled: Option<bool>,
    event_filters: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Default)]
pub(super) struct WebhookListParams {
    enabled_only: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
pub(super) struct DeliveryListParams {
    limit: Option<usize>,
}

pub(super) fn require_webhook_engine(
    state: &AppState,
) -> Result<Arc<dyn WebhookEngine>, (StatusCode, Json<serde_json::Value>)> {
    state.webhook.clone().ok_or_else(|| {
        (
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({"error": "webhooks not configured"})),
        )
    })
}

fn change_log(state: &AppState, auth: &AdminAuth) -> off_thread::ChangeLog {
    off_thread::ChangeLog {
        audit: Arc::clone(&state.audit),
        who: auth.as_admin(),
    }
}

fn parse_event_filters(
    raw: &[String],
) -> Result<Vec<crate::audit::AuditAction>, (StatusCode, Json<serde_json::Value>)> {
    raw.iter()
        .map(|s| {
            s.parse::<crate::audit::AuditAction>().map_err(|_| {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({"error": format!("unknown event type: {s}")})),
                )
            })
        })
        .collect()
}

pub(super) async fn admin_list_webhooks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<WebhookListParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };

    let query = WebhookQuery {
        realm_id: auth.realm_id,
        enabled_only: params.enabled_only.unwrap_or(false),
    };

    match engine.list(&query) {
        Ok(subs) => (
            StatusCode::OK,
            Json(serde_json::json!({ "webhooks": subs })),
        )
            .into_response(),
        Err(e) => {
            error!("list webhooks failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "list webhooks failed"})),
            )
                .into_response()
        }
    }
}

pub(super) async fn admin_create_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateWebhookBody>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };

    let event_filters = match parse_event_filters(&body.event_filters) {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };

    let req = CreateWebhookRequest {
        realm_id: auth.realm_id.clone(),
        url: body.url,
        secret: body.secret.expose().to_string(),
        enabled: body.enabled,
        event_filters,
    };

    let url_to_check = req.url.clone();
    match off_thread::check_url(url_to_check).await {
        Ok(()) => {}
        Err(crate::webhook::WebhookError::Storage { .. }) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "ssrf check failed"})),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response();
        }
    }

    match off_thread::create(&engine, change_log(&state, &auth), req).await {
        Ok(sub) => (StatusCode::CREATED, Json(sub)).into_response(),
        Err(crate::webhook::WebhookError::InvalidUrl { reason }) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": reason})),
        )
            .into_response(),
        Err(crate::webhook::WebhookError::SecretTooShort) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": "secret must be at least 16 bytes"})),
        )
            .into_response(),
        Err(e) => {
            error!("create webhook failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "create webhook failed"})),
            )
                .into_response()
        }
    }
}

pub(super) async fn admin_get_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let webhook_id = match parse_webhook_id(&id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };

    match engine.get(&auth.realm_id, &webhook_id) {
        Ok(sub) => (StatusCode::OK, Json(sub)).into_response(),
        Err(crate::webhook::WebhookError::NotFound { .. }) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(e) => {
            error!("get webhook failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "get webhook failed"})),
            )
                .into_response()
        }
    }
}

pub(super) async fn admin_update_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateWebhookBody>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let webhook_id = match parse_webhook_id(&id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };

    let event_filters = match body.event_filters.as_deref() {
        Some(raw) => match parse_event_filters(raw) {
            Ok(f) => Some(f),
            Err(e) => return e.into_response(),
        },
        None => None,
    };

    let req = UpdateWebhookRequest {
        url: body.url,
        secret: body.secret.as_deref().map(str::to_string),
        enabled: body.enabled,
        event_filters,
    };

    if let Some(url) = req.url.as_deref() {
        let url_to_check = url.to_string();
        match off_thread::check_url(url_to_check).await {
            Ok(()) => {}
            Err(crate::webhook::WebhookError::Storage { .. }) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "ssrf check failed"})),
                )
                    .into_response();
            }
            Err(e) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({"error": e.to_string()})),
                )
                    .into_response();
            }
        }
    }

    let log = change_log(&state, &auth);
    match off_thread::update(&engine, log, auth.realm_id, webhook_id, req).await {
        Ok(sub) => (StatusCode::OK, Json(sub)).into_response(),
        Err(crate::webhook::WebhookError::NotFound { .. }) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(crate::webhook::WebhookError::InvalidUrl { reason }) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": reason})),
        )
            .into_response(),
        Err(crate::webhook::WebhookError::SecretTooShort) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": "secret must be at least 16 bytes"})),
        )
            .into_response(),
        Err(e) => {
            error!("update webhook failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "update webhook failed"})),
            )
                .into_response()
        }
    }
}

pub(super) async fn admin_delete_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let webhook_id = match parse_webhook_id(&id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };

    let log = change_log(&state, &auth);
    match off_thread::delete(&engine, log, auth.realm_id, webhook_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(crate::webhook::WebhookError::NotFound { .. }) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(e) => {
            error!("delete webhook failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "delete webhook failed"})),
            )
                .into_response()
        }
    }
}

pub(super) async fn admin_list_webhook_deliveries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<DeliveryListParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let webhook_id = match parse_webhook_id(&id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };

    match engine.get(&auth.realm_id, &webhook_id) {
        Ok(_) => {}
        Err(crate::webhook::WebhookError::NotFound { .. }) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "webhook not found"})),
            )
                .into_response();
        }
        Err(e) => {
            error!("get webhook failed: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "get webhook failed"})),
            )
                .into_response();
        }
    }

    let query = DeliveryQuery {
        realm_id: auth.realm_id,
        webhook_id: Some(webhook_id),
        limit: Some(params.limit.unwrap_or(50).min(200)),
    };

    match engine.list_deliveries(&query) {
        Ok(deliveries) => (
            StatusCode::OK,
            Json(serde_json::json!({ "deliveries": deliveries })),
        )
            .into_response(),
        Err(e) => {
            error!("list webhook deliveries failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "list deliveries failed"})),
            )
                .into_response()
        }
    }
}

fn parse_webhook_id(s: &str) -> Result<WebhookId, (StatusCode, Json<serde_json::Value>)> {
    let uuid_str = s.strip_prefix("wh_").unwrap_or(s);
    uuid_str
        .parse::<uuid::Uuid>()
        .map(WebhookId::new)
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid webhook id"})),
            )
        })
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    fn assert_redacted(dbg: &str) {
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }

    #[test]
    fn create_webhook_body_secret_is_zeroized_and_redacted() {
        let body: CreateWebhookBody =
            serde_json::from_str(r#"{"url":"https://x.test","secret":"CANARY-whs"}"#)
                .expect("json parses");
        assert_zeroize_on_drop(&body.secret);
        assert_eq!(body.secret.expose(), "CANARY-whs");
        assert_redacted(&format!("{body:?}"));
    }

    #[test]
    fn update_webhook_body_secret_is_zeroized_and_redacted() {
        let body: UpdateWebhookBody =
            serde_json::from_str(r#"{"secret":"CANARY-whs"}"#).expect("json parses");
        assert_zeroize_on_drop(&body.secret);
        assert_eq!(
            body.secret.as_ref().map(crate::core::FormSecret::expose),
            Some("CANARY-whs")
        );
        assert_redacted(&format!("{body:?}"));
    }
}
