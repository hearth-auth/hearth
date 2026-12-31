use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use tracing::error;

use crate::audit::AuditAction;
use crate::core::{FormSecret, RealmId, Timestamp, WebhookId};
use crate::webhook::{
    off_thread, CreateWebhookRequest, DeliveryQuery, UpdateWebhookRequest, WebhookEngine,
    WebhookError, WebhookQuery, WebhookSubscription,
};

use super::super::auth::cluster_unavailable_response;
use super::super::{AdminAuth, AppState};
use super::gate::{Admin, RealmAdmin};

#[derive(Serialize)]
struct WebhookView {
    id: WebhookId,
    realm_id: RealmId,
    url: String,
    enabled: bool,
    event_filters: Vec<AuditAction>,
    created_at: Timestamp,
    updated_at: Timestamp,
}

impl From<WebhookSubscription> for WebhookView {
    fn from(webhook: WebhookSubscription) -> Self {
        Self {
            id: webhook.id,
            realm_id: webhook.realm_id,
            url: webhook.url,
            enabled: webhook.enabled,
            event_filters: webhook.event_filters,
            created_at: webhook.created_at,
            updated_at: webhook.updated_at,
        }
    }
}

#[derive(Serialize)]
struct WebhookList {
    webhooks: Vec<WebhookView>,
}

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

fn failed(e: &WebhookError, what: &str) -> axum::response::Response {
    if let WebhookError::Unavailable { class, .. } = e {
        tracing::warn!("{what}: {e}");
        return cluster_unavailable_response(*class).into_response();
    }
    error!("{what}: {e}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": what })),
    )
        .into_response()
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
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Query(params): Query<WebhookListParams>,
) -> impl IntoResponse {
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };

    let query = WebhookQuery {
        realm_id: auth.realm_id,
        enabled_only: params.enabled_only.unwrap_or(false),
    };

    match engine.list(&query) {
        Ok(subs) => {
            let webhooks = subs.into_iter().map(WebhookView::from).collect();
            Json(WebhookList { webhooks }).into_response()
        }
        Err(e) => failed(&e, "list webhooks failed"),
    }
}

pub(super) async fn admin_create_webhook(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateWebhookBody>,
) -> impl IntoResponse {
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
        Err(WebhookError::Storage { .. }) => {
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
        Ok(sub) => (StatusCode::CREATED, Json(WebhookView::from(sub))).into_response(),
        Err(WebhookError::InvalidUrl { reason }) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": reason})),
        )
            .into_response(),
        Err(WebhookError::SecretTooShort) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": "secret must be at least 16 bytes"})),
        )
            .into_response(),
        Err(e) => failed(&e, "create webhook failed"),
    }
}

pub(super) async fn admin_get_webhook(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let webhook_id = match parse_webhook_id(&id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };

    match engine.get(&auth.realm_id, &webhook_id) {
        Ok(sub) => Json(WebhookView::from(sub)).into_response(),
        Err(WebhookError::NotFound { .. }) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(e) => failed(&e, "get webhook failed"),
    }
}

pub(super) async fn admin_update_webhook(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<UpdateWebhookBody>,
) -> impl IntoResponse {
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
            Err(WebhookError::Storage { .. }) => {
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
        Ok(sub) => Json(WebhookView::from(sub)).into_response(),
        Err(WebhookError::NotFound { .. }) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(WebhookError::InvalidUrl { reason }) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": reason})),
        )
            .into_response(),
        Err(WebhookError::SecretTooShort) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": "secret must be at least 16 bytes"})),
        )
            .into_response(),
        Err(e) => failed(&e, "update webhook failed"),
    }
}

pub(super) async fn admin_delete_webhook(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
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
        Err(WebhookError::NotFound { .. }) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(e) => failed(&e, "delete webhook failed"),
    }
}

pub(super) async fn admin_list_webhook_deliveries(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(params): Query<DeliveryListParams>,
) -> impl IntoResponse {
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
        Err(WebhookError::NotFound { .. }) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "webhook not found"})),
            )
                .into_response();
        }
        Err(e) => return failed(&e, "get webhook failed"),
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
        Err(e) => failed(&e, "list deliveries failed"),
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
mod storage_error_tests {
    use super::*;
    use crate::storage::{ClusterUnavailableCause, StorageError};

    #[test]
    fn a_refused_write_keeps_its_reason() {
        let answers = [
            (
                StorageError::ClusterUnavailable {
                    cause: ClusterUnavailableCause::NoLeader,
                    reason: "no leader".to_string(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (StorageError::DiskFull, StatusCode::SERVICE_UNAVAILABLE),
            (StorageError::RequestRepeated, StatusCode::CONFLICT),
            (
                StorageError::Io(std::io::Error::other("bad block")),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ];
        for (error, status) in answers {
            let error = WebhookError::from(error);
            assert_eq!(failed(&error, "failed").status(), status, "{error}");
        }
    }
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
