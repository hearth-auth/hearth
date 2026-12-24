use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;

use super::AppState;
use crate::cluster::{CONFIG_DIFFERS_WAY_OUT, SETTINGS_DIFFER_WAY_OUT};

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new()
        .route("/health", get(health))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({"status": "ok"})))
}

async fn readyz(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let healthy = state.identity.is_storage_healthy().await.unwrap_or(false);
    let write_fenced = state.identity.is_write_fenced().await.unwrap_or(false);

    if write_fenced {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status": "not_ready", "storage": "write_fenced"})),
        );
    }

    if let Some(reason) = state.cluster.as_ref().and_then(|c| c.not_ready_reason()) {
        let storage = if healthy { "ok" } else { "unavailable" };
        let mut answer = serde_json::json!({
            "status": "not_ready", "storage": storage, "cluster": reason
        });
        if reason == "config_differs" {
            let settings = state
                .cluster
                .as_ref()
                .map(|c| c.settings_differ().not_ready);
            let settings = settings.unwrap_or_default();
            if settings.is_empty() {
                answer["way_out"] = CONFIG_DIFFERS_WAY_OUT.into();
            } else {
                answer["way_out"] = SETTINGS_DIFFER_WAY_OUT.into();
                answer["settings"] = serde_json::json!(settings);
            }
        }
        return (StatusCode::SERVICE_UNAVAILABLE, Json(answer));
    }

    if !healthy {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status": "not_ready", "storage": "unavailable"})),
        );
    }

    let disk_full = state.identity.is_disk_full().await.unwrap_or(false);
    let storage = if disk_full { "disk_full" } else { "ok" };
    let mut answer = serde_json::json!({"status": "ready", "storage": storage});
    if !state.config_status.is_applied() {
        answer["config"] = "not_applied".into();
    }
    (StatusCode::OK, Json(answer))
}

async fn metrics_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !state.metrics_enabled {
        return (
            StatusCode::NOT_FOUND,
            [(axum::http::header::CONTENT_TYPE, "text/plain")],
            String::new(),
        )
            .into_response();
    }

    if let Some(expected) = &state.metrics_bearer_token {
        use subtle::ConstantTimeEq as _;
        let supplied = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("");
        let ok: bool = supplied.as_bytes().ct_eq(expected.as_bytes()).into();
        if !ok {
            return (
                StatusCode::UNAUTHORIZED,
                [(axum::http::header::WWW_AUTHENTICATE, "Bearer")],
                String::new(),
            )
                .into_response();
        }
    }

    let metrics = crate::metrics::metrics();
    match state.identity.count_live_sessions().await {
        Ok(sessions) => metrics.set_active_sessions(sessions),
        Err(e) => tracing::warn!(error = %e, "metrics: the sessions were not counted"),
    }
    let body = metrics.render();
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({"status": "ok"})))
}
