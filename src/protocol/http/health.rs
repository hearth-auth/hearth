use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;

use super::AppState;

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
    let identity = Arc::clone(&state.identity);
    let probe = tokio::task::spawn_blocking(move || {
        (identity.is_storage_healthy(), identity.is_write_fenced())
    })
    .await;

    let (healthy, write_fenced) = probe.unwrap_or((false, false));

    if write_fenced {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status": "not_ready", "storage": "write_fenced"})),
        );
    }

    if let Some(reason) = state.cluster.as_ref().and_then(|c| c.not_ready_reason()) {
        let storage = if healthy { "ok" } else { "unavailable" };
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "not_ready", "storage": storage, "cluster": reason
            })),
        );
    }

    if !healthy {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status": "not_ready", "storage": "unavailable"})),
        );
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({"status": "ready", "storage": "ok"})),
    )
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

    let body = crate::metrics::metrics().render();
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
