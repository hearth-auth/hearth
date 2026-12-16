use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::core::{ClientId, RealmId};

use super::super::{extract_realm_id, resolve_realm_by_name, AppState};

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

pub(super) async fn apply_cors_to_response(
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

pub(super) fn build_cors_preflight_response(origin: Option<&axum::http::HeaderValue>) -> Response {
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

pub(super) async fn token_preflight(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let Ok(realm_id) = extract_realm_id(&headers) else {
        return StatusCode::NO_CONTENT.into_response();
    };
    token_options_preflight(State(state), headers, realm_id).await
}

pub(super) async fn realm_token_preflight(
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
