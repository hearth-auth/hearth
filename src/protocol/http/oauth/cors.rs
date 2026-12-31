use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::core::{ClientId, RealmId};

use super::super::AppState;

async fn cors_origin_for_client(
    state: &AppState,
    realm_id: &RealmId,
    client_id: &ClientId,
    request_origin: &str,
) -> Option<HeaderValue> {
    let client = state
        .identity
        .get_client(realm_id, client_id)
        .await
        .ok()??;
    let origin_base = extract_origin_base(request_origin)?;
    let allowed = client.cors_origins().iter().any(|allowed_origin| {
        extract_origin_base(allowed_origin).is_some_and(|base| base == origin_base)
    });
    if allowed {
        HeaderValue::from_str(request_origin).ok()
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
    let Some(origin_val) = request_headers.get(header::ORIGIN) else {
        return;
    };
    let Ok(origin_str) = origin_val.to_str() else {
        return;
    };
    if let Some(allow_origin) = cors_origin_for_client(state, realm_id, client_id, origin_str).await
    {
        let h = resp.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin);
        h.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("DPoP-Nonce, WWW-Authenticate"),
        );
        h.append(header::VARY, HeaderValue::from_static("Origin"));
    }
}

pub(super) async fn preflight(headers: HeaderMap) -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type, DPoP, X-Realm-ID"),
    );
    h.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("86400"),
    );
    h.insert(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = headers.get(header::ORIGIN) {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    }
    resp
}
