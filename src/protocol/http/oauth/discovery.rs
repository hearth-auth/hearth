use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::core::{PageRequest, RealmId};
use crate::identity::oidc::OidcDiscoveryDocument;
use crate::protocol::client_info::{extract_client_ip, PeerAddr};

use super::super::{identity_error_to_response, resolve_realm_by_name, AppState};

pub(super) async fn oidc_discovery(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let now_micros = state.clock.now().as_micros();
    if !state.jwks_rate_limiter.check(&client_ip, now_micros) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            Json(serde_json::json!({"error": "too_many_requests"})),
        )
            .into_response();
    }
    match state.identity.oidc_discovery().await {
        Ok(mut doc) => {
            if let Some(realm) = advertised_realm(&state).await {
                match state.identity.realm_oidc_discovery(&realm).await {
                    Ok(of_realm) if of_realm.registration_endpoint.is_none() => {
                        doc.registration_endpoint = None;
                    }
                    Ok(_) => {}
                    Err(e) => return identity_error_to_response(&e).into_response(),
                }
            }
            (StatusCode::OK, Json(doc)).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn protected_resource_metadata(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let host = match state.identity.oidc_discovery().await {
        Ok(discovery) => discovery,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let issuer = match advertised_realm(&state).await {
        Some(realm) => match state.identity.realm_oidc_discovery(&realm).await {
            Ok(discovery) => discovery.issuer,
            Err(e) => return identity_error_to_response(&e).into_response(),
        },
        None => host.issuer.clone(),
    };
    resource_metadata(&host, &issuer)
}

pub(super) async fn realm_protected_resource_metadata(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    match state.identity.realm_oidc_discovery(&realm_id).await {
        Ok(realm) => resource_metadata(&realm, &realm.issuer),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn advertised_realm(state: &AppState) -> Option<RealmId> {
    if let Some(ref name) = state.default_realm {
        let realm = state.identity.get_realm_by_name(name).await.ok()??;
        return Some(realm.id().clone());
    }
    let page = PageRequest::new(0, 2);
    let realms = state.identity.list_realms(&page).await.ok()?.items;
    match realms.as_slice() {
        [only] => Some(only.id().clone()),
        _ => None,
    }
}

fn resource_metadata(resource: &OidcDiscoveryDocument, authorization_server: &str) -> Response {
    let doc = serde_json::json!({
        "resource": resource.issuer,
        "authorization_servers": [authorization_server],
        "jwks_uri": resource.jwks_uri,
        "scopes_supported": resource.scopes_supported,
        "bearer_methods_supported": ["header"],
        "resource_signing_alg_values_supported": ["EdDSA"],
    });
    (StatusCode::OK, Json(doc)).into_response()
}

pub(super) async fn jwks(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let now_micros = state.clock.now().as_micros();
    if !state.jwks_rate_limiter.check(&client_ip, now_micros) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            Json(serde_json::json!({"error": "too_many_requests"})),
        )
            .into_response();
    }
    match state.identity.jwks().await {
        Ok(doc) => cacheable_jwks(doc),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

fn cacheable_jwks<T: serde::Serialize>(doc: T) -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("max-age=3600, must-revalidate"),
        )],
        Json(doc),
    )
        .into_response()
}

pub(super) async fn realm_oidc_discovery(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let now_micros = state.clock.now().as_micros();
    if !state.jwks_rate_limiter.check(&client_ip, now_micros) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            Json(serde_json::json!({"error": "too_many_requests"})),
        )
            .into_response();
    }
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    match state.identity.realm_oidc_discovery(&realm_id).await {
        Ok(doc) => (StatusCode::OK, Json(doc)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn realm_jwks(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let now_micros = state.clock.now().as_micros();
    if !state.jwks_rate_limiter.check(&client_ip, now_micros) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            Json(serde_json::json!({"error": "too_many_requests"})),
        )
            .into_response();
    }
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    match state.identity.realm_jwks(&realm_id).await {
        Ok(doc) => cacheable_jwks(doc),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
