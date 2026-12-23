use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use serde::Deserialize;

use super::{extract_realm_id, identity_error_to_response, resolve_realm_by_name, AppState};

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new().route("/end_session", get(end_session).post(end_session_form))
}

pub(super) fn realm_routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new().route(
        "/end_session",
        get(realm_end_session).post(realm_end_session_form),
    )
}

#[derive(Debug, Deserialize, Default)]
struct EndSessionParams {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    client_id: Option<String>,
    state: Option<String>,
}

fn posted_params(query: EndSessionParams, body: &[u8]) -> EndSessionParams {
    let form: EndSessionParams = serde_urlencoded::from_bytes(body).unwrap_or_default();
    EndSessionParams {
        id_token_hint: form.id_token_hint.or(query.id_token_hint),
        post_logout_redirect_uri: form
            .post_logout_redirect_uri
            .or(query.post_logout_redirect_uri),
        client_id: form.client_id.or(query.client_id),
        state: form.state.or(query.state),
    }
}

async fn end_session_form(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<EndSessionParams>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    end_session(state, headers, Query(posted_params(query, &body))).await
}

async fn realm_end_session_form(
    state: State<Arc<AppState>>,
    realm: Path<String>,
    headers: HeaderMap,
    Query(query): Query<EndSessionParams>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    realm_end_session(state, realm, headers, Query(posted_params(query, &body))).await
}

async fn realm_end_session(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
    Query(params): Query<EndSessionParams>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut h = headers.clone();
    if let Ok(val) = axum::http::HeaderValue::from_str(&realm_id.as_uuid().to_string()) {
        h.insert("x-realm-id", val);
    }
    let is_secure = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("https"));

    let mut resp = end_session(State(state), h, Query(params))
        .await
        .into_response();

    for cookie in crate::protocol::web::auth::clearing_cookies(is_secure) {
        if let Ok(val) = axum::http::HeaderValue::from_str(&cookie) {
            resp.headers_mut()
                .append(axum::http::header::SET_COOKIE, val);
        }
    }
    resp
}

async fn end_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<EndSessionParams>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    let client_id = params
        .client_id
        .as_deref()
        .and_then(|s| s.parse::<uuid::Uuid>().ok())
        .map(crate::core::ClientId::new);

    let request = crate::identity::oidc::RpLogoutRequest {
        id_token_hint: params.id_token_hint,
        session_id: None,
        post_logout_redirect_uri: params.post_logout_redirect_uri.clone(),
        client_id,
        state: params.state.clone(),
    };

    let result = match state.identity.initiate_logout(&realm_id, &request).await {
        Ok(r) => r,
        Err(crate::identity::IdentityError::SessionNotFound) => {
            return (
                StatusCode::OK,
                Json(serde_json::json!({"message": "logged out"})),
            )
                .into_response();
        }
        Err(crate::identity::IdentityError::InvalidToken) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_request", "error_description": "id_token_hint could not be parsed"})),
            )
                .into_response();
        }
        Err(crate::identity::IdentityError::ClientMismatch) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_request", "error_description": "id_token_hint was not issued to client_id"})),
            )
                .into_response();
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    if !result.frontchannel_targets.is_empty() {
        let issuer_enc =
            form_urlencoded::byte_serialize(result.issuer.as_bytes()).collect::<String>();

        let iframes: Vec<String> = result
            .frontchannel_targets
            .iter()
            .map(|t| {
                let sep = if t.uri.contains('?') { '&' } else { '?' };
                format!(
                    r#"<iframe src="{uri}{sep}iss={issuer}&sid={sid}" style="display:none;width:0;height:0;border:0"></iframe>"#,
                    uri = html_escape(&t.uri),
                    sep = sep,
                    issuer = issuer_enc,
                    sid = t.session_id,
                )
            })
            .collect();

        let redirect_meta = result
            .post_logout_redirect_uri
            .map(|uri| {
                let escaped = html_escape(&with_state(uri, result.state));
                format!(r#"<meta http-equiv="refresh" content="2;url={escaped}">"#)
            })
            .unwrap_or_default();

        let html = format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Signing out…</title>
{redirect_meta}
</head>
<body>
{iframes}
</body>
</html>"#,
            redirect_meta = redirect_meta,
            iframes = iframes.join("\n"),
        );

        return (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
            html,
        )
            .into_response();
    }

    if !result.clients_not_told.is_empty() && result.post_logout_redirect_uri.is_none() {
        let clients: Vec<String> = result
            .clients_not_told
            .iter()
            .map(ToString::to_string)
            .collect();
        return (
            StatusCode::OK,
            Json(serde_json::json!({"message": "logged out", "clients_not_told": clients})),
        )
            .into_response();
    }

    if result.post_logout_redirect_uri.is_none()
        && crate::protocol::web::signed_out_page::accepts_html(&headers)
    {
        return crate::protocol::web::signed_out_page::signed_out_page();
    }
    end_session_redirect(result.post_logout_redirect_uri, result.state)
}

fn with_state(uri: String, state: Option<String>) -> String {
    match state {
        None => uri,
        Some(s) => {
            let sep = if uri.contains('?') { '&' } else { '?' };
            let state_enc = form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
            format!("{uri}{sep}state={state_enc}")
        }
    }
}

fn end_session_redirect(uri: Option<String>, state: Option<String>) -> Response {
    match uri {
        None => (
            StatusCode::OK,
            Json(serde_json::json!({"message": "logged out"})),
        )
            .into_response(),
        Some(base_uri) => Redirect::to(&with_state(base_uri, state)).into_response(),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
