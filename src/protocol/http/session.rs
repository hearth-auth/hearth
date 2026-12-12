use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use serde::Deserialize;

use super::{
    extract_bearer_token, extract_realm_id, identity_error_to_response, resolve_realm_by_name,
    validate_user_token_with_dpop, AppState,
};

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new()
        .route("/end_session", get(end_session).post(end_session))
        .route("/oauth/session-versions", get(oauth_sv_delta_feed))
        .route("/oauth/session-versions/snapshot", get(oauth_sv_snapshot))
}

pub(super) fn realm_routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new().route(
        "/end_session",
        get(realm_end_session).post(realm_end_session),
    )
}

#[derive(Debug, Deserialize, Default)]
struct EndSessionParams {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    client_id: Option<String>,
    state: Option<String>,
}

#[allow(clippy::too_many_lines)]
async fn realm_end_session(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
    Query(params): Query<EndSessionParams>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name) {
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
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false);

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

#[allow(clippy::too_many_lines)]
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

    let result = match state.identity.initiate_logout(&realm_id, &request) {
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

    for target in result.backchannel_targets {
        tokio::spawn(async move {
            let uri = target.uri.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                deliver_backchannel_logout(&target.uri, &target.logout_token)
            })
            .await;
            match outcome {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(uri = %uri, error = %e, "backchannel logout delivery failed");
                }
                Err(e) => {
                    tracing::warn!(uri = %uri, error = %e, "backchannel logout spawn_blocking panicked");
                }
            }
        });
    }

    if !result.frontchannel_targets.is_empty() {
        let sid = result.session_id.to_string();
        let issuer_enc =
            form_urlencoded::byte_serialize(result.issuer.as_bytes()).collect::<String>();
        let sid_enc = form_urlencoded::byte_serialize(sid.as_bytes()).collect::<String>();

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
                    sid = sid_enc,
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

    if result.post_logout_redirect_uri.is_none()
        && crate::protocol::web::signed_out_page::accepts_html(&headers)
    {
        return crate::protocol::web::signed_out_page::signed_out_page();
    }
    end_session_redirect(result.post_logout_redirect_uri, result.state)
}

const BCL_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const BCL_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn deliver_backchannel_logout(uri: &str, logout_token: &str) -> Result<(), String> {
    crate::webhook::ssrf::check_webhook_url(uri)
        .map_err(|e| format!("SSRF guard blocked back-channel logout: {e}"))?;

    let config = ureq::config::Config::builder()
        .timeout_connect(Some(BCL_CONNECT_TIMEOUT))
        .timeout_global(Some(BCL_REQUEST_TIMEOUT))
        .https_only(true)
        .max_redirects(crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS)
        .build();
    let agent = crate::webhook::ssrf::ssrf_agent(config);

    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("logout_token", logout_token)
        .finish();
    agent
        .post(uri)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(body.as_bytes())
        .map_err(|e| format!("HTTP error: {e}"))?;
    Ok(())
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

#[derive(Deserialize)]
struct SvDeltaQuery {
    since: u64,
    limit: Option<usize>,
}

fn may_read_sv_feed(
    state: &AppState,
    realm_id: &crate::core::RealmId,
    claims: &crate::identity::TokenClaims,
) -> Result<bool, crate::identity::IdentityError> {
    Ok(claims
        .permissions
        .iter()
        .any(|p| p == "hearth.sv_feed" || p == "hearth.admin")
        && crate::protocol::admin_auth::token_client_may_administer(
            state.identity.as_ref(),
            realm_id,
            claims,
        )?)
}

async fn oauth_sv_delta_feed(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Query(params): Query<SvDeltaQuery>,
) -> Response {
    let Ok(realm_id) = extract_realm_id(&headers) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "missing X-Realm-ID header"})),
        )
            .into_response();
    };

    let token = match extract_bearer_token(&headers) {
        Ok(t) => t,
        Err(r) => return r.into_response(),
    };

    let htu = format!("{}{}", state.identity.oidc_discovery().issuer, uri.path());
    let claims = match validate_user_token_with_dpop(
        &headers,
        &state,
        &realm_id,
        &token,
        method.as_str(),
        &htu,
    ) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };

    match may_read_sv_feed(&state, &realm_id, &claims) {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "requires hearth.sv_feed permission"})),
            )
                .into_response();
        }
        Err(e) => return super::auth::identity_error_to_response(&e).into_response(),
    }

    let limit = params.limit.unwrap_or(1000).min(5000);

    let result = tokio::task::spawn_blocking({
        let identity = Arc::clone(&state.identity);
        let realm_id = realm_id.clone();
        let since = params.since;
        move || identity.sv_list_deltas(&realm_id, since, limit)
    })
    .await;

    match result {
        Ok(Ok(Some(resp))) => {
            if resp.deltas.is_empty() {
                StatusCode::NO_CONTENT.into_response()
            } else {
                Json(resp).into_response()
            }
        }
        Ok(Ok(None)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "since is older than retention window; fetch snapshot first"
            })),
        )
            .into_response(),
        Ok(Err(crate::identity::IdentityError::SessionVersionDisabled)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session versioning disabled for realm"})),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "internal error"})),
        )
            .into_response(),
    }
}

async fn oauth_sv_snapshot(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Response {
    let Ok(realm_id) = extract_realm_id(&headers) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "missing X-Realm-ID header"})),
        )
            .into_response();
    };

    let token = match extract_bearer_token(&headers) {
        Ok(t) => t,
        Err(r) => return r.into_response(),
    };

    let htu = format!("{}{}", state.identity.oidc_discovery().issuer, uri.path());
    let claims = match validate_user_token_with_dpop(
        &headers,
        &state,
        &realm_id,
        &token,
        method.as_str(),
        &htu,
    ) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };

    match may_read_sv_feed(&state, &realm_id, &claims) {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "requires hearth.sv_feed permission"})),
            )
                .into_response();
        }
        Err(e) => return super::auth::identity_error_to_response(&e).into_response(),
    }

    let result = tokio::task::spawn_blocking({
        let identity = Arc::clone(&state.identity);
        let realm_id = realm_id.clone();
        move || identity.sv_snapshot(&realm_id)
    })
    .await;

    match result {
        Ok(Ok(snapshot)) => {
            use flate2::write::GzEncoder;
            use flate2::Compression;
            use std::io::Write;

            let json_bytes = match serde_json::to_vec(&snapshot) {
                Ok(b) => b,
                Err(e) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": e.to_string()})),
                    )
                        .into_response()
                }
            };

            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            if encoder.write_all(&json_bytes).is_err() {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "compression error"})),
                )
                    .into_response();
            }
            let compressed = match encoder.finish() {
                Ok(b) => b,
                Err(_) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": "compression error"})),
                    )
                        .into_response()
                }
            };

            axum::http::Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .header("Content-Encoding", "gzip")
                .body(axum::body::Body::from(compressed))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Ok(Err(crate::identity::IdentityError::SessionVersionDisabled)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session versioning disabled for realm"})),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "internal error"})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::deliver_backchannel_logout;

    #[test]
    fn backchannel_delivery_refuses_the_metadata_address() {
        let err = deliver_backchannel_logout("https://169.254.169.254/logout", "tok")
            .expect_err("IMDS destination must be refused");
        assert!(
            err.contains("SSRF guard"),
            "expected the SSRF guard to refuse it, got: {err}"
        );
    }

    #[test]
    fn backchannel_delivery_refuses_private_and_loopback_hosts() {
        for uri in [
            "https://10.0.0.1/logout",
            "https://192.168.1.1/logout",
            "https://127.0.0.1/logout",
        ] {
            let err = deliver_backchannel_logout(uri, "tok")
                .expect_err("private/loopback destination must be refused");
            assert!(
                err.contains("SSRF guard"),
                "expected the SSRF guard to refuse {uri}, got: {err}"
            );
        }
    }

    #[test]
    fn backchannel_delivery_refuses_non_https() {
        let err = deliver_backchannel_logout("http://example.com/logout", "tok")
            .expect_err("http:// must be refused");
        assert!(
            err.contains("SSRF guard"),
            "expected the SSRF guard to refuse it, got: {err}"
        );
    }
}
