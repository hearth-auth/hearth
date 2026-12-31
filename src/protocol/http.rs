use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::rejection::RawPathParamsRejection;
use axum::extract::{ConnectInfo, DefaultBodyLimit, MatchedPath, RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::trace::{DefaultOnResponse, MakeSpan, TraceLayer};
use tracing::Level;

use crate::abuse::shaper::{RealmKey, ShaperOutcome};

mod activity;
mod admin;
mod advanced;
mod agents;
mod approval;
mod approval_mail;
mod auth;
pub(crate) mod conn_guard;
mod health;
pub mod limits;
mod mfa;
mod oauth;
mod serve;
mod session;
mod state;
#[cfg(test)]
pub(super) mod tests;
mod tool_invocation;
mod users;

pub use crate::identity::backchannel_logout::{
    BackchannelDelivery, BackchannelLogoutDispatcher, NoticeError,
};
pub use auth::has_export_capability;
pub use serve::{
    serve, serve_redirect, serve_router, serve_router_on, serve_tls, serve_tls_router,
};
pub use state::AppState;

pub(crate) use admin::{Admin, ClusterOperator};
pub(crate) use auth::AdminAuth;
pub(crate) use auth::{
    ceiling_refusal, extract_admin_auth, require_admin_permission, require_any_admin_permission,
    require_app_admin, require_cluster_operator, require_superuser, require_user_admin_ceiling,
};

pub(crate) use auth::{
    check_admin_dpop, check_export_capability, check_export_rate_limit,
    credential_unavailable_response, emit_export_watermark, extract_access_token, extract_realm_id,
    identity_error_to_response, make_ip_rate_limit_response, proto_to_rest_json,
    rbac_error_to_response, resolve_realm_by_name, token_rate_limit_outcome, token_refusal,
    validate_resource_token_with_dpop, validate_user_token_with_dpop,
};

const FALLBACK_PEER: std::net::SocketAddr =
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 100;

const HTTP2_MAX_PENDING_RESET_STREAMS: usize = 10;

const BODY_LIMIT_DEFAULT: usize = 1024 * 1024;

const BODY_LIMIT_SMALL: usize = 64 * 1024;

pub(crate) const BODY_LIMIT_SAML: usize = 4 * 1024 * 1024;

pub(crate) const BODY_LIMIT_CSV_IMPORT: usize = 16 * 1024 * 1024;

pub(crate) const BODY_LIMIT_USER_IMPORT: usize = 16 * 1024 * 1024;

const JSON_GUARD_IN_HANDLER: &[&str] = &["/admin/users/import"];

pub(crate) fn identity_error_response(err: &crate::identity::IdentityError) -> Response {
    if let crate::identity::IdentityError::KdfOverloaded { retry_after } = err {
        return kdf_shed_json_response(*retry_after);
    }
    if let crate::identity::IdentityError::AgentNotReady { retry_after } = err {
        return agent_not_ready_response(err, *retry_after);
    }
    auth::identity_error_to_response(err).into_response()
}

fn agent_not_ready_response(
    err: &crate::identity::IdentityError,
    retry_after: std::time::Duration,
) -> Response {
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({
            "error": "temporarily_unavailable",
            "error_description": err.to_string(),
            "error_code": err.wire_error_code(),
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(retry_after.as_secs()),
    );
    resp
}

pub(crate) fn kdf_shed_json_response(retry_after: std::time::Duration) -> Response {
    let secs = retry_after.as_secs().max(1);
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({
            "error": "kdf_overloaded",
            "error_description": "Server is busy hashing credentials. Please retry shortly.",
            "error_code": crate::protocol::error_codes::RATE_LIMITED,
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(secs),
    );
    resp
}

pub(crate) async fn run_user_create_admitted<T>(
    work: impl std::future::Future<Output = T>,
    on_join: impl FnOnce(crate::identity::UserCreateGateError) -> T,
) -> Result<T, Response> {
    match crate::identity::user_create_gate().admitted(work).await {
        Ok(v) => Ok(v),
        Err(crate::identity::UserCreateGateError::Overloaded { retry_after }) => {
            Err(user_create_shed_json_response(retry_after))
        }
        Err(e) => Ok(on_join(e)),
    }
}

pub(crate) fn user_create_shed_json_response(retry_after: std::time::Duration) -> Response {
    let secs = retry_after.as_secs().max(1);
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({
            "error": "user_create_overloaded",
            "error_description": "Server is busy creating other users. Please retry shortly.",
            "error_code": crate::protocol::error_codes::RATE_LIMITED,
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(secs),
    );
    resp
}

pub(crate) const DEFAULT_RETRY_AFTER_SECS: u64 = 2;

pub(crate) async fn retry_after_on_503(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut resp = next.run(req).await;
    if resp.status() == StatusCode::SERVICE_UNAVAILABLE
        && !resp.headers().contains_key(axum::http::header::RETRY_AFTER)
    {
        resp.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from(DEFAULT_RETRY_AFTER_SECS),
        );
    }
    resp
}

pub(crate) async fn track_metrics(request: Request, next: Next) -> Response {
    let path = request.extensions().get::<MatchedPath>().map_or_else(
        || UNMATCHED_ROUTE_LABEL.to_owned(),
        |mp| mp.as_str().to_owned(),
    );
    let method = method_label(request.method());

    let start = Instant::now();
    let response = next.run(request).await;
    let elapsed = start.elapsed().as_secs_f64();

    let status = response.status().as_u16().to_string();
    crate::metrics::metrics()
        .http_request_duration_seconds
        .with_label_values(&[method, &path, &status])
        .observe(elapsed);

    response
}

const UNMATCHED_ROUTE_LABEL: &str = "unmatched";

pub(crate) fn method_label(method: &axum::http::Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    }
}

#[cfg(feature = "dev-endpoints")]
pub(crate) async fn dev_loopback_only(req: Request, next: Next) -> Response {
    use std::net::{IpAddr, SocketAddr};

    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);

    let is_loopback = match peer {
        Some(addr) => match addr.ip() {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        },
        None => cfg!(test),
    };

    if is_loopback {
        next.run(req).await
    } else {
        tracing::warn!(
            "dev endpoint refused: the peer is not loopback. Dev and test endpoints are \
             never served to a remote client, whatever the bind address."
        );
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn json_depth_guard(req: Request, next: Next) -> Response {
    use axum::http::header::CONTENT_TYPE;
    use axum::http::Method;

    let is_json_body = matches!(req.method(), &Method::POST | &Method::PUT | &Method::PATCH)
        && req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("application/json"));
    let checked_in_handler = req
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| JSON_GUARD_IN_HANDLER.contains(&path.as_str()));

    if !is_json_body || checked_in_handler {
        return next.run(req).await;
    }

    let (parts, body) = req.into_parts();
    let read = axum::body::to_bytes(body, BODY_LIMIT_DEFAULT);
    let Ok(read) = tokio::time::timeout(limits::request_timeout(), read).await else {
        return limits::timeout_response();
    };
    let Ok(bytes) = read else {
        return (
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            axum::Json(serde_json::json!({"error": "request body too large"})),
        )
            .into_response();
    };

    if let Err(e) = crate::abuse::guards::check_json_depth(&bytes) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response();
    }

    let req = Request::from_parts(parts, axum::body::Body::from(bytes));
    next.run(req).await
}

async fn strip_server_header(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut().remove(axum::http::header::SERVER);
    resp
}

async fn enforce_host_allowlist(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if state.allowed_hosts.is_empty() || is_probe(req.uri().path()) {
        return next.run(req).await;
    }
    let header_host = req
        .headers()
        .get(axum::http::header::HOST)
        .map(|v| v.to_str().unwrap_or(""));
    let authority = req
        .uri()
        .authority()
        .map(axum::http::uri::Authority::as_str);
    let allowed = |host: &str| {
        let bare = host_without_port(host);
        (!bare.is_empty()
            && state
                .allowed_hosts
                .iter()
                .any(|h| host_without_port(h).eq_ignore_ascii_case(bare)))
            || (state.dev_mode && is_loopback_host(host))
    };
    let permitted = (header_host.is_some() || authority.is_some())
        && header_host.is_none_or(allowed)
        && authority.is_none_or(allowed);
    if permitted {
        next.run(req).await
    } else {
        (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "host not allowed"})),
        )
            .into_response()
    }
}

fn is_probe(path: &str) -> bool {
    matches!(path, "/healthz" | "/readyz")
}

fn host_without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match host.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    }
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host_without_port(host);
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<IpAddr>()
            .is_ok_and(|ip: IpAddr| ip.is_loopback())
}

async fn require_bearer_token(req: Request, next: Next) -> Response {
    use axum::http::StatusCode;
    if auth::access_token(req.headers()).is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({"error": "missing authorization header"})),
        )
            .into_response();
    }
    next.run(req).await
}

async fn http_rate_limit(
    State(state): State<Arc<AppState>>,
    path_params: Result<RawPathParams, RawPathParamsRejection>,
    req: Request,
    next: Next,
) -> Response {
    if is_shaper_exempt(&req) {
        return next.run(req).await;
    }

    let peer = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map_or(FALLBACK_PEER, |ci| ci.0);

    let ip_str = crate::protocol::client_info::extract_client_ip(
        req.headers(),
        peer,
        &state.trusted_proxies,
    );
    let ip: IpAddr = ip_str.parse().unwrap_or_else(|_| peer.ip());
    let realm = shaper_realm_key(&req, path_params.as_ref().ok());

    match state.request_shaper.check(ip, realm) {
        ShaperOutcome::Allow => next.run(req).await,
        _ => (
            StatusCode::TOO_MANY_REQUESTS,
            [("Retry-After", "1")],
            axum::Json(auth::rate_limit_body(
                auth::LIMITER_SHAPER,
                "rate limit exceeded",
            )),
        )
            .into_response(),
    }
}

fn shaper_realm_key(req: &Request, path_params: Option<&RawPathParams>) -> Option<RealmKey> {
    let path_realm_param = req
        .extensions()
        .get::<MatchedPath>()
        .and_then(|matched| path_realm_param(matched.as_str()));
    if let Some(param) = path_realm_param {
        return path_params?
            .iter()
            .find(|(name, _)| *name == param)
            .and_then(|(_, value)| RealmKey::from_path_name(value));
    }
    req.headers()
        .get("x-realm-id")
        .and_then(|v| v.to_str().ok())
        .and_then(RealmKey::from_id_header)
}

fn path_realm_param(matched: &str) -> Option<&str> {
    let mut segments = matched.strip_prefix('/')?.split('/');
    let candidate = match segments.next()? {
        "realms" | "v1" => segments.next()?,
        "ui" if segments.next()? == "realms" => segments.next()?,
        _ => return None,
    };
    candidate.strip_prefix('{')?.strip_suffix('}')
}

fn is_shaper_exempt(req: &Request) -> bool {
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| req.uri().path(), MatchedPath::as_str);
    path.starts_with("/ui/static/")
        || path == "/favicon.ico"
        || path == "/favicon.svg"
        || is_probe(path)
}

async fn realm_path_header_agreement(
    State(state): State<Arc<AppState>>,
    path_params: RawPathParams,
    req: Request,
    next: Next,
) -> Response {
    let Some(realm_name) = path_params
        .iter()
        .find_map(|(name, value)| (name == "realm_name").then_some(value))
    else {
        tracing::error!("realm-path route has no realm_name parameter");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let Some(claimed) = req
        .headers()
        .get("x-realm-id")
        .map(|v| v.to_str().ok().and_then(|s| s.parse::<uuid::Uuid>().ok()))
    else {
        return next.run(req).await;
    };

    let Ok(Some(realm)) = state.identity.get_realm_by_name(realm_name).await else {
        return next.run(req).await;
    };

    if claimed.is_some_and(|id| id == *realm.id().as_uuid()) {
        return next.run(req).await;
    }

    tracing::warn!(
        path_realm = %realm_name,
        "X-Realm-ID disagrees with the realm named in the request path"
    );
    (
        StatusCode::BAD_REQUEST,
        axum::Json(serde_json::json!({
            "error": "realm_mismatch",
            "error_description":
                "X-Realm-ID does not match the realm named in the request path",
        })),
    )
        .into_response()
}

pub fn router(state: Arc<AppState>) -> Router {
    router_with(state, Router::new())
}

pub fn router_with(state: Arc<AppState>, extra: Router) -> Router {
    let admin_dpop =
        || axum::middleware::from_fn_with_state(Arc::clone(&state), auth::enforce_admin_dpop);
    let admin_routes = admin::admin_api_routes().route_layer(admin_dpop());
    let scim_routes = crate::protocol::scim::router(&state);
    let realm_scim_routes =
        crate::protocol::scim::router(&state).route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            crate::protocol::scim::mount::bind_path_realm,
        ));
    let realm_routes = oauth::realm_routes(&state, oauth::admin_routes().route_layer(admin_dpop()))
        .merge(session::realm_routes())
        .nest("/scim/v2", realm_scim_routes)
        .route("/scim/v2/", any(crate::protocol::scim::unknown_address))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            realm_path_header_agreement,
        ));

    let mut base = Router::new()
        .merge(health::routes())
        .merge(users::routes().route_layer(admin_dpop()))
        .merge(oauth::routes())
        .merge(oauth::admin_routes().route_layer(admin_dpop()))
        .merge(mfa::routes())
        .merge(session::routes())
        .nest("/admin", admin_routes)
        .nest("/scim/v2", scim_routes)
        .route("/scim/v2/", any(crate::protocol::scim::unknown_address))
        .merge(crate::protocol::web::openapi::openapi_router())
        .nest("/realms/{realm_name}", realm_routes);

    if state.agent_identity_enabled {
        base = base.merge(
            agents::routes()
                .route_layer(axum::middleware::from_fn(require_bearer_token))
                .route_layer(admin_dpop()),
        );
    }

    if state.agent_approval_enabled {
        base = base.merge(approval::routes().route_layer(admin_dpop()));
        base = base.merge(tool_invocation::routes());
    }

    if state.agent_advanced_enabled {
        base = base.merge(advanced::routes().route_layer(admin_dpop()));
    }

    #[cfg(feature = "dev-endpoints")]
    if state.dev_mode {
        base = base.merge(
            Router::new()
                .route(
                    "/admin/bootstrap",
                    axum::routing::post(admin::admin_bootstrap),
                )
                .route("/dev/probe-user", axum::routing::get(admin::dev_probe_user))
                .route(
                    "/dev/seed-session",
                    axum::routing::post(admin::dev_seed_session),
                )
                .route(
                    "/dev/seed-token",
                    axum::routing::post(admin::dev_seed_token),
                )
                .route(
                    "/dev/seed-password",
                    axum::routing::post(admin::dev_seed_password),
                )
                .route_layer(axum::middleware::from_fn(dev_loopback_only)),
        );
    }

    base.with_state(Arc::clone(&state))
        .merge(extra)
        .route_layer(CatchPanicLayer::custom(|_| panic_response()))
        .route_layer(axum::middleware::from_fn(track_metrics))
        .route_layer(axum::middleware::from_fn(json_depth_guard))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            limits::limit_write_requests,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            http_rate_limit,
        ))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(RedactedMakeSpan)
                .on_response(DefaultOnResponse::new().level(Level::DEBUG)),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT_DEFAULT))
        .layer(CatchPanicLayer::custom(|_| panic_response()))
        .layer(axum::middleware::from_fn(retry_after_on_503))
        .layer(axum::middleware::from_fn(strip_server_header))
        .layer(axum::middleware::from_fn(minimal_security_headers))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            enforce_host_allowlist,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state,
            strip_untrusted_forwarded_proto,
        ))
}

fn panic_response() -> Response {
    tracing::error!("a request handler panicked; only its request failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        axum::Json(serde_json::json!({"error": "internal error"})),
    )
        .into_response()
}

async fn strip_untrusted_forwarded_proto(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    const XFP: &str = "x-forwarded-proto";
    if req.headers().contains_key(XFP) {
        let from_trusted_proxy = req
            .extensions()
            .get::<ConnectInfo<std::net::SocketAddr>>()
            .is_some_and(|ConnectInfo(peer)| state.trusted_proxies.contains(peer.ip()));
        if !from_trusted_proxy {
            req.headers_mut().remove(XFP);
        }
    }
    next.run(req).await
}

#[derive(Clone, Copy, Debug)]
struct RedactedMakeSpan;

impl<B> MakeSpan<B> for RedactedMakeSpan {
    fn make_span(&mut self, request: &axum::http::Request<B>) -> tracing::Span {
        tracing::info_span!(
            "request",
            method = %request.method(),
            uri = %redacted_uri(request.uri()),
            version = ?request.version(),
        )
    }
}

fn redacted_uri(uri: &axum::http::Uri) -> String {
    let path = uri.path();
    let Some(query) = uri.query() else {
        return path.to_string();
    };
    let mut out = String::with_capacity(path.len() + query.len());
    out.push_str(path);
    out.push('?');
    for (i, pair) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((name, _value)) if name.len() <= MAX_LOGGED_QUERY_NAME_LEN => {
                out.push_str(name);
                out.push('=');
            }
            _ if pair.is_empty() => {}
            _ => out.push_str("<redacted>"),
        }
    }
    out
}

const MAX_LOGGED_QUERY_NAME_LEN: usize = 32;

const API_HTML_CSP: &str =
    "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

async fn minimal_security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let nosniff = axum::http::HeaderName::from_static("x-content-type-options");
    if !h.contains_key(&nosniff) {
        h.insert(nosniff, axum::http::HeaderValue::from_static("nosniff"));
    }
    let referrer = axum::http::HeaderName::from_static("referrer-policy");
    if !h.contains_key(&referrer) {
        h.insert(
            referrer,
            axum::http::HeaderValue::from_static("no-referrer"),
        );
    }

    let is_html = h
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/html"));
    if is_html {
        insert_if_absent(h, "x-frame-options", "DENY");
        insert_if_absent(h, "cache-control", "no-store");
        insert_if_absent(h, "content-security-policy", API_HTML_CSP);
    }
    resp
}

fn insert_if_absent(h: &mut axum::http::HeaderMap, name: &'static str, value: &'static str) {
    let name = axum::http::HeaderName::from_static(name);
    if !h.contains_key(&name) {
        h.insert(name, axum::http::HeaderValue::from_static(value));
    }
}
