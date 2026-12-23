use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use super::{
    etag_for_bytes, is_not_modified, CustomLogo, WebState, ADMIN_API_TOKENS_JS, ADMIN_ATTR_ROWS_JS,
    ADMIN_JS, ADMIN_RBAC_DEBUG_JS, ADMIN_SLUG_SYNC_JS, ADMIN_USERS_IMPORT_JS, ADMIN_USERS_LIST_JS,
    ADMIN_USERS_NEW_JS, ADMIN_WEBHOOKS_NEW_JS, COMPONENTS_JS, DEV_CONSOLE_JS, DEV_MAIL_DETAIL_JS,
    FAVICON_SVG, FONT_FRAUNCES, FONT_FRAUNCES_ITALIC, FONT_JETBRAINS_MONO, FONT_MANROPE,
    HEARTH_ICON_SVG, HEARTH_WIDE_SVG, HTMX_JS, PASSKEY_JS,
};

const JAVASCRIPT: &str = "application/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";

pub(super) async fn serve_static(
    headers: HeaderMap,
    State(state): State<Arc<WebState>>,
    AxumPath(file): AxumPath<String>,
) -> Response {
    if file == "theme.css" {
        let etag = state.theme_css_etag.as_str();
        if is_not_modified(&headers, etag) {
            return not_modified(etag);
        }
        return revalidated_asset(CSS, etag, Body::from(state.theme_css.clone()));
    }

    if let Some(id) = file.strip_prefix("realm-theme/") {
        return serve_realm_theme(&headers, &state, id);
    }

    if file == "app.css" {
        let etag = state.app_css_etag.as_str();
        if is_not_modified(&headers, etag) {
            return not_modified(etag);
        }
        return revalidated_asset(CSS, etag, Body::from(state.app_css.as_slice().to_vec()));
    }

    if let Some((bytes, content_type)) = embedded_asset(file.as_str()) {
        let etag = etag_for_bytes(bytes);
        if is_not_modified(&headers, &etag) {
            return not_modified(&etag);
        }
        return revalidated_asset(content_type, &etag, Body::from(bytes));
    }

    if file == "custom-logo" {
        if let Some(logo) = &state.custom_logo {
            return serve_logo(logo);
        }
    }

    if let Some(logo) = file
        .strip_prefix("realm-logo/")
        .and_then(|id| state.realm_logos.get(id))
    {
        return serve_logo(logo);
    }

    not_found()
}

fn serve_logo(logo: &CustomLogo) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, logo.content_type)
        .header(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=3600"),
        )
        .body(Body::from(logo.bytes.clone()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn serve_realm_theme(headers: &HeaderMap, state: &WebState, id: &str) -> Response {
    if let Some(css) = state.realm_themes.get(id) {
        // INVARIANT: etag is inserted for every key in realm_themes
        // by with_realm_themes().
        #[allow(clippy::unwrap_used)]
        let etag = state.realm_theme_etags.get(id).unwrap().as_str();
        if is_not_modified(headers, etag) {
            return not_modified(etag);
        }
        return revalidated_asset(CSS, etag, Body::from(css.clone()));
    }
    not_found()
}

fn embedded_asset(file: &str) -> Option<(&'static [u8], &'static str)> {
    match file {
        "htmx.min.js" => Some((HTMX_JS, JAVASCRIPT)),
        "admin.js" => Some((ADMIN_JS, JAVASCRIPT)),
        "components.js" => Some((COMPONENTS_JS, JAVASCRIPT)),
        "admin/slug-sync.js" => Some((ADMIN_SLUG_SYNC_JS, JAVASCRIPT)),
        "admin/webhooks-new.js" => Some((ADMIN_WEBHOOKS_NEW_JS, JAVASCRIPT)),
        "admin/api-tokens.js" => Some((ADMIN_API_TOKENS_JS, JAVASCRIPT)),
        "admin/users-import.js" => Some((ADMIN_USERS_IMPORT_JS, JAVASCRIPT)),
        "admin/users-list.js" => Some((ADMIN_USERS_LIST_JS, JAVASCRIPT)),
        "admin/users-new.js" => Some((ADMIN_USERS_NEW_JS, JAVASCRIPT)),
        "admin/rbac-debug.js" => Some((ADMIN_RBAC_DEBUG_JS, JAVASCRIPT)),
        "admin/attr-rows.js" => Some((ADMIN_ATTR_ROWS_JS, JAVASCRIPT)),
        "dev/mail-detail.js" => Some((DEV_MAIL_DETAIL_JS, JAVASCRIPT)),
        "dev/console.js" => Some((DEV_CONSOLE_JS, JAVASCRIPT)),
        "passkey.js" => Some((PASSKEY_JS, JAVASCRIPT)),
        "favicon.svg" => Some((FAVICON_SVG, "image/svg+xml")),
        "img/hearth-wide-web.svg" => Some((HEARTH_WIDE_SVG, "image/svg+xml")),
        "img/hearth-icon.svg" => Some((HEARTH_ICON_SVG, "image/svg+xml")),
        "fonts/fraunces-latin.woff2" => Some((FONT_FRAUNCES, "font/woff2")),
        "fonts/fraunces-italic-latin.woff2" => Some((FONT_FRAUNCES_ITALIC, "font/woff2")),
        "fonts/manrope-latin.woff2" => Some((FONT_MANROPE, "font/woff2")),
        "fonts/jetbrains-mono-latin.woff2" => Some((FONT_JETBRAINS_MONO, "font/woff2")),
        _ => None,
    }
}

fn not_modified(etag: &str) -> Response {
    Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::ETAG, etag)
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"))
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn revalidated_asset(content_type: &str, etag: &str, body: Body) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"))
        .header(header::ETAG, etag)
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn not_found() -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Body::from("not found"))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub(super) async fn serve_favicon() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/svg+xml")
        .header(header::CACHE_CONTROL, "public, max-age=86400")
        .body(Body::from(FAVICON_SVG))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
