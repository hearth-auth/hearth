use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use tracing::error;

pub const FLASH_COOKIE: &str = "hearth_ui_flash";

pub const FLASH_COOKIE_TTL_SECS: u64 = 10;

#[must_use]
pub fn set_flash_cookie(message: &str, kind: &str, secure: bool) -> String {
    use data_encoding::BASE64URL_NOPAD;
    let kind = if kind == "error" { "error" } else { "success" };
    let encoded = BASE64URL_NOPAD.encode(message.as_bytes());
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{FLASH_COOKIE}={encoded}.{kind}; HttpOnly; Path=/ui; SameSite=Strict; Max-Age={FLASH_COOKIE_TTL_SECS}{secure_attr}"
    )
}

#[must_use]
pub fn clear_flash_cookie(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{FLASH_COOKIE}=; HttpOnly; Path=/ui; SameSite=Strict; Max-Age=0{secure_attr}")
}

#[must_use]
pub fn take_flash_cookie(headers: &HeaderMap) -> Option<Flash> {
    use data_encoding::BASE64URL_NOPAD;
    let value = super::auth::cookie_value_from_headers(headers, FLASH_COOKIE)?;
    let (msg_b64, kind) = value.rsplit_once('.')?;
    let kind = match kind {
        "error" => "error",
        "success" => "success",
        _ => return None,
    };
    let bytes = BASE64URL_NOPAD.decode(msg_b64.as_bytes()).ok()?;
    let message = String::from_utf8(bytes).ok()?;
    Some(Flash { kind, message })
}

#[must_use]
pub fn drop_shown_flash(mut response: Response, headers: &HeaderMap, secure: bool) -> Response {
    if super::auth::cookie_value_from_headers(headers, FLASH_COOKIE).is_some() {
        if let Ok(value) = HeaderValue::from_str(&clear_flash_cookie(secure)) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

#[must_use]
pub fn redirect_with_flash(url: &str, message: &str, kind: &str, secure: bool) -> Response {
    let mut response = Redirect::to(url).into_response();
    if let Ok(value) = HeaderValue::from_str(&set_flash_cookie(message, kind, secure)) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

#[derive(Debug, Clone)]
pub struct Flash {
    pub kind: &'static str,
    pub message: String,
}

impl Flash {
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            kind: "error",
            message: message.into(),
        }
    }

    pub fn success(message: impl Into<String>) -> Self {
        Self {
            kind: "success",
            message: message.into(),
        }
    }
}

pub fn render<T: askama::Template>(template: &T) -> Response {
    match template.render() {
        Ok(body) => Html(body).into_response(),
        Err(err) => {
            error!(error = %err, "template render failed");
            internal_error_fallback()
        }
    }
}

pub fn render_status<T: askama::Template>(template: &T, status: StatusCode) -> Response {
    let mut response = render(template);
    *response.status_mut() = status;
    response
}

pub struct IsHtmx(pub bool);

impl<S> FromRequestParts<S> for IsHtmx
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let is_htmx = parts
            .headers
            .get("HX-Request")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "true");
        Ok(Self(is_htmx))
    }
}

pub fn htmx_toast_response(message: &str, kind: &str) -> Response {
    let json = format!(
        r#"{{"showToast":{{"message":"{}","kind":"{}"}}}}"#,
        message.replace('"', r#"\""#),
        kind.replace('"', r#"\""#),
    );
    let mut response = Response::new(axum::body::Body::empty());
    if let Ok(val) = HeaderValue::from_str(&json) {
        response
            .headers_mut()
            .insert(header::HeaderName::from_static("hx-trigger"), val);
    }
    response
}

fn internal_error_fallback() -> Response {
    let body = "<!DOCTYPE html><title>Server error</title>\
        <h1>Server error</h1><p>Template rendering failed. See logs.</p>";
    let mut response = Html(body).into_response();
    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    response
}

#[cfg(test)]
mod flash_cookie_tests {
    use axum::http::{header, HeaderMap, HeaderValue};

    use super::{clear_flash_cookie, set_flash_cookie, take_flash_cookie};

    #[test]
    fn the_flash_cookie_is_read_from_any_cookie_field() {
        let set = set_flash_cookie("saved", "success", true);
        let pair = set.split(';').next().expect("cookie pair");
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("hearth_ui_csrf=x"));
        headers.append(
            header::COOKIE,
            HeaderValue::from_str(pair).expect("cookie value"),
        );
        let flash = take_flash_cookie(&headers).expect("flash in the second field");
        assert_eq!((flash.kind, flash.message.as_str()), ("success", "saved"));
    }

    fn has_secure(cookie: &str) -> bool {
        cookie
            .split(';')
            .any(|a| a.trim().eq_ignore_ascii_case("Secure"))
    }

    #[test]
    fn flash_cookie_carries_secure_over_tls() {
        let set = set_flash_cookie("saved", "success", true);
        assert!(
            has_secure(&set),
            "set_flash_cookie(true) omitted Secure: {set}"
        );
        let cleared = clear_flash_cookie(true);
        assert!(
            has_secure(&cleared),
            "clear_flash_cookie(true) omitted Secure: {cleared}"
        );
        assert!(
            cleared.contains("Max-Age=0"),
            "clearing cookie must still expire the value: {cleared}"
        );
    }

    #[test]
    fn flash_cookie_omits_secure_over_plaintext() {
        let set = set_flash_cookie("saved", "success", false);
        assert!(
            !has_secure(&set),
            "set_flash_cookie(false) set Secure: {set}"
        );
        let cleared = clear_flash_cookie(false);
        assert!(
            !has_secure(&cleared),
            "clear_flash_cookie(false) set Secure: {cleared}"
        );
    }
}
