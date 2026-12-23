use askama::Template;
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use tracing::error;

use crate::identity::oidc::FrontchannelTarget;

const FRONT_CHANNEL_CSP: &str = "default-src 'none'; frame-src https: http:; \
     frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

#[derive(Template)]
#[template(path = "ui/signed_out.html")]
struct SignedOutTemplate;

pub(crate) fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| {
            accept.split(',').any(|range| {
                range
                    .split(';')
                    .next()
                    .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/html"))
            })
        })
}

pub(crate) fn signed_out_page() -> Response {
    match SignedOutTemplate.render() {
        Ok(html) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            html,
        )
            .into_response(),
        Err(err) => {
            error!(error = %err, "signed-out page render failed");
            (
                StatusCode::OK,
                axum::Json(serde_json::json!({"message": "logged out"})),
            )
                .into_response()
        }
    }
}

pub(crate) fn front_channel_page(targets: &[FrontchannelTarget], next: Option<&str>) -> Response {
    let frames: Vec<String> = targets
        .iter()
        .map(|t| {
            let sep = if t.uri.contains('?') { '&' } else { '?' };
            let issuer: String = form_urlencoded::byte_serialize(t.issuer.as_bytes()).collect();
            let address = html_escape(&format!("{}{sep}iss={issuer}&sid={}", t.uri, t.session_id));
            format!(r#"<iframe src="{address}" hidden></iframe>"#)
        })
        .collect();
    let refresh = next
        .map(|next| {
            let next = html_escape(next);
            format!(r#"<meta http-equiv="refresh" content="2;url={next}">"#)
        })
        .unwrap_or_default();
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Signing out…</title>
{refresh}
</head>
<body>
<p>Signing out…</p>
{frames}
</body>
</html>"#,
        frames = frames.join("\n"),
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, FRONT_CHANNEL_CSP),
            (
                HeaderName::from_static("cross-origin-embedder-policy"),
                "unsafe-none",
            ),
        ],
        html,
    )
        .into_response()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accept(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT, value.parse().expect("header value"));
        h
    }

    #[test]
    fn a_browser_navigation_accepts_html() {
        assert!(accepts_html(&accept(
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        )));
        assert!(accepts_html(&accept("TEXT/HTML; q=0.5")));
    }

    #[test]
    fn a_machine_client_does_not() {
        assert!(!accepts_html(&HeaderMap::new()));
        assert!(!accepts_html(&accept("application/json")));
        assert!(!accepts_html(&accept("*/*")));
        assert!(!accepts_html(&accept("text/html-fragment")));
    }
}
