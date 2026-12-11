use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;

pub const MERGED_SPEC_JSON: &str = include_str!("../../../docs/api/openapi.json");

pub const SUPPLEMENT_SPEC: &str = include_str!("../../../docs/api/openapi.supplement.yaml");

const SWAGGER_UI_CSS: &str = include_str!("../../../vendor/swagger-ui-5.17.14/swagger-ui.css");

const SWAGGER_UI_BUNDLE_JS: &str =
    include_str!("../../../vendor/swagger-ui-5.17.14/swagger-ui-bundle.js");

const SWAGGER_INIT_JS: &str = r##"window.addEventListener("load", function () {
  SwaggerUIBundle({
    url: "/openapi.json",
    dom_id: "#swagger-ui",
    deepLinking: true,
    presets: [SwaggerUIBundle.presets.apis],
  });
});
"##;

const DOCS_CSP: &str = "default-src 'none'; \
     script-src 'self'; \
     style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; \
     font-src 'self' data:; \
     connect-src 'self'; \
     object-src 'none'; \
     base-uri 'none'; \
     form-action 'none'; \
     frame-ancestors 'none'";

const SWAGGER_UI_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Hearth API Docs</title>
  <link rel="stylesheet" href="/docs/assets/swagger-ui.css" />
</head>
<body>
<div id="swagger-ui"></div>
<script src="/docs/assets/swagger-ui-bundle.js"></script>
<script src="/docs/assets/init.js"></script>
</body>
</html>
"#;

pub fn openapi_router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/openapi.json", axum::routing::get(serve_openapi_json))
        .route("/openapi.yaml", axum::routing::get(serve_openapi_yaml))
        .route("/docs", axum::routing::get(serve_swagger_ui))
        .route(
            "/docs/assets/swagger-ui.css",
            axum::routing::get(serve_swagger_css),
        )
        .route(
            "/docs/assets/swagger-ui-bundle.js",
            axum::routing::get(serve_swagger_bundle),
        )
        .route(
            "/docs/assets/init.js",
            axum::routing::get(serve_swagger_init),
        )
}

fn asset_response(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=86400"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; sandbox",
            ),
        ],
        body,
    )
        .into_response()
}

async fn serve_swagger_css() -> Response {
    asset_response("text/css; charset=utf-8", SWAGGER_UI_CSS)
}

async fn serve_swagger_bundle() -> Response {
    asset_response("text/javascript; charset=utf-8", SWAGGER_UI_BUNDLE_JS)
}

async fn serve_swagger_init() -> Response {
    asset_response("text/javascript; charset=utf-8", SWAGGER_INIT_JS)
}

async fn serve_openapi_json() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        MERGED_SPEC_JSON,
    )
        .into_response()
}

async fn serve_openapi_yaml() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
        SUPPLEMENT_SPEC,
    )
        .into_response()
}

async fn serve_swagger_ui() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, DOCS_CSP),
        ],
        SWAGGER_UI_HTML,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_spec_json_is_non_empty() {
        #[allow(clippy::const_is_empty)]
        let non_empty = !MERGED_SPEC_JSON.is_empty();
        assert!(non_empty, "MERGED_SPEC_JSON must not be empty");
    }

    #[test]
    fn merged_spec_json_starts_with_openapi_key() {
        assert!(
            MERGED_SPEC_JSON.contains("\"openapi\""),
            "MERGED_SPEC_JSON must contain 'openapi' key"
        );
    }

    #[test]
    fn swagger_ui_page_has_no_remote_sub_resources() {
        for needle in ["unpkg.com", "cdn.jsdelivr.net", "cdnjs", "//"] {
            let offending = SWAGGER_UI_HTML
                .lines()
                .find(|l| l.contains(needle) && (l.contains("src=") || l.contains("href=")));
            assert!(
                offending.is_none(),
                "Swagger UI page still references a remote sub-resource ({needle}): {offending:?}"
            );
        }
        assert!(
            SWAGGER_UI_HTML.contains("/docs/assets/swagger-ui.css"),
            "page must load the vendored stylesheet"
        );
        assert!(
            SWAGGER_UI_HTML.contains("/docs/assets/swagger-ui-bundle.js"),
            "page must load the vendored bundle"
        );
    }

    #[test]
    fn swagger_ui_page_has_no_inline_script_body() {
        for line in SWAGGER_UI_HTML.lines() {
            if let Some(rest) = line.split_once("<script") {
                assert!(
                    rest.1.contains("src="),
                    "inline <script> body in the docs page would require \
                     'unsafe-inline' in DOCS_CSP: {line}"
                );
            }
        }
    }

    #[test]
    fn docs_csp_locks_the_page_down() {
        for directive in [
            "default-src 'none'",
            "script-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        ] {
            assert!(
                DOCS_CSP.contains(directive),
                "DOCS_CSP is missing `{directive}`: {DOCS_CSP}"
            );
        }
        assert!(
            !DOCS_CSP.contains("script-src 'self' 'unsafe-inline'"),
            "script-src must not allow inline script: {DOCS_CSP}"
        );
    }

    #[test]
    fn vendored_swagger_assets_are_embedded() {
        assert!(
            SWAGGER_UI_BUNDLE_JS.len() > 500_000,
            "vendored swagger-ui-bundle.js looks truncated: {} bytes",
            SWAGGER_UI_BUNDLE_JS.len()
        );
        assert!(
            SWAGGER_UI_CSS.len() > 50_000,
            "vendored swagger-ui.css looks truncated: {} bytes",
            SWAGGER_UI_CSS.len()
        );
        assert!(
            SWAGGER_INIT_JS.contains("SwaggerUIBundle"),
            "bootstrap must call SwaggerUIBundle"
        );
    }

    #[test]
    fn supplement_spec_is_non_empty() {
        #[allow(clippy::const_is_empty)]
        let non_empty = !SUPPLEMENT_SPEC.is_empty();
        assert!(non_empty, "SUPPLEMENT_SPEC must not be empty");
    }
}
