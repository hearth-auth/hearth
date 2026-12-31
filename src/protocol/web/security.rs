use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::http::{header::ORIGIN, HeaderMap, HeaderName, HeaderValue, Request, Response};
use tower::{Layer, Service};

#[derive(Clone, Debug)]
pub struct SecurityConfig {
    pub hsts_enabled: bool,
    pub hsts_on_forwarded_proto: bool,
    pub coop_coep_enabled: bool,
}

#[derive(Clone)]
pub struct SecurityHeadersLayer {
    config: Arc<SecurityConfig>,
    images: ImageOrigins,
}

impl SecurityHeadersLayer {
    #[must_use]
    pub fn new(config: SecurityConfig) -> Self {
        Self {
            config: Arc::new(config),
            images: ImageOrigins::default(),
        }
    }

    #[must_use]
    pub fn with_image(mut self, url: &str) -> Self {
        self.images.add(url);
        self
    }
}

#[derive(Clone, Debug, Default)]
struct ImageOrigins(Vec<String>);

impl ImageOrigins {
    fn add(&mut self, url: &str) {
        if let Some(origin) = remote_origin(url).filter(|o| !self.0.iter().any(|known| known == o))
        {
            self.0.push(origin.to_string());
        }
    }
}

fn remote_origin(url: &str) -> Option<&str> {
    let scheme = ["https://", "http://"]
        .iter()
        .find(|scheme| url.starts_with(**scheme))?;
    let host = url[scheme.len()..].split(['/', '?', '#']).next()?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']');
    (!host.is_empty() && host.bytes().all(plain)).then(|| &url[..scheme.len() + host.len()])
}

pub(crate) fn allow_image(resp: &mut axum::response::Response, url: Option<&str>) {
    if let Some(url) = url {
        resp.extensions_mut()
            .get_or_insert_default::<ImageOrigins>()
            .add(url);
    }
}

const OWN_IMAGES: &str = "img-src 'self' data:";

fn admit_images(headers: &mut axum::http::HeaderMap, images: &ImageOrigins) {
    if images.0.is_empty() {
        return;
    }
    let name = axum::http::header::CONTENT_SECURITY_POLICY;
    let widened = headers
        .get(&name)
        .and_then(|policy| policy.to_str().ok())
        .map(|policy| policy.replace(OWN_IMAGES, &format!("{OWN_IMAGES} {}", images.0.join(" "))));
    if let Some(value) = widened.and_then(|policy| HeaderValue::from_str(&policy).ok()) {
        headers.insert(name, value);
    }
}

impl<S> Layer<S> for SecurityHeadersLayer {
    type Service = SecurityHeadersService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SecurityHeadersService {
            inner,
            config: Arc::clone(&self.config),
            images: self.images.clone(),
        }
    }
}

#[derive(Clone)]
pub struct SecurityHeadersService<S> {
    inner: S,
    config: Arc<SecurityConfig>,
    images: ImageOrigins,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for SecurityHeadersService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    S::Future: Send + 'static,
    S::Error: 'static,
    ReqBody: 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let hsts_enabled = self.config.hsts_enabled
            || (self.config.hsts_on_forwarded_proto && forwarded_proto_is_https(req.headers()));
        let coop_coep_enabled = self.config.coop_coep_enabled;
        let mut images = self.images.clone();
        let fut = self.inner.call(req);
        Box::pin(async move {
            let mut resp = fut.await?;
            if let Some(ImageOrigins(of_the_page)) = resp.extensions_mut().remove() {
                for origin in &of_the_page {
                    images.add(origin);
                }
            }
            let headers = resp.headers_mut();
            insert(headers, "x-frame-options", "DENY");
            insert(headers, "x-content-type-options", "nosniff");
            let referrer = HeaderName::from_static("referrer-policy");
            if !headers.contains_key(&referrer) {
                headers.insert(
                    referrer,
                    HeaderValue::from_static("strict-origin-when-cross-origin"),
                );
            }
            let csp_name = HeaderName::from_static("content-security-policy");
            if !headers.contains_key(&csp_name) {
                headers.insert(csp_name, HeaderValue::from_static(STRICT_CSP));
            }
            admit_images(headers, &images);
            if hsts_enabled {
                insert(
                    headers,
                    "strict-transport-security",
                    "max-age=31536000; includeSubDomains; preload",
                );
            }
            if coop_coep_enabled {
                insert(headers, "cross-origin-opener-policy", "same-origin");
                let embedder = HeaderName::from_static("cross-origin-embedder-policy");
                let policy = if images.0.is_empty() {
                    "require-corp"
                } else {
                    "credentialless"
                };
                headers
                    .entry(embedder)
                    .or_insert(HeaderValue::from_static(policy));
                insert(
                    headers,
                    "permissions-policy",
                    "camera=(), microphone=(), geolocation=(), \
                     payment=(), usb=()",
                );
            }
            let is_html = headers
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.starts_with("text/html"));
            if is_html {
                insert(headers, "cache-control", "no-store");
            }
            Ok(resp)
        })
    }
}

pub(crate) fn forwarded_proto_is_https(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

fn insert(headers: &mut axum::http::HeaderMap, name: &'static str, value: &'static str) {
    headers.insert(
        HeaderName::from_static(name),
        HeaderValue::from_static(value),
    );
}

const STRICT_CSP: &str = "default-src 'self'; \
     script-src 'self'; \
     style-src 'self'; \
     font-src 'self'; \
     img-src 'self' data:; \
     connect-src 'self'; \
     object-src 'none'; \
     form-action 'self'; \
     frame-ancestors 'none'; \
     base-uri 'self'";

pub(crate) fn allow_captcha_origins(resp: &mut axum::response::Response, origins: &[&'static str]) {
    let plain = |o: &&str| {
        o.strip_prefix("https://").is_some_and(|host| {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
    };
    if origins.is_empty() || !origins.iter().all(plain) {
        return;
    }
    let sources = origins.join(" ");
    let csp = format!(
        "default-src 'self'; \
         script-src 'self' {sources}; \
         frame-src {sources}; \
         style-src 'self'; \
         font-src 'self'; \
         img-src 'self' data:; \
         connect-src 'self'; \
         object-src 'none'; \
         form-action 'self'; \
         frame-ancestors 'none'; \
         base-uri 'self'"
    );
    if let Ok(value) = HeaderValue::from_str(&csp) {
        resp.headers_mut()
            .insert(HeaderName::from_static("content-security-policy"), value);
    }
}

pub(super) fn sent_by_another_site(headers: &HeaderMap) -> bool {
    fetch_site(headers).is_some_and(|site| site != "same-origin" && site != "none")
}

pub(super) fn from_own_origin(headers: &HeaderMap, own: &str) -> bool {
    match headers.get(ORIGIN).map(HeaderValue::as_bytes) {
        None => true,
        Some(b"null") => fetch_site(headers) == Some("same-origin"),
        Some(origin) => origin == own.as_bytes(),
    }
}

fn fetch_site(headers: &HeaderMap) -> Option<&str> {
    headers.get("sec-fetch-site")?.to_str().ok()
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::response::IntoResponse;
    use tower::ServiceExt;

    use super::*;

    async fn ok_handler(_req: Request<Body>) -> Result<axum::response::Response, Infallible> {
        Ok(StatusCode::OK.into_response())
    }

    #[tokio::test]
    async fn security_headers_present() {
        let layer = SecurityHeadersLayer::new(SecurityConfig {
            hsts_enabled: false,
            hsts_on_forwarded_proto: false,
            coop_coep_enabled: true,
        });
        let svc = layer.layer(tower::service_fn(ok_handler));
        let resp = svc
            .oneshot(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("service call");

        let headers = resp.headers();
        assert_eq!(headers["x-frame-options"], "DENY");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert!(headers.contains_key("content-security-policy"));
        assert!(!headers.contains_key("strict-transport-security"));
    }

    #[tokio::test]
    async fn form_action_is_self_only() {
        let layer = SecurityHeadersLayer::new(SecurityConfig {
            hsts_enabled: false,
            hsts_on_forwarded_proto: false,
            coop_coep_enabled: true,
        });
        let svc = layer.layer(tower::service_fn(ok_handler));
        let resp = svc
            .oneshot(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("service call");

        let csp = resp.headers()["content-security-policy"]
            .to_str()
            .expect("CSP header must be valid ASCII");
        assert!(
            csp.contains("form-action 'self';"),
            "production CSP must keep form-action 'self', got: {csp}"
        );
        assert!(
            !csp.contains("localhost"),
            "production CSP must not advertise localhost form-action origins, got: {csp}"
        );
    }

    #[tokio::test]
    async fn hsts_emitted_when_tls_enabled() {
        let layer = SecurityHeadersLayer::new(SecurityConfig {
            hsts_enabled: true,
            hsts_on_forwarded_proto: false,
            coop_coep_enabled: false,
        });
        let svc = layer.layer(tower::service_fn(ok_handler));
        let resp = svc
            .oneshot(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("service call");

        let hsts = resp.headers()["strict-transport-security"]
            .to_str()
            .expect("HSTS header must be valid ASCII");
        assert!(hsts.contains("max-age=31536000"), "HSTS missing max-age");
        assert!(
            hsts.contains("includeSubDomains"),
            "HSTS missing includeSubDomains"
        );
        assert!(hsts.contains("preload"), "HSTS missing preload directive");
    }

    async fn hsts_present(hsts_on_forwarded_proto: bool, forwarded_proto: Option<&str>) -> bool {
        let layer = SecurityHeadersLayer::new(SecurityConfig {
            hsts_enabled: false,
            hsts_on_forwarded_proto,
            coop_coep_enabled: false,
        });
        let svc = layer.layer(tower::service_fn(ok_handler));
        let mut builder = Request::builder().uri("/");
        if let Some(proto) = forwarded_proto {
            builder = builder.header("x-forwarded-proto", proto);
        }
        let resp = svc
            .oneshot(builder.body(Body::empty()).expect("build request"))
            .await
            .expect("service call");
        resp.headers().contains_key("strict-transport-security")
    }

    #[tokio::test]
    async fn hsts_emitted_behind_a_trusted_tls_terminating_proxy() {
        assert!(
            hsts_present(true, Some("https")).await,
            "a trusted proxy attesting https must produce HSTS"
        );
    }

    #[tokio::test]
    async fn hsts_reads_the_first_element_of_a_forwarded_proto_chain() {
        assert!(hsts_present(true, Some("https, http")).await);
        assert!(!hsts_present(true, Some("http, https")).await);
    }

    #[tokio::test]
    async fn hsts_not_emitted_when_the_trusted_proxy_reports_http() {
        assert!(!hsts_present(true, Some("http")).await);
        assert!(!hsts_present(true, None).await);
    }

    #[tokio::test]
    async fn forwarded_proto_cannot_force_hsts_when_no_proxy_is_trusted() {
        assert!(
            !hsts_present(false, Some("https")).await,
            "X-Forwarded-Proto must be ignored when no proxy is trusted"
        );
    }

    async fn html_handler(_req: Request<Body>) -> Result<axum::response::Response, Infallible> {
        Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html></html>",
        )
            .into_response())
    }

    async fn css_handler(_req: Request<Body>) -> Result<axum::response::Response, Infallible> {
        Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/css")],
            "body {}",
        )
            .into_response())
    }

    #[tokio::test]
    async fn cache_control_no_store_on_html_responses() {
        let layer = SecurityHeadersLayer::new(SecurityConfig {
            hsts_enabled: false,
            hsts_on_forwarded_proto: false,
            coop_coep_enabled: false,
        });
        let svc = layer.layer(tower::service_fn(html_handler));
        let resp = svc
            .oneshot(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("service call");
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "HTML responses must carry Cache-Control: no-store"
        );
    }

    #[tokio::test]
    async fn cache_control_no_store_absent_for_non_html() {
        let layer = SecurityHeadersLayer::new(SecurityConfig {
            hsts_enabled: false,
            hsts_on_forwarded_proto: false,
            coop_coep_enabled: false,
        });
        let svc = layer.layer(tower::service_fn(css_handler));
        let resp = svc
            .oneshot(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("service call");
        assert!(
            resp.headers().get("cache-control").is_none(),
            "non-HTML responses must not get Cache-Control: no-store"
        );
    }

    #[tokio::test]
    async fn a_handler_referrer_policy_is_kept() {
        async fn no_referrer(_req: Request<Body>) -> Result<axum::response::Response, Infallible> {
            Ok(([("referrer-policy", "no-referrer")], StatusCode::OK).into_response())
        }
        let layer = SecurityHeadersLayer::new(SecurityConfig {
            hsts_enabled: false,
            hsts_on_forwarded_proto: false,
            coop_coep_enabled: false,
        });
        let resp = layer
            .layer(tower::service_fn(no_referrer))
            .oneshot(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("service call");
        assert_eq!(resp.headers()["referrer-policy"], "no-referrer");

        let default = layer
            .layer(tower::service_fn(ok_handler))
            .oneshot(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("service call");
        assert_eq!(
            default.headers()["referrer-policy"],
            "strict-origin-when-cross-origin",
            "every other page keeps the default"
        );
    }

    #[test]
    fn captcha_origins_are_added_as_script_and_frame_sources() {
        let mut resp = StatusCode::OK.into_response();
        allow_captcha_origins(&mut resp, &["https://challenges.cloudflare.com"]);
        let csp = resp.headers()["content-security-policy"]
            .to_str()
            .expect("ascii CSP");
        assert!(csp.contains("script-src 'self' https://challenges.cloudflare.com;"));
        assert!(csp.contains("frame-src https://challenges.cloudflare.com;"));
        assert!(csp.contains("form-action 'self';"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }

    #[test]
    fn captcha_origins_that_are_not_plain_https_origins_change_nothing() {
        for origins in [
            &[][..],
            &["http://challenges.cloudflare.com"][..],
            &["https://evil.example; script-src *"][..],
            &["https://"][..],
        ] {
            let mut resp = StatusCode::OK.into_response();
            allow_captcha_origins(&mut resp, origins);
            assert!(
                !resp.headers().contains_key("content-security-policy"),
                "{origins:?} must not set a policy"
            );
        }
    }
}
