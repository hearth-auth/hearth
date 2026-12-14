use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::abuse::challenge::CaptchaProvider;

const TURNSTILE_VERIFY_URL: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

#[derive(Debug, Clone)]
pub struct TurnstileConfig {
    pub site_key: String,
    pub secret_key: String,
    pub verify_url: String,
}

const TURNSTILE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

const TURNSTILE_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn turnstile_agent_config() -> ureq::config::Config {
    ureq::config::Config::builder()
        .timeout_connect(Some(TURNSTILE_CONNECT_TIMEOUT))
        .timeout_global(Some(TURNSTILE_REQUEST_TIMEOUT))
        .max_redirects(crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS)
        .build()
}

impl TurnstileConfig {
    #[must_use]
    pub fn new(site_key: String, secret_key: String) -> Self {
        Self {
            site_key,
            secret_key,
            verify_url: TURNSTILE_VERIFY_URL.to_string(),
        }
    }
}

#[derive(Serialize)]
struct TurnstileVerifyRequest<'a> {
    remoteip: String,
    response: &'a str,
    secret: &'a str,
}

#[derive(Deserialize)]
struct TurnstileVerifyResponse {
    success: bool,
    #[serde(default, rename = "error-codes")]
    #[allow(dead_code)]
    error_codes: Vec<String>,
}

pub struct TurnstileCaptchaProvider {
    secret_key: String,
    verify_url: String,
    widget_html: String,
}

impl std::fmt::Debug for TurnstileCaptchaProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnstileCaptchaProvider")
            .field("verify_url", &self.verify_url)
            .field("widget_html_len", &self.widget_html.len())
            .finish_non_exhaustive()
    }
}

impl TurnstileCaptchaProvider {
    #[must_use]
    pub fn new(config: TurnstileConfig) -> Self {
        let widget_html = build_widget_html(&config.site_key);
        Self {
            secret_key: config.secret_key,
            verify_url: config.verify_url,
            widget_html,
        }
    }
}

impl CaptchaProvider for TurnstileCaptchaProvider {
    fn widget_html(&self) -> &str {
        &self.widget_html
    }

    fn csp_origins(&self) -> &[&'static str] {
        &["https://challenges.cloudflare.com"]
    }

    fn verify(&self, token: &str, ip: IpAddr) -> bool {
        if token.is_empty() {
            warn!("turnstile: empty token submitted — failing closed");
            return false;
        }

        let body = TurnstileVerifyRequest {
            remoteip: ip.to_string(),
            response: token,
            secret: &self.secret_key,
        };

        let agent = ureq::Agent::new_with_config(turnstile_agent_config());
        let result = agent
            .post(&self.verify_url)
            .header("Content-Type", "application/json")
            .send_json(&body);

        match result {
            Err(e) => {
                warn!(
                    error = %e,
                    "turnstile: siteverify request failed — failing open"
                );
                true
            }
            Ok(mut resp) => match resp.body_mut().read_json::<TurnstileVerifyResponse>() {
                Ok(data) => {
                    if !data.success && !data.error_codes.is_empty() {
                        warn!(
                            error_codes = ?data.error_codes,
                            "turnstile: verification failed"
                        );
                    }
                    data.success
                }
                Err(e) => {
                    warn!(
                        error = %e,
                        "turnstile: failed to parse siteverify response — failing open"
                    );
                    true
                }
            },
        }
    }
}

fn html_attr_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn build_widget_html(site_key: &str) -> String {
    let safe_key = html_attr_escape(site_key);
    format!(
        r#"<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<div class="cf-turnstile mt-2" data-sitekey="{safe_key}" data-response-field-name="captcha_token" data-theme="dark"></div>"#,
    )
}

#[cfg(test)]
mod egress_bound_tests {
    use super::*;

    #[test]
    fn turnstile_agent_config_bounds_both_timeouts() {
        let timeouts = turnstile_agent_config().timeouts();
        assert_eq!(
            timeouts.connect,
            Some(TURNSTILE_CONNECT_TIMEOUT),
            "siteverify must bound connect time"
        );
        assert_eq!(
            timeouts.global,
            Some(TURNSTILE_REQUEST_TIMEOUT),
            "siteverify must bound total request time"
        );
        assert!(
            TURNSTILE_REQUEST_TIMEOUT < std::time::Duration::from_secs(10),
            "this sits on the login path, so its budget must be tighter than \
             the provider-egress default"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::abuse::challenge::NoopCaptchaProvider;

    fn ip(b: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, b))
    }

    fn unreachable_config() -> TurnstileConfig {
        TurnstileConfig {
            site_key: "0xSITEKEY".to_string(),
            secret_key: "0xSECRET".to_string(),
            verify_url: "http://127.0.0.1:1/siteverify".to_string(),
        }
    }

    #[test]
    fn noop_widget_empty() {
        assert_eq!(NoopCaptchaProvider.widget_html(), "");
    }

    #[test]
    fn noop_verify_always_true() {
        assert!(NoopCaptchaProvider.verify("", ip(1)));
        assert!(NoopCaptchaProvider.verify("token", ip(1)));
    }

    #[test]
    fn widget_contains_site_key() {
        let p = TurnstileCaptchaProvider::new(unreachable_config());
        assert!(p.widget_html().contains("0xSITEKEY"));
    }

    #[test]
    fn widget_does_not_contain_secret_key() {
        let p = TurnstileCaptchaProvider::new(unreachable_config());
        assert!(!p.widget_html().contains("0xSECRET"));
    }

    #[test]
    fn widget_contains_turnstile_cdn() {
        let p = TurnstileCaptchaProvider::new(unreachable_config());
        assert!(p
            .widget_html()
            .contains("challenges.cloudflare.com/turnstile"));
    }

    #[test]
    fn widget_contains_response_field_name() {
        let p = TurnstileCaptchaProvider::new(unreachable_config());
        assert!(p.widget_html().contains("captcha_token"));
    }

    #[test]
    fn verify_empty_token_fails_closed() {
        let p = TurnstileCaptchaProvider::new(unreachable_config());
        assert!(
            !p.verify("", ip(1)),
            "empty token must be rejected (fail-closed)"
        );
    }

    #[test]
    fn verify_transport_error_fails_open() {
        let p = TurnstileCaptchaProvider::new(unreachable_config());
        assert!(
            p.verify("valid-looking-token", ip(1)),
            "transport failure must fail-open"
        );
    }

    #[test]
    fn debug_does_not_expose_secret_key() {
        let p = TurnstileCaptchaProvider::new(unreachable_config());
        let debug_str = format!("{p:?}");
        assert!(
            !debug_str.contains("0xSECRET"),
            "Debug impl must not expose the secret key"
        );
    }
}
