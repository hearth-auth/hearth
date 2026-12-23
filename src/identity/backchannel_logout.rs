use std::sync::Arc;
use std::time::Duration;

use crate::identity::oidc::BackchannelTarget;

const BCL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const BCL_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub type BackchannelDelivery = dyn Fn(&str, &str) -> Result<(), String> + Send + Sync;

#[derive(Clone)]
pub struct BackchannelLogoutDispatcher {
    deliver: Arc<BackchannelDelivery>,
}

impl std::fmt::Debug for BackchannelLogoutDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackchannelLogoutDispatcher")
            .finish_non_exhaustive()
    }
}

impl Default for BackchannelLogoutDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl BackchannelLogoutDispatcher {
    #[must_use]
    pub fn new() -> Self {
        Self::with_delivery(Arc::new(deliver_backchannel_logout))
    }

    #[must_use]
    pub fn with_delivery(deliver: Arc<BackchannelDelivery>) -> Self {
        Self { deliver }
    }

    pub fn send(&self, targets: Vec<BackchannelTarget>) {
        if targets.is_empty() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!("backchannel logout not sent: no async runtime");
            return;
        };
        for target in targets {
            let deliver = Arc::clone(&self.deliver);
            runtime.spawn(async move {
                let uri = target.uri.clone();
                let outcome =
                    tokio::task::spawn_blocking(move || deliver(&target.uri, &target.logout_token))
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
    }
}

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
