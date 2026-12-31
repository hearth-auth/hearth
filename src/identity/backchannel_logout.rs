use std::sync::{Arc, LazyLock};
use std::time::Duration;

use tokio::sync::Semaphore;

use crate::identity::oidc::BackchannelTarget;
use crate::webhook::{outbound, OutboundPolicy};

const BCL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const BCL_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_CONCURRENT_NOTICES: usize = 64;

static NOTICE_PERMITS: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(MAX_CONCURRENT_NOTICES));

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
                let _permit = NOTICE_PERMITS.acquire().await;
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
    let policy = OutboundPolicy::public_only();
    policy
        .check_url(uri)
        .map_err(|e| format!("SSRF guard blocked back-channel logout: {e}"))?;
    let agent = policy.agent(outbound::config(BCL_CONNECT_TIMEOUT, BCL_REQUEST_TIMEOUT));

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
    use super::{deliver_backchannel_logout, BackchannelLogoutDispatcher, MAX_CONCURRENT_NOTICES};
    use crate::identity::oidc::BackchannelTarget;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn a_burst_of_notices_never_holds_more_than_its_share_of_threads() {
        let (running, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (done, mut finished) = tokio::sync::mpsc::unbounded_channel();
        let dispatcher = BackchannelLogoutDispatcher::with_delivery(Arc::new({
            let (running, most) = (Arc::clone(&running), Arc::clone(&most));
            move |_, _| {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                running.fetch_sub(1, Ordering::SeqCst);
                done.send(()).map_err(|e| e.to_string())
            }
        }));
        let count = MAX_CONCURRENT_NOTICES * 3;
        dispatcher.send(
            (0..count)
                .map(|n| BackchannelTarget {
                    uri: format!("https://app{n}.example.com/logout"),
                    logout_token: "token".to_string(),
                })
                .collect(),
        );
        for _ in 0..count {
            finished.recv().await.expect("every notice is sent");
        }
        assert_eq!(most.load(Ordering::SeqCst), MAX_CONCURRENT_NOTICES);
    }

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
    fn a_network_named_for_login_providers_stays_closed_to_logout_notices() {
        crate::webhook::OutboundPolicy::new(&["10.0.0.0/8".to_string()], None)
            .expect("a private network")
            .install();
        let err = deliver_backchannel_logout("https://10.0.0.1/logout", "tok")
            .expect_err("a private address must be refused");
        assert!(err.contains("SSRF guard"), "{err}");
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
