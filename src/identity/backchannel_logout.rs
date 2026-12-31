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

const WAITS_BEFORE_ANOTHER_TRY: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(10),
    Duration::from_secs(30),
];

pub type BackchannelDelivery = dyn Fn(&str, &str) -> Result<(), NoticeError> + Send + Sync;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoticeError {
    Refused { reason: String },
    Unreached { reason: String },
}

impl std::fmt::Display for NoticeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { reason } | Self::Unreached { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for NoticeError {}

impl From<ureq::Error> for NoticeError {
    fn from(e: ureq::Error) -> Self {
        let reason = format!("HTTP error: {e}");
        match e {
            ureq::Error::StatusCode(408 | 429 | 500..) => Self::Unreached { reason },
            ureq::Error::StatusCode(_) => Self::Refused { reason },
            _ => Self::Unreached { reason },
        }
    }
}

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
            runtime.spawn(deliver_with_retries(deliver, target));
        }
    }
}

async fn deliver_with_retries(deliver: Arc<BackchannelDelivery>, target: BackchannelTarget) {
    let uri = target.uri.clone();
    let target = Arc::new(target);
    let mut waits = WAITS_BEFORE_ANOTHER_TRY.iter();
    loop {
        let permit = NOTICE_PERMITS.acquire().await;
        let (deliver, target) = (Arc::clone(&deliver), Arc::clone(&target));
        let outcome =
            tokio::task::spawn_blocking(move || deliver(&target.uri, &target.logout_token)).await;
        drop(permit);
        match outcome {
            Ok(Ok(())) => return,
            Ok(Err(e @ NoticeError::Unreached { .. })) => {
                let Some(wait) = waits.next() else {
                    tracing::warn!(uri = %uri, error = %e, "backchannel logout delivery failed");
                    return;
                };
                tracing::debug!(uri = %uri, error = %e, "backchannel logout is sent again");
                tokio::time::sleep(*wait).await;
            }
            Ok(Err(e)) => {
                tracing::warn!(uri = %uri, error = %e, "backchannel logout delivery failed");
                return;
            }
            Err(e) => {
                tracing::warn!(uri = %uri, error = %e, "backchannel logout spawn_blocking panicked");
                return;
            }
        }
    }
}

fn deliver_backchannel_logout(uri: &str, logout_token: &str) -> Result<(), NoticeError> {
    let policy = OutboundPolicy::public_only();
    policy.check_url(uri).map_err(|e| NoticeError::Refused {
        reason: format!("SSRF guard blocked back-channel logout: {e}"),
    })?;
    let agent = policy.agent(outbound::config(BCL_CONNECT_TIMEOUT, BCL_REQUEST_TIMEOUT));

    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("logout_token", logout_token)
        .finish();
    agent
        .post(uri)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(body.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        deliver_backchannel_logout, BackchannelLogoutDispatcher, NoticeError,
        MAX_CONCURRENT_NOTICES, WAITS_BEFORE_ANOTHER_TRY,
    };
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
                done.send(()).expect("the test listens");
                Ok(())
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

    async fn tries_until_quiet(answers: Vec<Result<(), NoticeError>>) -> usize {
        let (heard, mut tries) = tokio::sync::mpsc::unbounded_channel();
        let answers = std::sync::Mutex::new(answers.into_iter());
        BackchannelLogoutDispatcher::with_delivery(Arc::new(move |_, _| {
            heard.send(()).expect("the test listens");
            let next = answers.lock().expect("answers").next();
            next.expect("no try after the last answer")
        }))
        .send(vec![BackchannelTarget {
            uri: "https://app.example.com/logout".to_string(),
            logout_token: "token".to_string(),
        }]);
        let mut seen = 0;
        while let Ok(Some(())) = tokio::time::timeout(Duration::from_secs(120), tries.recv()).await
        {
            seen += 1;
        }
        seen
    }

    fn unreached() -> Result<(), NoticeError> {
        Err(ureq::Error::StatusCode(503).into())
    }

    #[tokio::test(start_paused = true)]
    async fn a_notice_that_did_not_arrive_is_sent_again() {
        assert_eq!(tries_until_quiet(vec![unreached(), Ok(())]).await, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_notice_that_never_arrives_is_given_up() {
        let most = WAITS_BEFORE_ANOTHER_TRY.len() + 1;
        assert_eq!(tries_until_quiet(vec![unreached(); most]).await, most);
    }

    #[tokio::test(start_paused = true)]
    async fn a_notice_that_the_app_refuses_is_not_sent_again() {
        let refused = Err(ureq::Error::StatusCode(400).into());
        assert_eq!(tries_until_quiet(vec![refused]).await, 1);
    }

    #[test]
    fn every_try_ends_while_the_logout_token_is_valid() {
        let waits: Duration = WAITS_BEFORE_ANOTHER_TRY.iter().sum();
        let tries = u32::try_from(WAITS_BEFORE_ANOTHER_TRY.len() + 1).expect("few tries");
        let all = waits + super::BCL_REQUEST_TIMEOUT * tries;
        let valid =
            u64::try_from(crate::identity::tokens::LOGOUT_TOKEN_TTL_SECS).expect("positive");
        assert!(all < Duration::from_secs(valid));
    }

    #[test]
    fn backchannel_delivery_refuses_the_metadata_address() {
        let err = deliver_backchannel_logout("https://169.254.169.254/logout", "tok")
            .expect_err("IMDS destination must be refused");
        assert!(
            err.to_string().contains("SSRF guard"),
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
                err.to_string().contains("SSRF guard"),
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
        assert!(err.to_string().contains("SSRF guard"), "{err}");
    }

    #[test]
    fn backchannel_delivery_refuses_non_https() {
        let err = deliver_backchannel_logout("http://example.com/logout", "tok")
            .expect_err("http:// must be refused");
        assert!(
            err.to_string().contains("SSRF guard"),
            "expected the SSRF guard to refuse it, got: {err}"
        );
    }
}
