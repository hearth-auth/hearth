use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::conn_guard::{LastAnswer, PerIpLimiter};
use crate::storage::WriteTrace;

const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

const DEFAULT_MAX_CONNECTIONS: u32 = 1024;

const DEFAULT_QUEUE_DEPTH: u32 = 4096;

const DEFAULT_HEADER_READ_TIMEOUT_SECS: u64 = 10;

const DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;

const DEFAULT_MAX_CONNECTIONS_PER_IP: u32 = 64;

const DEFAULT_HTTP2_KEEPALIVE_INTERVAL_SECS: u64 = 30;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(75);

const LARGE_ANSWER_BYTES: u64 = 1024 * 1024;

const TIMEOUT_EXEMPT_PREFIXES: &[&str] = &["/admin/backup"];

#[derive(Debug, Clone)]
pub struct ServerLimits {
    pub request_timeout: Duration,
    pub max_connections: u32,
    pub queue_depth: u32,
    pub http2_max_concurrent_streams: u32,
    pub http2_max_pending_reset_streams: usize,
    pub header_read_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    pub max_connections_per_ip: u32,
    pub per_ip_exempt: crate::core::TrustedProxies,
    pub http2_keepalive_interval: Option<Duration>,
    pub idle_timeout: Duration,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            queue_depth: DEFAULT_QUEUE_DEPTH,
            http2_max_concurrent_streams: super::HTTP2_MAX_CONCURRENT_STREAMS,
            http2_max_pending_reset_streams: super::HTTP2_MAX_PENDING_RESET_STREAMS,
            header_read_timeout: Duration::from_secs(DEFAULT_HEADER_READ_TIMEOUT_SECS),
            tls_handshake_timeout: Duration::from_secs(DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS),
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            per_ip_exempt: crate::core::TrustedProxies::default(),
            http2_keepalive_interval: Some(Duration::from_secs(
                DEFAULT_HTTP2_KEEPALIVE_INTERVAL_SECS,
            )),
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

struct Installed {
    limits: ServerLimits,
    gate: Arc<ConnectionGate>,
    per_ip: Arc<PerIpLimiter>,
}

impl Installed {
    fn new(limits: ServerLimits) -> Self {
        let gate = Arc::new(ConnectionGate::new(
            limits.max_connections,
            limits.queue_depth,
        ));
        let per_ip = PerIpLimiter::new(limits.max_connections_per_ip, limits.per_ip_exempt.clone());
        Self {
            limits,
            gate,
            per_ip,
        }
    }
}

static INSTALLED: OnceLock<Installed> = OnceLock::new();

pub fn init_server_limits(limits: ServerLimits) -> bool {
    INSTALLED.set(Installed::new(limits)).is_ok()
}

fn installed() -> &'static Installed {
    INSTALLED.get_or_init(|| Installed::new(ServerLimits::default()))
}

pub(crate) fn server_limits() -> ServerLimits {
    installed().limits.clone()
}

pub(super) fn request_timeout() -> Duration {
    installed().limits.request_timeout
}

pub(crate) fn connection_gate() -> Arc<ConnectionGate> {
    Arc::clone(&installed().gate)
}

pub(crate) fn per_ip_limiter() -> Arc<PerIpLimiter> {
    Arc::clone(&installed().per_ip)
}

pub(crate) struct ConnectionGate {
    permits: Arc<Semaphore>,
    waiting: AtomicUsize,
    queue_depth: usize,
}

impl ConnectionGate {
    pub(crate) fn new(max_connections: u32, queue_depth: u32) -> Self {
        let max = usize::try_from(max_connections)
            .unwrap_or(usize::MAX)
            .max(1);
        Self {
            permits: Arc::new(Semaphore::new(max)),
            waiting: AtomicUsize::new(0),
            queue_depth: usize::try_from(queue_depth).unwrap_or(usize::MAX),
        }
    }

    pub(crate) async fn admit(&self) -> Option<OwnedSemaphorePermit> {
        if let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() {
            return Some(permit);
        }

        if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.queue_depth {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        let acquired = Arc::clone(&self.permits).acquire_owned().await;
        self.waiting.fetch_sub(1, Ordering::AcqRel);
        acquired.ok()
    }
}

pub(crate) fn apply_request_timeout(app: Router) -> Router {
    let timeout = request_timeout();
    app.layer(axum::middleware::from_fn(
        move |req: Request, next: Next| async move {
            let path = req.uri().path().to_owned();
            let answer = req.extensions().get::<Arc<LastAnswer>>().cloned();
            if let Some(answer) = &answer {
                answer.begin(req.extensions().get().cloned());
            }
            let exempt = TIMEOUT_EXEMPT_PREFIXES
                .iter()
                .any(|prefix| path.starts_with(prefix));
            let run = WriteTrace::over_request(next.run(req));
            let response = if exempt {
                run.await
            } else if let Ok(response) = tokio::time::timeout(timeout, run).await {
                response
            } else {
                tracing::warn!(
                    path = %path,
                    timeout_secs = timeout.as_secs(),
                    "request exceeded operational.request_timeout_secs"
                );
                timeout_response()
            };
            if let Some(answer) = answer.filter(|_| response.status().is_success()) {
                let size = axum::body::HttpBody::size_hint(response.body());
                if size.upper().is_none_or(|bytes| bytes > LARGE_ANSWER_BYTES) {
                    answer.allow_slow_reader();
                }
            }
            response
        },
    ))
}

pub(super) fn timeout_response() -> Response {
    (
        StatusCode::GATEWAY_TIMEOUT,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        r#"{"error":"server_error","error_description":"request timed out"}"#,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_reproduce_the_pre_fix_compiled_in_caps() {
        let limits = ServerLimits::default();
        assert_eq!(limits.http2_max_concurrent_streams, 100);
        assert_eq!(limits.http2_max_pending_reset_streams, 10);
        assert_eq!(limits.request_timeout, Duration::from_secs(30));
    }

    #[tokio::test]
    async fn the_gate_refuses_once_the_backlog_is_full() {
        let gate = ConnectionGate::new(1, 0);
        let held = gate.admit().await.expect("first connection is admitted");
        assert!(
            gate.admit().await.is_none(),
            "a connection past max_connections + queue_depth must be refused"
        );
        drop(held);
        assert!(
            gate.admit().await.is_some(),
            "releasing a permit must readmit"
        );
    }

    #[tokio::test]
    async fn the_calls_of_one_request_know_that_it_wrote_and_the_next_request_does_not() {
        use tower::ServiceExt;

        async fn call(wrote_before: fn() -> bool) -> bool {
            let trace = WriteTrace::of_request();
            tokio::task::spawn_blocking(move || trace.during(wrote_before))
                .await
                .expect("join")
        }
        async fn two_calls() -> String {
            let first = call(|| {
                let before = WriteTrace::has_written();
                WriteTrace::note_write();
                before
            })
            .await;
            format!("{first} {}", call(WriteTrace::has_written).await)
        }
        let exempt = TIMEOUT_EXEMPT_PREFIXES[0];
        let get = axum::routing::get(two_calls);
        let app = Router::new().route("/two", get.clone()).route(exempt, get);
        let app = apply_request_timeout(app);
        for path in ["/two", "/two", exempt] {
            let request = Request::get(path).body(axum::body::Body::empty());
            let answer = app.clone().oneshot(request.expect("request")).await;
            let body = answer.expect("answer").into_body();
            let body = axum::body::to_bytes(body, 64).await.expect("body");
            assert_eq!(&body[..], b"false true", "{path}");
        }
    }
}
