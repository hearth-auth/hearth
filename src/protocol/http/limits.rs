use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_stream::StreamExt as _;

use super::conn_guard::{LastAnswer, PerIpLimiter};
use crate::storage::WriteTrace;

const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

const DEFAULT_MAX_CONNECTIONS: u32 = 1024;

const DEFAULT_QUEUE_DEPTH: u32 = 4096;

const DEFAULT_HEADER_READ_TIMEOUT_SECS: u64 = 10;

const DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;

const DEFAULT_MAX_CONNECTIONS_PER_IP: u32 = 64;

const DEFAULT_HTTP2_KEEPALIVE_INTERVAL_SECS: u64 = 30;

const DEFAULT_MAX_RESTORE_UPLOAD_BYTES: usize = 1024 * 1024 * 1024;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(75);

const LARGE_ANSWER_BYTES: u64 = 1024 * 1024;

const TIMEOUT_EXEMPT_PREFIXES: &[&str] = &["/admin/backup"];

const OPERATOR_PREFIXES: [&str; 2] = ["/admin/backup", "/admin/cluster"];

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
    pub max_restore_upload_bytes: usize,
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
            max_restore_upload_bytes: DEFAULT_MAX_RESTORE_UPLOAD_BYTES,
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

pub(super) fn restore_upload_limit() -> usize {
    INSTALLED
        .get()
        .map_or(DEFAULT_MAX_RESTORE_UPLOAD_BYTES, |installed| {
            installed.limits.max_restore_upload_bytes
        })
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

pub const MAX_WRITE_REQUESTS: usize = 256;

const MAX_WAITING_WRITE_REQUESTS: usize = 1024;

static RUNNING_WRITES: Semaphore = Semaphore::const_new(MAX_WRITE_REQUESTS);
static ADMITTED_WRITES: Semaphore =
    Semaphore::const_new(MAX_WRITE_REQUESTS + MAX_WAITING_WRITE_REQUESTS);

pub(super) async fn limit_write_requests(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let handled_inline = path.starts_with("/admin/") || path.starts_with("/ui/");
    if !handled_inline || req.method().is_safe() {
        return next.run(req).await;
    }
    let for_the_operator = OPERATOR_PREFIXES.iter().any(|own| path.starts_with(own));
    let (parts, mut body) = req.into_parts();
    if !for_the_operator {
        body = match arrived(body).await {
            Ok(body) => body,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
    }
    let req = Request::from_parts(parts, body);
    let Ok(_admitted) = ADMITTED_WRITES.try_acquire() else {
        return too_many_writes_response();
    };
    let _running = RUNNING_WRITES.acquire().await;
    next.run(req).await
}

async fn arrived(body: Body) -> Result<Body, axum::Error> {
    let mut rest = body.into_data_stream();
    let (mut first, mut length) = (Vec::new(), 0);
    let deadline = tokio::time::Instant::now() + request_timeout();
    while length <= super::BODY_LIMIT_DEFAULT {
        let Ok(Some(part)) = tokio::time::timeout_at(deadline, rest.next()).await else {
            break;
        };
        let part = part?;
        length += part.len();
        first.push(Ok(part));
    }
    Ok(Body::from_stream(tokio_stream::iter(first).chain(rest)))
}

fn too_many_writes_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [
            (axum::http::header::CONTENT_TYPE, "application/json"),
            (axum::http::header::RETRY_AFTER, "1"),
        ],
        r#"{"error":"temporarily_unavailable","error_description":"too many write requests at once"}"#,
    )
        .into_response()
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

    fn write_request(body: Body) -> Request {
        Request::post("/ui/login").body(body).expect("request")
    }

    #[tokio::test]
    async fn a_body_that_arrives_slowly_holds_no_place() {
        use tower::ServiceExt as _;

        let echo = axum::routing::post(|body: String| async { body });
        let limit = axum::extract::DefaultBodyLimit::max(super::super::BODY_LIMIT_DEFAULT);
        let echo = Router::new().route("/ui/login", echo).layer(limit);
        let app = echo.layer(axum::middleware::from_fn(limit_write_requests));
        let never = Body::from_stream(tokio_stream::pending::<Result<Vec<u8>, std::io::Error>>());
        let mut slow = Box::pin(app.clone().oneshot(write_request(never)));
        let soon = Duration::from_millis(50);
        assert!(matches!(
            tokio::time::timeout(soon, slow.as_mut()).await,
            Err(tokio::time::error::Elapsed { .. })
        ));
        assert_eq!(RUNNING_WRITES.available_permits(), MAX_WRITE_REQUESTS);

        let answer = app
            .clone()
            .oneshot(write_request("hello".into()))
            .await
            .expect("answer");
        let body = axum::body::to_bytes(answer.into_body(), 5)
            .await
            .expect("body");
        assert_eq!(&body[..], b"hello");

        let large = vec![b'x'; super::super::BODY_LIMIT_DEFAULT + 9];
        let answer = app
            .clone()
            .oneshot(write_request(large.clone().into()))
            .await;
        assert_eq!(
            answer.expect("answer").status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let whole = arrived(large.clone().into()).await.expect("body");
        let whole = axum::body::to_bytes(whole, usize::MAX).await.expect("body");
        assert_eq!(whole.len(), large.len());

        let all = u32::try_from(MAX_WRITE_REQUESTS + MAX_WAITING_WRITE_REQUESTS).expect("fits");
        let _full = ADMITTED_WRITES.try_acquire_many(all).expect("nobody waits");
        let refused = app
            .oneshot(write_request("hello".into()))
            .await
            .expect("answer");
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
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
