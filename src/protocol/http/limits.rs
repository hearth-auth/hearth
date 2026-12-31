use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_stream::StreamExt as _;

use super::conn_guard::{LastAnswer, PerIpLimiter};
use super::AppState;
use crate::core::{LockUnpoisoned, REPEAT_MARK_KEY_PREFIX};
use crate::protocol::client_info::{extract_client_ip, rate_limit_key, FALLBACK_PEER};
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

const ADDRESS_WRITE_BUDGET: usize = 16 * 1024 * 1024;

static WRITE_BYTES: LazyLock<WriteByteBudget> =
    LazyLock::new(|| WriteByteBudget::new(ADDRESS_WRITE_BUDGET));

struct WriteByteBudget {
    max: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl WriteByteBudget {
    fn new(max: usize) -> Self {
        Self {
            max,
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn guard(&self, client: IpAddr) -> WriteByteGuard<'_> {
        WriteByteGuard {
            budget: self,
            bucket: rate_limit_key(client),
            charged: 0,
        }
    }

    #[cfg(test)]
    fn held(&self, client: IpAddr) -> usize {
        self.counts
            .lock_unpoisoned()
            .get(&rate_limit_key(client))
            .copied()
            .unwrap_or(0)
    }
}

struct WriteByteGuard<'a> {
    budget: &'a WriteByteBudget,
    bucket: IpAddr,
    charged: usize,
}

impl WriteByteGuard<'_> {
    fn charge(&mut self, bytes: usize) -> bool {
        let mut counts = self.budget.counts.lock_unpoisoned();
        let count = counts.entry(self.bucket).or_insert(0);
        if *count > 0 && count.saturating_add(bytes) > self.budget.max {
            return false;
        }
        *count += bytes;
        self.charged += bytes;
        true
    }
}

impl Drop for WriteByteGuard<'_> {
    fn drop(&mut self) {
        let mut counts = self.budget.counts.lock_unpoisoned();
        if let Some(count) = counts.get_mut(&self.bucket) {
            *count = count.saturating_sub(self.charged);
            if *count == 0 {
                counts.remove(&self.bucket);
            }
        }
    }
}

pub(super) async fn limit_write_requests(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let handled_inline = path.starts_with("/admin/") || path.starts_with("/ui/");
    if !handled_inline || req.method().is_safe() {
        return next.run(req).await;
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(FALLBACK_PEER, |ci| ci.0);
    let client = extract_client_ip(req.headers(), peer, &state.trusted_proxies)
        .parse::<IpAddr>()
        .unwrap_or_else(|_| peer.ip());
    let mut charged = WRITE_BYTES.guard(client);
    let for_the_operator = OPERATOR_PREFIXES.iter().any(|own| path.starts_with(own));
    let (parts, mut body) = req.into_parts();
    if !for_the_operator {
        let deadline = tokio::time::Instant::now() + request_timeout();
        let mut rest = body.into_data_stream();
        let mut buffered = Vec::<u8>::new();
        loop {
            if buffered.len() > super::BODY_LIMIT_DEFAULT {
                break;
            }
            match tokio::time::timeout_at(deadline, rest.next()).await {
                Ok(Some(Ok(part))) => {
                    if !charged.charge(part.len()) {
                        return too_many_writes_response();
                    }
                    buffered.extend_from_slice(&part);
                }
                Ok(Some(Err(_))) => return StatusCode::BAD_REQUEST.into_response(),
                _ => break,
            }
        }
        let prefix = axum::body::Bytes::from(buffered);
        body = Body::from_stream(
            tokio_stream::iter(std::iter::once(Ok::<_, axum::Error>(prefix))).chain(rest),
        );
    }
    let req = Request::from_parts(parts, body);
    let Ok(_admitted) = ADMITTED_WRITES.try_acquire() else {
        return too_many_writes_response();
    };
    let _running = RUNNING_WRITES.acquire().await;
    let response = next.run(req).await;
    drop(charged);
    response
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

const IDEMPOTENCY_KEY: &str = "idempotency-key";
const IDEMPOTENCY_KEY_MAX: usize = 255;
const NOT_ONCE_ONLY: [&str; 3] = [
    "/admin/backup/restore",
    "/admin/cluster/",
    "/admin/users/import",
];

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
            let repeat_mark = match repeat_mark_of(&req) {
                Ok(mark) => mark,
                Err(refused) => return refused,
            };
            let run = WriteTrace::over_repeatable_request(repeat_mark, next.run(req));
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

fn repeat_mark_of(req: &Request) -> Result<Option<Vec<u8>>, Response> {
    let path = req.uri().path();
    let takes_a_key = (path.starts_with("/admin/") || path.contains("/scim/v2/"))
        && matches!(*req.method(), Method::POST | Method::PATCH);
    let mut keys = req.headers().get_all(IDEMPOTENCY_KEY).iter();
    let Some(key) = keys.next().filter(|_| takes_a_key) else {
        return Ok(None);
    };
    let usable = key.to_str().is_ok_and(|key| {
        (1..=IDEMPOTENCY_KEY_MAX).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic())
    });
    let moves_users = path.starts_with("/admin/realms/") && path.ends_with("/move-users");
    if moves_users || NOT_ONCE_ONLY.iter().any(|route| path.starts_with(route)) {
        return Err((
            StatusCode::BAD_REQUEST,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            r#"{"error":"invalid_request","error_description":"This request does not take an Idempotency-Key: Hearth cannot promise that a repeat changes nothing"}"#,
        )
            .into_response());
    }
    if !usable || keys.next().is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            r#"{"error":"invalid_request","error_description":"Idempotency-Key must be one value of 1 to 255 visible ASCII characters"}"#,
        )
            .into_response());
    }
    let realm = req.headers().get("x-realm-id");
    let mut hash = Sha256::new();
    for part in [
        req.method().as_str().as_bytes(),
        path.as_bytes(),
        realm.map_or(&[][..], axum::http::HeaderValue::as_bytes),
        key.as_bytes(),
    ] {
        hash.update(part.len().to_be_bytes());
        hash.update(part);
    }
    Ok(Some(
        [REPEAT_MARK_KEY_PREFIX, hash.finalize().as_slice()].concat(),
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

    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, last))
    }

    #[test]
    fn an_address_over_its_budget_is_refused_and_other_addresses_are_free() {
        let budget = WriteByteBudget::new(1024);
        let mut a = budget.guard(v4(1));
        assert!(a.charge(1000), "under the cap is charged");
        assert!(
            !a.charge(100),
            "crossing the cap is refused, not clamped down to fit"
        );
        assert_eq!(budget.held(v4(1)), 1000);
        let mut b = budget.guard(v4(2));
        assert!(b.charge(1000), "a different address has its own budget");
        assert_eq!(budget.held(v4(2)), 1000);
    }

    #[test]
    fn the_budget_is_released_and_the_entry_removed_when_the_request_ends() {
        let budget = WriteByteBudget::new(1024);
        {
            let mut g = budget.guard(v4(1));
            assert!(g.charge(500));
            assert_eq!(budget.held(v4(1)), 500);
        }
        assert_eq!(budget.held(v4(1)), 0, "dropping the guard frees the bytes");
        assert!(
            budget.counts.lock_unpoisoned().is_empty(),
            "the map entry is removed at zero so the map cannot grow without bound"
        );
    }

    #[test]
    fn bytes_are_counted_by_their_true_size_so_one_byte_frames_do_not_escape() {
        let budget = WriteByteBudget::new(1024);
        let mut g = budget.guard(v4(1));
        for _ in 0..1024 {
            assert!(g.charge(1));
        }
        assert_eq!(
            budget.held(v4(1)),
            1024,
            "a thousand one-byte frames count as their bytes, not as nothing"
        );
        assert!(
            !g.charge(1),
            "and they fill the budget like any other bytes"
        );
    }

    #[test]
    fn a_request_with_an_empty_chunk_leaves_no_entry() {
        let budget = WriteByteBudget::new(1024);
        assert!(budget.guard(v4(1)).charge(0));
        assert!(budget.counts.lock_unpoisoned().is_empty());
    }

    #[test]
    fn neighbours_in_one_ipv6_64_share_a_budget() {
        let budget = WriteByteBudget::new(1024);
        let a: IpAddr = "2001:db8::1".parse().expect("addr");
        let b: IpAddr = "2001:db8::ffff:ffff".parse().expect("addr");
        let mut ga = budget.guard(a);
        assert!(ga.charge(1024));
        let mut gb = budget.guard(b);
        assert!(
            !gb.charge(1),
            "a neighbour in the same /64 shares the cap, so an attacker cannot split across addresses"
        );
    }

    #[test]
    fn only_a_changing_admin_request_with_one_usable_key_gets_a_mark() {
        let mark = |method: &str, path: &str, realm: &str, keys: &[&str]| {
            let mut req = Request::builder().method(method).uri(path);
            for key in keys {
                req = req.header("Idempotency-Key", *key);
            }
            let req = req.header("X-Realm-ID", realm).body(Body::empty());
            repeat_mark_of(&req.expect("request")).map_err(|refused| refused.status())
        };
        let first = mark("POST", "/admin/users", "a", &["k"]).expect("usable");
        assert!(first
            .as_ref()
            .is_some_and(|m| m.starts_with(REPEAT_MARK_KEY_PREFIX)));
        assert_eq!(mark("POST", "/admin/users", "a", &["k"]), Ok(first.clone()));
        for (method, path, realm, key) in [
            ("PATCH", "/admin/users", "a", "k"),
            ("POST", "/admin/groups", "a", "k"),
            ("POST", "/admin/users", "b", "k"),
            ("POST", "/admin/users", "a", "l"),
            ("POST", "/realms/acme/scim/v2/Users", "a", "k"),
        ] {
            let other = mark(method, path, realm, &[key]).expect("usable");
            assert!(other.is_some() && other != first, "{method} {path} {realm}");
        }
        for (method, path, keys) in [
            ("POST", "/admin/users", &[][..]),
            ("GET", "/admin/users", &["k"]),
            ("PUT", "/admin/users/1", &["k"]),
            ("DELETE", "/admin/users/1", &["k"]),
            ("POST", "/oauth/token", &["k"]),
        ] {
            assert_eq!(mark(method, path, "a", keys), Ok(None), "{method} {path}");
        }
        for path in [
            "/admin/users/import",
            "/admin/backup/restore",
            "/admin/cluster/transfer-leadership",
            "/admin/realms/acme/move-users",
        ] {
            let refused = mark("POST", path, "a", &["k"]);
            assert_eq!(refused, Err(StatusCode::BAD_REQUEST), "{path}");
            assert_eq!(mark("POST", path, "a", &[]), Ok(None), "{path}");
        }
        let long = "k".repeat(IDEMPOTENCY_KEY_MAX + 1);
        for keys in [&[""][..], &["two words"], &[&long], &["k", "k"]] {
            let refused = mark("POST", "/admin/users", "a", keys);
            assert_eq!(refused, Err(StatusCode::BAD_REQUEST), "{keys:?}");
        }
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
