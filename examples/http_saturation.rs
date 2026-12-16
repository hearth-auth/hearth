#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::io::{Read, Write as IoWrite};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const SERVER_PINNED_PCT: f64 = 90.0;

const MIN_GENERATOR_HEADROOM: f64 = 2.0;

const MAX_ERROR_RATE: f64 = 0.005;

const KEEPUP_FRACTION: f64 = 0.95;

const BACKLOG_CAP_PER_CONN: usize = 8;

#[derive(Deserialize)]
struct SeedHandle {
    #[serde(default)]
    admin_token: String,
    realms: Vec<SeededRealm>,
}

#[derive(Deserialize)]
struct SeededRealm {
    realm_id: String,
    #[serde(default)]
    realm_name: String,
    #[serde(default)]
    cc_client_id: String,
    #[serde(default)]
    cc_client_secret: String,
    #[serde(default)]
    users: Vec<SeededUser>,
    #[serde(default)]
    tokens: Vec<SeededToken>,
}

#[derive(Deserialize)]
struct SeededUser {
    id: String,
    email: String,
}

#[derive(Deserialize)]
struct SeededToken {
    access_token: String,
    #[serde(default)]
    revoked: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Plane {
    Read,
    Issuance,
    Login,
    Blended,
}

impl Plane {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "read" => Ok(Self::Read),
            "issuance" => Ok(Self::Issuance),
            "login" => Ok(Self::Login),
            "blended" => Ok(Self::Blended),
            other => Err(format!(
                "unknown plane {other:?}; expected read|issuance|login|blended"
            )),
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Issuance => "issuance",
            Self::Login => "login",
            Self::Blended => "blended",
        }
    }
    fn is_kdf(self) -> bool {
        matches!(self, Self::Login | Self::Blended)
    }
}

struct ReqTemplate {
    bytes: Vec<u8>,
    op: &'static str,
}

struct Corpus {
    templates: Vec<ReqTemplate>,
    cursor: AtomicU64,
}

impl Corpus {
    fn next(&self) -> &ReqTemplate {
        let i = self.cursor.fetch_add(1, Ordering::Relaxed) as usize % self.templates.len();
        &self.templates[i]
    }
}

fn build_request(
    method: &str,
    path: &str,
    host_header: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut req = Vec::with_capacity(256 + body.len());
    let _ = write!(
        &mut req,
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: keep-alive\r\n"
    );
    for (k, v) in extra_headers {
        let _ = write!(&mut req, "{k}: {v}\r\n");
    }
    let _ = write!(&mut req, "Content-Length: {}\r\n\r\n", body.len());
    req.extend_from_slice(body);
    req
}

fn build_corpus(
    plane: Plane,
    target: &Target,
    handle: &SeedHandle,
    login_csrf_token: Option<&str>,
) -> Result<Corpus, String> {
    let realm = handle
        .realms
        .first()
        .ok_or("seed handle has no realms; re-seed the corpus")?;
    let host_header = target.host_header();
    let realm_hdr = ("X-Realm-ID", realm.realm_id.as_str());
    let live: Vec<&str> = realm
        .tokens
        .iter()
        .filter(|t| !t.revoked)
        .map(|t| t.access_token.as_str())
        .collect();
    let mut templates = Vec::new();

    let mut push_read = || -> Result<(), String> {
        if live.is_empty() {
            return Err("seed handle has no live tokens; increase --sessions-frac".into());
        }
        if realm.cc_client_id.is_empty() || realm.cc_client_secret.is_empty() {
            return Err(
                "read plane requires a confidential client in the seed handle \
                 (cc_client_id/cc_client_secret) to authenticate /introspect; re-seed \
                 with a HEA-2003 seeder"
                    .into(),
            );
        }
        for tok in &live {
            let body = format!(
                "{{\"token\":\"{}\",\"client_id\":\"{}\",\"client_secret\":\"{}\"}}",
                tok, realm.cc_client_id, realm.cc_client_secret
            );
            templates.push(ReqTemplate {
                bytes: build_request(
                    "POST",
                    "/introspect",
                    &host_header,
                    &[realm_hdr, ("Content-Type", "application/json")],
                    body.as_bytes(),
                ),
                op: "introspect",
            });
            let auth = format!("Bearer {tok}");
            templates.push(ReqTemplate {
                bytes: build_request(
                    "GET",
                    "/userinfo",
                    &host_header,
                    &[realm_hdr, ("Authorization", &auth)],
                    b"",
                ),
                op: "userinfo",
            });
        }
        if !handle.admin_token.is_empty() {
            let auth = format!("Bearer {}", handle.admin_token);
            for u in &realm.users {
                let path = format!("/admin/users/{}", u.id);
                templates.push(ReqTemplate {
                    bytes: build_request(
                        "GET",
                        &path,
                        &host_header,
                        &[realm_hdr, ("Authorization", &auth)],
                        b"",
                    ),
                    op: "user_lookup",
                });
            }
        }
        Ok(())
    };

    let push_issuance = |templates: &mut Vec<ReqTemplate>| -> Result<(), String> {
        if realm.cc_client_id.is_empty() || realm.cc_client_secret.is_empty() {
            return Err(
                "issuance plane requires a confidential client_credentials client in the seed \
                 handle (cc_client_id/cc_client_secret); re-seed with a HEA-2003 seeder"
                    .into(),
            );
        }
        let body = format!(
            "{{\"grant_type\":\"client_credentials\",\"client_id\":\"{}\",\"client_secret\":\"{}\",\"scope\":\"openid\"}}",
            realm.cc_client_id, realm.cc_client_secret
        );
        templates.push(ReqTemplate {
            bytes: build_request(
                "POST",
                "/token",
                &host_header,
                &[realm_hdr, ("Content-Type", "application/json")],
                body.as_bytes(),
            ),
            op: "issuance_mint",
        });
        Ok(())
    };

    let push_login = |templates: &mut Vec<ReqTemplate>,
                      password: &str,
                      csrf_token: Option<&str>|
     -> Result<(), String> {
        if password.is_empty() {
            return Err(
                "login/KDF plane requires --login-password AND users seeded with it \
                        (see runbook: seeder credential-seeding follow-up)"
                    .into(),
            );
        }
        if realm.users.is_empty() {
            return Err("seed handle has no users for the login plane".into());
        }
        if realm.realm_name.is_empty() {
            return Err(
                "login/KDF plane requires the realm NAME in the seed handle \
                 (realm_name); the realm-scoped login route is keyed by name, not id. \
                 Re-seed with a HEA-2006 seeder"
                    .into(),
            );
        }
        let login_path = format!("/ui/realms/{}/login", realm.realm_name);
        let cookie_hdr_val = csrf_token.map(|t| format!("hearth_ui_csrf={t}"));
        let csrf_suffix = csrf_token.map(|t| format!("&_csrf={}", urlencode(t)));
        for u in &realm.users {
            let body = format!(
                "email={}&password={}{}",
                urlencode(&u.email),
                urlencode(password),
                csrf_suffix.as_deref().unwrap_or(""),
            );
            let mut headers = vec![
                realm_hdr,
                ("Content-Type", "application/x-www-form-urlencoded"),
            ];
            if let Some(c) = &cookie_hdr_val {
                headers.push(("Cookie", c.as_str()));
            }
            templates.push(ReqTemplate {
                bytes: build_request("POST", &login_path, &host_header, &headers, body.as_bytes()),
                op: "login",
            });
        }
        Ok(())
    };

    match plane {
        Plane::Read => push_read()?,
        Plane::Issuance => push_issuance(&mut templates)?,
        Plane::Login => push_login(&mut templates, &target.login_password, login_csrf_token)?,
        Plane::Blended => {
            push_read()?;
            let read_len = templates.len().max(1);
            let mut issuance = Vec::new();
            push_issuance(&mut issuance)?;
            let want_iss = (read_len * 8 / 90).max(1);
            for i in 0..want_iss {
                let t = &issuance[i % issuance.len()];
                templates.push(ReqTemplate {
                    bytes: t.bytes.clone(),
                    op: t.op,
                });
            }
            if !target.login_password.is_empty() {
                let mut login = Vec::new();
                push_login(&mut login, &target.login_password, login_csrf_token)?;
                let want_login = (read_len * 2 / 90).max(1);
                for i in 0..want_login {
                    let t = &login[i % login.len()];
                    templates.push(ReqTemplate {
                        bytes: t.bytes.clone(),
                        op: t.op,
                    });
                }
            }
        }
    }

    if templates.is_empty() {
        return Err("plane produced no request templates".into());
    }
    Ok(Corpus {
        templates,
        cursor: AtomicU64::new(0),
    })
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

fn fetch_csrf_token(
    authority: &str,
    host_header: &str,
    login_path: &str,
) -> Result<String, String> {
    let mut stream = TcpStream::connect(authority)
        .map_err(|e| format!("csrf prefetch connect({authority}): {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let req =
        format!("GET {login_path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("csrf prefetch write: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("csrf prefetch flush: {e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("csrf prefetch read: {e}"))?;
        if n == 0 {
            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                break pos + 4;
            }
            return Err("csrf prefetch: EOF before header terminator".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            return Err("csrf prefetch: response headers too large".into());
        }
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "csrf prefetch: non-UTF-8 response headers")?;

    for line in head.lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.starts_with("set-cookie:") {
            continue;
        }
        let val = line["set-cookie:".len()..].trim();
        let cookie_pair = val.split(';').next().unwrap_or(val);
        if let Some(token) = cookie_pair.strip_prefix("hearth_ui_csrf=") {
            let token = token.trim();
            if !token.is_empty() {
                return Ok(token.to_string());
            }
        }
    }

    Err(format!(
        "csrf prefetch: server did not set the hearth_ui_csrf cookie on GET {login_path}; \
         verify the server is running in production mode (not --dev)"
    ))
}

fn prefetch_login_csrf(target: &Target, handle: &SeedHandle) -> Result<Option<String>, String> {
    if target.login_password.is_empty() {
        return Ok(None);
    }
    let realm = handle
        .realms
        .first()
        .ok_or("seed handle has no realms; re-seed the corpus")?;
    if realm.realm_name.is_empty() {
        return Ok(None);
    }
    let login_path = format!("/ui/realms/{}/login", realm.realm_name);
    eprintln_stderr(&format!(
        "[csrf] pre-fetching CSRF token from GET {login_path} …"
    ));
    let token = fetch_csrf_token(&target.authority, &target.host_header(), &login_path)?;
    eprintln_stderr("[csrf] CSRF token obtained");
    Ok(Some(token))
}

struct Target {
    authority: String,
    host: String,
    login_password: String,
}

impl Target {
    fn host_header(&self) -> String {
        self.host.clone()
    }
}

fn target_is_loopback(authority: &str) -> bool {
    match authority.to_socket_addrs() {
        Ok(addrs) => {
            let mut any = false;
            for a in addrs {
                any = true;
                if !a.ip().is_loopback() {
                    return false;
                }
            }
            any
        }
        Err(_) => false,
    }
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let last = u32::try_from(sorted.len() - 1).expect("samples per rung fit u32");
    let rank = (p / 100.0 * f64::from(last)).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

#[derive(Serialize)]
struct Attribution {
    server_cpu_pct: Option<f64>,
    server_cpu_pinned: Option<bool>,
    generator_headroom: f64,
    generator_headroom_2x: bool,
    transport_clean: bool,
    degrading_by_queueing: bool,
    rate_limited_shed: bool,
    generator_softnet_dropped: u64,
    generator_softnet_time_squeeze: u64,
    generator_rx_pps: f64,
    generator_tx_pps: f64,
    generator_time_wait: u64,
    softnet_drops_zero: bool,
    generator_ephemeral_ports_ok: bool,
    grade: String,
    failing_conditions: Vec<String>,
}

fn classify(
    server_cpu_pct: Option<f64>,
    generator_headroom: f64,
    connect_or_transport_errors: u64,
    error_rate: f64,
    rate_limited: u64,
    net: &NetDelta,
) -> Attribution {
    let server_cpu_pinned = server_cpu_pct.map(|c| c >= SERVER_PINNED_PCT);
    let generator_headroom_2x = generator_headroom >= MIN_GENERATOR_HEADROOM;
    let transport_clean = connect_or_transport_errors == 0;
    let degrading_by_queueing = error_rate <= MAX_ERROR_RATE;
    let rate_limited_shed = rate_limited > 0;

    let softnet_drops_zero = net.softnet_dropped == 0;
    let generator_ephemeral_ports_ok =
        net.port_range_size == u64::MAX || net.time_wait < net.port_range_size * 95 / 100;

    let mut failing = Vec::new();
    if rate_limited_shed {
        failing.push("rate_limited".to_string());
    }
    if !softnet_drops_zero {
        failing.push("generator_softnet_drops".to_string());
    }
    if !generator_ephemeral_ports_ok {
        failing.push("generator_ephemeral_ports".to_string());
    }
    if !generator_headroom_2x {
        failing.push("generator_headroom_2x".to_string());
    }
    if !transport_clean {
        failing.push("transport_clean".to_string());
    }
    if !degrading_by_queueing {
        failing.push("degrading_by_queueing".to_string());
    }
    if server_cpu_pinned == Some(false) {
        failing.push("server_cpu_pinned".to_string());
    }

    let generator_is_ceiling = !softnet_drops_zero || !generator_ephemeral_ports_ok;
    let grade = if rate_limited_shed || generator_is_ceiling {
        "INADMISSIBLE".to_string()
    } else if server_cpu_pct.is_none() {
        "INCOMPLETE".to_string()
    } else if failing.is_empty() {
        "ADMISSIBLE".to_string()
    } else {
        "INADMISSIBLE".to_string()
    };

    Attribution {
        server_cpu_pct,
        server_cpu_pinned,
        generator_headroom,
        generator_headroom_2x,
        transport_clean,
        degrading_by_queueing,
        rate_limited_shed,
        generator_softnet_dropped: net.softnet_dropped,
        generator_softnet_time_squeeze: net.softnet_time_squeeze,
        generator_rx_pps: net.rx_pps,
        generator_tx_pps: net.tx_pps,
        generator_time_wait: net.time_wait,
        softnet_drops_zero,
        generator_ephemeral_ports_ok,
        grade,
        failing_conditions: failing,
    }
}

#[derive(Serialize)]
struct RungResult {
    offered_rate: u32,
    achieved_rate: f64,
    completed: u64,
    non_2xx: u64,
    rate_limited: u64,
    rate_limited_by: BTreeMap<String, u64>,
    connect_errors: u64,
    transport_errors: u64,
    error_rate: f64,
    max_backlog: u64,
    p50_ms: f64,
    p99_ms: f64,
    p999_ms: f64,
    attribution: Attribution,
}

fn detect_knee(rungs: &[RungResult]) -> Option<usize> {
    let mut knee = None;
    for (i, r) in rungs.iter().enumerate() {
        let kept_up = r.achieved_rate >= f64::from(r.offered_rate) * KEEPUP_FRACTION;
        if r.attribution.grade == "ADMISSIBLE" && kept_up {
            knee = Some(i);
        }
    }
    knee
}

fn degradation_shape(rungs: &[RungResult], knee: Option<usize>) -> &'static str {
    let Some(k) = knee else { return "no-knee" };
    let Some(past) = rungs.get(k + 1) else {
        return "not-reached";
    };
    let knee_tput = rungs[k].achieved_rate;
    if past.achieved_rate < knee_tput * 0.75 || past.error_rate > MAX_ERROR_RATE {
        "cliff"
    } else {
        "graceful"
    }
}

fn process_cpu_seconds() -> f64 {
    let ticks_per_sec = 100.0;
    match std::fs::read_to_string("/proc/self/stat") {
        Ok(s) => {
            if let Some(rparen) = s.rfind(')') {
                let rest: Vec<&str> = s[rparen + 1..].split_whitespace().collect();
                let utime: f64 = rest.get(11).and_then(|v| v.parse().ok()).unwrap_or(0.0);
                let stime: f64 = rest.get(12).and_then(|v| v.parse().ok()).unwrap_or(0.0);
                return (utime + stime) / ticks_per_sec;
            }
            0.0
        }
        Err(_) => 0.0,
    }
}

fn num_cpus() -> u32 {
    thread::available_parallelism().map_or(1, |n| u32::try_from(n.get()).unwrap_or(u32::MAX))
}

struct NetSnapshot {
    softnet_dropped: u64,
    softnet_time_squeeze: u64,
    rx_packets: u64,
    tx_packets: u64,
    time_wait: u64,
}

impl NetSnapshot {
    fn capture(dev: &str) -> Self {
        let (softnet_dropped, softnet_time_squeeze) = read_softnet_stat();
        Self {
            softnet_dropped,
            softnet_time_squeeze,
            rx_packets: read_net_stat(dev, "rx_packets"),
            tx_packets: read_net_stat(dev, "tx_packets"),
            time_wait: read_time_wait(),
        }
    }
}

struct NetDelta {
    softnet_dropped: u64,
    softnet_time_squeeze: u64,
    rx_pps: f64,
    tx_pps: f64,
    time_wait: u64,
    port_range_size: u64,
}

impl Default for NetDelta {
    fn default() -> Self {
        Self {
            softnet_dropped: 0,
            softnet_time_squeeze: 0,
            rx_pps: 0.0,
            tx_pps: 0.0,
            time_wait: 0,
            port_range_size: u64::MAX,
        }
    }
}

fn read_softnet_stat() -> (u64, u64) {
    let s = match std::fs::read_to_string("/proc/net/softnet_stat") {
        Ok(s) => s,
        Err(_) => return (0, 0),
    };
    let mut dropped = 0u64;
    let mut time_squeeze = 0u64;
    for line in s.lines() {
        let mut cols = line.split_whitespace();
        cols.next();
        if let Some(d) = cols.next().and_then(|v| u64::from_str_radix(v, 16).ok()) {
            dropped += d;
        }
        if let Some(t) = cols.next().and_then(|v| u64::from_str_radix(v, 16).ok()) {
            time_squeeze += t;
        }
    }
    (dropped, time_squeeze)
}

fn read_net_stat(dev: &str, stat: &str) -> u64 {
    let path = format!("/sys/class/net/{dev}/statistics/{stat}");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn primary_net_dev() -> String {
    let route = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    for line in route.lines().skip(1) {
        let mut f = line.split_whitespace();
        let Some(iface) = f.next() else { continue };
        let Some(dest) = f.next() else { continue };
        if dest == "00000000" {
            return iface.to_string();
        }
    }
    "eth0".to_string()
}

fn read_time_wait() -> u64 {
    let s = std::fs::read_to_string("/proc/net/sockstat").unwrap_or_default();
    for line in s.lines() {
        if !line.starts_with("TCP:") {
            continue;
        }
        let mut parts = line.split_whitespace();
        while let Some(key) = parts.next() {
            if key == "tw" {
                if let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) {
                    return val;
                }
            }
        }
    }
    0
}

fn read_ephemeral_port_range_size() -> u64 {
    let s = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap_or_default();
    let mut parts = s.split_whitespace();
    let low: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(32768);
    let high: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(60999);
    high.saturating_sub(low) + 1
}

fn read_server_cpu(path: &Option<String>) -> Option<f64> {
    let p = path.as_ref()?;
    let s = std::fs::read_to_string(p).ok()?;
    s.split_whitespace().last()?.parse::<f64>().ok()
}

struct Backlog {
    inner: Mutex<VecDeque<Instant>>,
    cv: Condvar,
    cap: usize,
    max_seen: AtomicU64,
    overruns: AtomicU64,
    closed: AtomicBool,
}

impl Backlog {
    fn push(&self, at: Instant) {
        let mut q = self.inner.lock().expect("backlog lock");
        if q.len() >= self.cap {
            self.overruns.fetch_add(1, Ordering::Relaxed);
            return;
        }
        q.push_back(at);
        let len = q.len() as u64;
        drop(q);
        self.max_seen.fetch_max(len, Ordering::Relaxed);
        self.cv.notify_one();
    }
    fn pop(&self) -> Option<Instant> {
        let mut q = self.inner.lock().expect("backlog lock");
        loop {
            if let Some(v) = q.pop_front() {
                return Some(v);
            }
            if self.closed.load(Ordering::Relaxed) {
                return None;
            }
            q = self
                .cv
                .wait_timeout(q, Duration::from_millis(50))
                .expect("backlog wait")
                .0;
        }
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.cv.notify_all();
    }
}

#[derive(Default)]
struct WorkerStats {
    completed: u64,
    non_2xx: u64,
    rate_limited: u64,
    rate_limited_by: LimiterCounts,
    connect_errors: u64,
    transport_errors: u64,
    latencies_us: Vec<u64>,
}

const LIMITER_IDS: [&str; 5] = ["shaper", "admin", "token", "export", "login_ip"];

const LIMITER_UNATTRIBUTED: usize = LIMITER_IDS.len();

type LimiterCounts = [u64; LIMITER_IDS.len() + 1];

fn limiter_bucket(body: &[u8]) -> usize {
    let Some(pos) = find_subslice(body, b"\"limiter\"") else {
        return LIMITER_UNATTRIBUTED;
    };
    let tail = &body[pos + b"\"limiter\"".len()..];
    for (idx, id) in LIMITER_IDS.iter().enumerate() {
        let window = &tail[..tail.len().min(id.len() + 8)];
        if find_subslice(window, id.as_bytes()).is_some() {
            return idx;
        }
    }
    LIMITER_UNATTRIBUTED
}

fn limiter_histogram(counts: &LimiterCounts) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (idx, n) in counts.iter().enumerate() {
        if *n == 0 {
            continue;
        }
        let name = LIMITER_IDS.get(idx).copied().unwrap_or("unattributed");
        out.insert(name.to_string(), *n);
    }
    out
}

fn dominant_limiter(hist: &BTreeMap<String, u64>) -> Option<(&str, u64)> {
    hist.iter()
        .max_by_key(|(_, n)| **n)
        .map(|(k, n)| (k.as_str(), *n))
}

fn send_one(
    stream: &mut TcpStream,
    req: &[u8],
) -> Result<(u16, Option<usize>, Option<String>), String> {
    stream.write_all(req).map_err(|e| format!("write: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    read_response(stream)
}

fn read_response(stream: &mut TcpStream) -> Result<(u16, Option<usize>, Option<String>), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("read hdr: {e}"))?;
        if n == 0 {
            return Err("eof before headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| "non-utf8 headers")?;
    let status = parse_status(head)?;
    let location = if (300..400).contains(&status) {
        parse_location(head)
    } else if (200..300).contains(&status) {
        parse_refresh_target(head)
    } else {
        None
    };
    let (content_len, chunked) = parse_body_framing(head);
    let mut body_have = buf.len() - header_end;

    if chunked {
        let mut body = buf[header_end..].to_vec();
        while find_subslice(&body, b"\r\n0\r\n\r\n").is_none() && !body.starts_with(b"0\r\n\r\n") {
            let n = stream
                .read(&mut tmp)
                .map_err(|e| format!("read chunk: {e}"))?;
            if n == 0 {
                return Err("eof mid-chunked-body".into());
            }
            body.extend_from_slice(&tmp[..n]);
        }
        let bucket = (status == 429).then(|| limiter_bucket(&body));
        return Ok((status, bucket, location));
    }

    let want = content_len.unwrap_or(0);
    let keep_body = status == 429;
    let mut body: Vec<u8> = if keep_body {
        buf[header_end..].to_vec()
    } else {
        Vec::new()
    };
    while body_have < want {
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("read body: {e}"))?;
        if n == 0 {
            return Err("eof mid-body".into());
        }
        if keep_body {
            body.extend_from_slice(&tmp[..n]);
        }
        body_have += n;
    }
    let bucket = keep_body.then(|| limiter_bucket(&body));
    Ok((status, bucket, location))
}

fn parse_status(head: &str) -> Result<u16, String> {
    let line = head.lines().next().ok_or("empty response")?;
    let code = line
        .split_whitespace()
        .nth(1)
        .ok_or("no status code")?
        .parse::<u16>()
        .map_err(|_| "bad status code")?;
    Ok(code)
}

fn parse_body_framing(head: &str) -> (Option<usize>, bool) {
    let mut content_len = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_len = v.trim().parse::<usize>().ok();
        } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            chunked = true;
        }
    }
    (content_len, chunked)
}

fn parse_location(head: &str) -> Option<String> {
    for line in head.lines().skip(1) {
        if line.len() >= 9 && line[..9].eq_ignore_ascii_case("location:") {
            return Some(line[9..].trim().to_string());
        }
    }
    None
}

fn parse_refresh_target(head: &str) -> Option<String> {
    for line in head.lines().skip(1) {
        if line.len() >= 8 && line[..8].eq_ignore_ascii_case("refresh:") {
            return line[8..].trim().strip_prefix("0;url=").map(str::to_string);
        }
    }
    None
}

fn is_response_success(op: &str, code: u16, location: Option<&str>) -> bool {
    if op == "login" {
        return code == 200 && location == Some("/ui");
    }
    (200..300).contains(&code)
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn run_rung(
    target: &Target,
    corpus: &Arc<Corpus>,
    offered_rate: u32,
    warmup: Duration,
    hold: Duration,
    conns: usize,
    net_dev: &str,
    server_cpu_file: &Option<String>,
) -> RungResult {
    let backlog = Arc::new(Backlog {
        inner: Mutex::new(VecDeque::new()),
        cv: Condvar::new(),
        cap: (conns * BACKLOG_CAP_PER_CONN).max(64),
        max_seen: AtomicU64::new(0),
        overruns: AtomicU64::new(0),
        closed: AtomicBool::new(false),
    });
    let stats: Vec<Arc<Mutex<WorkerStats>>> = (0..conns)
        .map(|_| Arc::new(Mutex::new(WorkerStats::default())))
        .collect();

    let measuring = Arc::new(AtomicBool::new(false));

    let mut workers = Vec::with_capacity(conns);
    for w in 0..conns {
        let backlog = Arc::clone(&backlog);
        let corpus = Arc::clone(corpus);
        let stats = Arc::clone(&stats[w]);
        let measuring = Arc::clone(&measuring);
        let authority = target.authority.clone();
        workers.push(thread::spawn(move || {
            let mut stream = connect(&authority);
            while let Some(intended) = backlog.pop() {
                let tpl = corpus.next();
                let count = measuring.load(Ordering::Relaxed);
                let result = match stream.as_mut() {
                    Some(s) => send_one(s, &tpl.bytes),
                    None => {
                        stream = connect(&authority);
                        match stream.as_mut() {
                            Some(s) => send_one(s, &tpl.bytes),
                            None => Err("connect".into()),
                        }
                    }
                };
                let elapsed = intended.elapsed().as_micros() as u64;
                if !count {
                    continue;
                }
                let mut st = stats.lock().expect("stats lock");
                match result {
                    Ok((code, limiter, location)) => {
                        st.completed += 1;
                        st.latencies_us.push(elapsed);
                        if !is_response_success(tpl.op, code, location.as_deref()) {
                            st.non_2xx += 1;
                            if code == 429 {
                                st.rate_limited += 1;
                                st.rate_limited_by[limiter.unwrap_or(LIMITER_UNATTRIBUTED)] += 1;
                            }
                        }
                    }
                    Err(e) => {
                        if e.starts_with("connect")
                            || e.starts_with("write")
                            || e.starts_with("flush")
                        {
                            st.connect_errors += 1;
                            stream = None;
                        } else {
                            st.transport_errors += 1;
                            stream = None;
                        }
                    }
                }
            }
        }));
    }

    let start = Instant::now();
    let total_window = warmup + hold;
    let interval = Duration::from_secs(1) / offered_rate;
    let cpu_start = process_cpu_seconds();
    let mut cpu_measure_start = cpu_start;
    let mut measure_wall_start = start;
    let mut net_snapshot_start: Option<NetSnapshot> = None;
    let mut i: u32 = 0;
    let mut turned_on = false;
    loop {
        let now = Instant::now();
        let since = now.duration_since(start);
        if since >= total_window {
            break;
        }
        if !turned_on && since >= warmup {
            measuring.store(true, Ordering::Relaxed);
            cpu_measure_start = process_cpu_seconds();
            measure_wall_start = Instant::now();
            net_snapshot_start = Some(NetSnapshot::capture(net_dev));
            turned_on = true;
        }
        let target_time = start + interval * i;
        if now < target_time {
            thread::sleep((target_time - now).min(Duration::from_millis(2)));
            continue;
        }
        backlog.push(target_time);
        i += 1;
    }
    backlog.close();
    for w in workers {
        let _ = w.join();
    }

    let measure_wall = measure_wall_start.elapsed().as_secs_f64().max(1e-9);
    let cpu_used = (process_cpu_seconds() - cpu_measure_start).max(0.0);
    let cores = f64::from(num_cpus());
    let generator_cores_used = cpu_used / measure_wall;
    let generator_headroom = if generator_cores_used <= 0.0 {
        cores
    } else {
        cores / generator_cores_used
    };

    let mut completed = 0u64;
    let mut non_2xx = 0u64;
    let mut rate_limited = 0u64;
    let mut rate_limited_by: LimiterCounts = [0; LIMITER_IDS.len() + 1];
    let mut connect_errors = 0u64;
    let mut transport_errors = 0u64;
    let mut lat: Vec<u64> = Vec::new();
    for s in &stats {
        let st = s.lock().expect("stats lock");
        completed += st.completed;
        non_2xx += st.non_2xx;
        rate_limited += st.rate_limited;
        for (agg, w) in rate_limited_by.iter_mut().zip(st.rate_limited_by.iter()) {
            *agg += *w;
        }
        connect_errors += st.connect_errors;
        transport_errors += st.transport_errors;
        lat.extend_from_slice(&st.latencies_us);
    }
    lat.sort_unstable();
    let achieved_rate = rung_count(completed) / measure_wall;
    let denom = (completed + connect_errors + transport_errors).max(1);
    let error_rate = rung_count(non_2xx + connect_errors + transport_errors) / rung_count(denom);

    let net_delta = match net_snapshot_start {
        Some(start_snap) => {
            let end_snap = NetSnapshot::capture(net_dev);
            NetDelta {
                softnet_dropped: end_snap
                    .softnet_dropped
                    .saturating_sub(start_snap.softnet_dropped),
                softnet_time_squeeze: end_snap
                    .softnet_time_squeeze
                    .saturating_sub(start_snap.softnet_time_squeeze),
                rx_pps: rung_count(end_snap.rx_packets.saturating_sub(start_snap.rx_packets))
                    / measure_wall,
                tx_pps: rung_count(end_snap.tx_packets.saturating_sub(start_snap.tx_packets))
                    / measure_wall,
                time_wait: end_snap.time_wait,
                port_range_size: read_ephemeral_port_range_size(),
            }
        }
        None => NetDelta::default(),
    };

    let server_cpu_pct = read_server_cpu(server_cpu_file);
    let attribution = classify(
        server_cpu_pct,
        generator_headroom,
        connect_errors + transport_errors,
        error_rate,
        rate_limited,
        &net_delta,
    );

    RungResult {
        offered_rate,
        achieved_rate,
        completed,
        non_2xx,
        rate_limited,
        rate_limited_by: limiter_histogram(&rate_limited_by),
        connect_errors,
        transport_errors,
        error_rate,
        max_backlog: backlog.max_seen.load(Ordering::Relaxed),
        p50_ms: Duration::from_micros(percentile(&lat, 50.0)).as_secs_f64() * 1e3,
        p99_ms: Duration::from_micros(percentile(&lat, 99.0)).as_secs_f64() * 1e3,
        p999_ms: Duration::from_micros(percentile(&lat, 99.9)).as_secs_f64() * 1e3,
        attribution,
    }
}

fn rung_count(n: u64) -> f64 {
    f64::from(u32::try_from(n).expect("a rung counts fewer than 2^32 events"))
}

fn connect(authority: &str) -> Option<TcpStream> {
    let stream = TcpStream::connect(authority).ok()?;
    stream.set_nodelay(true).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    Some(stream)
}

fn main() {
    if let Err(e) = real_main() {
        eprintln_stderr(&format!("http_saturation: {e}"));
        std::process::exit(1);
    }
}

fn real_main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let mut target_url = env_or(&args, "--target", "HEARTH_SAT_TARGET", "");
    let seed_path = arg(&args, "--seed-handle").ok_or("--seed-handle <path> is required")?;
    let plane = Plane::parse(&arg(&args, "--plane").unwrap_or_else(|| "read".into()))?;
    let rungs: Vec<u32> = arg(&args, "--rungs")
        .unwrap_or_else(|| "500,1000,2000,4000,8000".into())
        .split(',')
        .map(|s| {
            s.trim()
                .parse::<u32>()
                .map_err(|_| format!("bad rung {s:?}"))
        })
        .collect::<Result<_, _>>()?;
    let hold = Duration::from_secs(
        arg(&args, "--hold")
            .and_then(|s| s.parse().ok())
            .unwrap_or(20),
    );
    let warmup = Duration::from_secs(
        arg(&args, "--warmup")
            .and_then(|s| s.parse().ok())
            .unwrap_or(3),
    );
    let conns: usize = arg(&args, "--conns")
        .and_then(|s| s.parse().ok())
        .unwrap_or(256);
    let server_cpu_file = arg(&args, "--server-cpu-file");
    let login_password = arg(&args, "--login-password").unwrap_or_default();
    let allow_loopback = args.iter().any(|a| a == "--allow-loopback");
    let loopback_control = args.iter().any(|a| a == "--loopback-control");
    let limiter_note = arg(&args, "--limiter-note");

    if target_url.is_empty() {
        return Err("--target http://HOST:PORT (or HEARTH_SAT_TARGET) is required".into());
    }
    if !target_url.starts_with("http://") {
        if target_url.starts_with("https://") {
            return Err(
                "this harness speaks plaintext HTTP/1.1 only; put TLS terminator note in \
                        the report and target the plaintext port"
                    .into(),
            );
        }
        target_url = format!("http://{target_url}");
    }
    let (authority, host) = parse_authority(&target_url)?;

    if target_is_loopback(&authority) && !allow_loopback && !loopback_control {
        return Err(format!(
            "target {authority} resolves to loopback — generator and server would be co-resident, \
             which is the exact ceiling HEA-1997 requires two hosts to avoid. Refusing to grade. \
             Pass --loopback-control to run the loopback baseline (stamped run_type=loopback_control), \
             or --allow-loopback for a smoke test (stamped run_type=loopback_smoke, ungradable)."
        ));
    }

    let target = Target {
        authority,
        host,
        login_password,
    };

    let raw = std::fs::read_to_string(&seed_path).map_err(|e| format!("read seed handle: {e}"))?;
    let handle: SeedHandle =
        serde_json::from_str(&raw).map_err(|e| format!("parse seed handle: {e}"))?;

    let login_csrf_token: Option<String> = match plane {
        Plane::Login | Plane::Blended => prefetch_login_csrf(&target, &handle)?,
        _ => None,
    };
    let corpus = Arc::new(build_corpus(
        plane,
        &target,
        &handle,
        login_csrf_token.as_deref(),
    )?);

    let net_dev = primary_net_dev();
    eprintln_stderr(&format!("[net] generator primary NIC: {net_dev}"));

    let mut results = Vec::new();
    for &rate in &rungs {
        eprintln_stderr(&format!(
            "[rung] offered={rate} req/s hold={}s …",
            hold.as_secs()
        ));
        let r = run_rung(
            &target,
            &corpus,
            rate,
            warmup,
            hold,
            conns,
            &net_dev,
            &server_cpu_file,
        );
        let shed_by = match dominant_limiter(&r.rate_limited_by) {
            Some((name, n)) => format!(" shed_by={name}({n})"),
            None => String::new(),
        };
        eprintln_stderr(&format!(
            "  achieved={:.0}/s p50={:.2}ms p99={:.2}ms grade={} err_rate={:.4} 429={}{shed_by}",
            r.achieved_rate, r.p50_ms, r.p99_ms, r.attribution.grade, r.error_rate, r.rate_limited
        ));
        results.push(r);
    }

    let knee = detect_knee(&results);
    let shape = degradation_shape(&results, knee);

    let mut rate_limited_by_total: BTreeMap<String, u64> = BTreeMap::new();
    for r in &results {
        for (k, n) in &r.rate_limited_by {
            *rate_limited_by_total.entry(k.clone()).or_default() += n;
        }
    }

    let run_type = if loopback_control {
        "loopback_control"
    } else if allow_loopback {
        "loopback_smoke"
    } else {
        "two_host"
    };

    let artifact = serde_json::json!({
        "schema": "hea-1997-saturation-1",
        "run_type": run_type,
        "plane": plane.label(),
        "is_kdf_benchmark": plane.is_kdf(),
        "kdf_label": if plane.is_kdf() {
            "This plane exercises Argon2id (login/password verify). Any throughput \
             figure here is a KDF benchmark, not a server-capacity figure."
        } else if plane == Plane::Issuance {
            "Issuance/write plane: session-create + Ed25519 sign + WAL fsync. NOT the \
             Argon2id KDF path (seeded corpus has no password credentials)."
        } else {
            "Read plane: no KDF, no durable write."
        },
        "target_authority": redact_authority(&target.authority),
        "limiter": "on (two-host rig cannot enable load_test_unthrottled; report which resource saturated)",
        "limiter_setting": limiter_note,
        "rungs_rate_limited": results.iter().any(|r| r.rate_limited > 0),
        "rate_limited_by_total": rate_limited_by_total,
        "generator_cores": num_cpus(),
        "generator_net_dev": net_dev,
        "conns": conns,
        "warmup_s": warmup.as_secs(),
        "hold_s": hold.as_secs(),
        "rungs": results,
        "knee_index": knee,
        "knee_throughput": knee.map(|k| results[k].achieved_rate),
        "knee_p50_ms": knee.map(|k| results[k].p50_ms),
        "knee_p99_ms": knee.map(|k| results[k].p99_ms),
        "degradation_shape": shape,
        "notes": [
            "Open-loop fixed-rate ramp; latency is coordinated-omission-corrected \
             (measured from intended send time).",
            "A rung is ADMISSIBLE only when server CPU is pinned, generator headroom \
             >= 2x, softnet drops are zero, ephemeral ports are not exhausted, \
             transport is clean, and degradation is by queueing not errors.",
            "INCOMPLETE = no --server-cpu-file, so server saturation is unconfirmed; \
             never treat an INCOMPLETE rung as a published capacity number.",
            "Any rung with a 429 is INADMISSIBLE (reason `rate_limited`): a limiter \
             shed load, so the ceiling is Hearth's limiter, not the server (HEA-2007).",
            "`rate_limited_by` / `rate_limited_by_total` name WHICH limiter shed \
             (HEA-2010). Raise that one, not the shaper by reflex: `shaper` = \
             security.request_shaper, `admin` = security.rate_limiting.admin_per_minute, \
             `token` = security.rate_limiting.token_per_minute, `export` = \
             security.backup.export_rate_limit. `unattributed` means the server \
             predates the tagging — upgrade it before trusting the split.",
            "HEA-2014 NIC accounting: `attribution.generator_softnet_dropped` is \
             the kernel drop count at the generator NIC during the rung. Non-zero \
             ⇒ INADMISSIBLE (reason `generator_softnet_drops`): the NIC, not Hearth, \
             was the bottleneck. `generator_rx_pps`/`generator_tx_pps` give pps \
             context. `generator_time_wait` near the port range ⇒ TIME_WAIT \
             exhaustion: INADMISSIBLE (reason `generator_ephemeral_ports`).",
            "run_type: two_host = 2-host rig (gradable); loopback_control = loopback \
             baseline on the server droplet (for attribution only, never a knee); \
             loopback_smoke = --allow-loopback smoke test (ungradable)."
        ]
    });

    println_stdout(&serde_json::to_string_pretty(&artifact).map_err(|e| e.to_string())?);
    Ok(())
}

fn parse_authority(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("target must be http://")?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    let authority = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    Ok((authority, host_port.to_string()))
}

fn redact_authority(authority: &str) -> String {
    match authority.rsplit_once('@') {
        Some((_creds, hostport)) => format!("<redacted>@{hostport}"),
        None => authority.to_string(),
    }
}

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn env_or(args: &[String], flag: &str, env: &str, default: &str) -> String {
    arg(args, flag)
        .or_else(|| std::env::var(env).ok())
        .unwrap_or_else(|| default.to_string())
}

fn println_stdout(s: &str) {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.write_all(b"\n");
}
fn eprintln_stderr(s: &str) {
    use std::io::Write as _;
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(s.as_bytes());
    let _ = err.write_all(b"\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_basic() {
        let v: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&v, 50.0), 51);
        assert_eq!(percentile(&v, 99.0), 99);
        assert_eq!(percentile(&v, 100.0), 100);
        assert_eq!(percentile(&v, 0.0), 1);
        assert_eq!(percentile(&[], 50.0), 0);
    }

    #[test]
    fn classify_admissible_when_all_conditions_met() {
        let a = classify(Some(95.0), 3.0, 0, 0.0, 0, &NetDelta::default());
        assert_eq!(a.grade, "ADMISSIBLE");
        assert!(a.failing_conditions.is_empty());
        assert_eq!(a.server_cpu_pinned, Some(true));
    }

    #[test]
    fn classify_incomplete_without_server_cpu() {
        let a = classify(None, 5.0, 0, 0.0, 0, &NetDelta::default());
        assert_eq!(a.grade, "INCOMPLETE");
    }

    #[test]
    fn classify_inadmissible_on_generator_ceiling() {
        let a = classify(Some(70.0), 1.2, 0, 0.0, 0, &NetDelta::default());
        assert_eq!(a.grade, "INADMISSIBLE");
        assert!(a
            .failing_conditions
            .iter()
            .any(|c| c == "generator_headroom_2x"));
        assert!(a
            .failing_conditions
            .iter()
            .any(|c| c == "server_cpu_pinned"));
    }

    #[test]
    fn classify_inadmissible_on_error_cliff() {
        let a = classify(Some(99.0), 4.0, 0, 0.20, 0, &NetDelta::default());
        assert_eq!(a.grade, "INADMISSIBLE");
        assert!(a
            .failing_conditions
            .iter()
            .any(|c| c == "degrading_by_queueing"));
    }

    #[test]
    fn classify_inadmissible_on_transport_errors() {
        let a = classify(Some(99.0), 4.0, 5, 0.0, 0, &NetDelta::default());
        assert_eq!(a.grade, "INADMISSIBLE");
        assert!(a.failing_conditions.iter().any(|c| c == "transport_clean"));
    }

    #[test]
    fn classify_inadmissible_on_any_429_even_below_error_threshold() {
        let a = classify(
            Some(99.0),
            4.0,
            0,
            MAX_ERROR_RATE / 2.0,
            1,
            &NetDelta::default(),
        );
        assert_eq!(a.grade, "INADMISSIBLE");
        assert!(a.rate_limited_shed);
        assert!(a.failing_conditions.iter().any(|c| c == "rate_limited"));
    }

    #[test]
    fn classify_inadmissible_on_softnet_drops() {
        let net = NetDelta {
            softnet_dropped: 42,
            softnet_time_squeeze: 0,
            rx_pps: 15_000.0,
            tx_pps: 15_000.0,
            time_wait: 100,
            port_range_size: 28_232,
        };
        let a = classify(Some(99.0), 4.0, 0, 0.0, 0, &net);
        assert_eq!(a.grade, "INADMISSIBLE");
        assert!(
            a.failing_conditions
                .iter()
                .any(|c| c == "generator_softnet_drops"),
            "expected generator_softnet_drops in {:?}",
            a.failing_conditions
        );
        assert!(!a.softnet_drops_zero);
    }

    #[test]
    fn classify_inadmissible_on_ephemeral_port_exhaustion() {
        let range_size = 28_232u64;
        let net = NetDelta {
            softnet_dropped: 0,
            softnet_time_squeeze: 0,
            rx_pps: 10_000.0,
            tx_pps: 10_000.0,
            time_wait: range_size * 96 / 100 + 1,
            port_range_size: range_size,
        };
        let a = classify(Some(99.0), 4.0, 0, 0.0, 0, &net);
        assert_eq!(a.grade, "INADMISSIBLE");
        assert!(
            a.failing_conditions
                .iter()
                .any(|c| c == "generator_ephemeral_ports"),
            "expected generator_ephemeral_ports in {:?}",
            a.failing_conditions
        );
        assert!(!a.generator_ephemeral_ports_ok);
    }

    #[test]
    fn classify_softnet_inadmissible_outranks_incomplete() {
        let net = NetDelta {
            softnet_dropped: 1,
            ..NetDelta::default()
        };
        let a = classify(None, 5.0, 0, 0.0, 0, &net);
        assert_eq!(a.grade, "INADMISSIBLE");
        assert!(a
            .failing_conditions
            .iter()
            .any(|c| c == "generator_softnet_drops"));
    }

    #[test]
    fn classify_ephemeral_ports_fail_open_when_range_unknown() {
        let net = NetDelta {
            time_wait: 50_000,
            port_range_size: u64::MAX,
            ..NetDelta::default()
        };
        let a = classify(Some(95.0), 3.0, 0, 0.0, 0, &net);
        assert_eq!(a.grade, "ADMISSIBLE");
        assert!(a.generator_ephemeral_ports_ok);
    }

    #[test]
    fn attributes_429_to_the_admin_limiter() {
        let body = br#"{"error":"too_many_requests","error_description":"rate limit exceeded","limiter":"admin"}"#;
        assert_eq!(LIMITER_IDS[limiter_bucket(body)], "admin");
    }

    #[test]
    fn attributes_429_to_the_shaper() {
        let body = br#"{"error":"too_many_requests","error_description":"rate limit exceeded","limiter":"shaper"}"#;
        assert_eq!(LIMITER_IDS[limiter_bucket(body)], "shaper");
    }

    #[test]
    fn attributes_export_429_despite_a_different_error_code() {
        let body = br#"{"error":"export_rate_limit_exceeded","error_description":"export rate limit exceeded; maximum exports per hour reached","limiter":"export"}"#;
        assert_eq!(LIMITER_IDS[limiter_bucket(body)], "export");
    }

    #[test]
    fn untagged_429_is_unattributed_not_silently_blamed_on_the_shaper() {
        let body = br#"{"error":"too_many_requests"}"#;
        assert_eq!(limiter_bucket(body), LIMITER_UNATTRIBUTED);
        let hist = limiter_histogram(&{
            let mut c: LimiterCounts = [0; LIMITER_IDS.len() + 1];
            c[LIMITER_UNATTRIBUTED] = 7;
            c
        });
        assert_eq!(hist.get("unattributed"), Some(&7));
        assert!(!hist.contains_key("shaper"));
    }

    #[test]
    fn a_later_unrelated_field_is_not_mistaken_for_the_limiter_value() {
        let body = br#"{"limiter":"token","path":"/admin/users/1"}"#;
        assert_eq!(LIMITER_IDS[limiter_bucket(body)], "token");
    }

    #[test]
    fn histogram_omits_zero_buckets_and_dominant_names_the_worst_offender() {
        let mut c: LimiterCounts = [0; LIMITER_IDS.len() + 1];
        c[1] = 900;
        c[2] = 12;
        let hist = limiter_histogram(&c);
        assert_eq!(hist.len(), 2, "zero buckets must not appear: {hist:?}");
        assert_eq!(dominant_limiter(&hist), Some(("admin", 900)));
        assert_eq!(dominant_limiter(&BTreeMap::new()), None);
    }

    #[test]
    fn login_continue_page_to_ui_counts_as_success() {
        assert!(is_response_success("login", 200, Some("/ui")));
    }

    #[test]
    fn refused_login_does_not_count_as_success() {
        assert!(!is_response_success("login", 200, None));
        assert!(!is_response_success(
            "login",
            200,
            Some("/ui/realms/dev/login")
        ));
        assert!(!is_response_success("login", 303, Some("/ui")));
    }

    #[test]
    fn refresh_target_is_read_from_the_head() {
        let head = "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\n\
                    Refresh: 0;url=/ui\r\n\r\n";
        assert_eq!(parse_refresh_target(head).as_deref(), Some("/ui"));
        assert_eq!(parse_refresh_target("HTTP/1.1 200 OK\r\n\r\n"), None);
    }

    #[test]
    fn read_op_303_counts_as_non_2xx() {
        assert!(!is_response_success("introspect", 303, Some("/ui")));
        assert!(!is_response_success("mint", 303, Some("/ui")));
    }

    #[test]
    fn login_429_is_not_success_so_rate_limited_path_fires() {
        assert!(!is_response_success("login", 429, None));
    }

    #[test]
    fn classify_429_outranks_incomplete_without_server_cpu() {
        let a = classify(None, 5.0, 0, 0.0, 3, &NetDelta::default());
        assert_eq!(a.grade, "INADMISSIBLE");
        assert!(a.failing_conditions.iter().any(|c| c == "rate_limited"));
    }

    fn rung(offered: u32, achieved: f64, _grade: &str, err: f64) -> RungResult {
        RungResult {
            offered_rate: offered,
            achieved_rate: achieved,
            completed: achieved as u64,
            non_2xx: 0,
            rate_limited: 0,
            rate_limited_by: BTreeMap::new(),
            connect_errors: 0,
            transport_errors: 0,
            error_rate: err,
            max_backlog: 0,
            p50_ms: 1.0,
            p99_ms: 2.0,
            p999_ms: 3.0,
            attribution: classify(Some(95.0), 4.0, 0, err, 0, &NetDelta::default()),
        }
    }

    #[test]
    fn rate_limited_rung_is_never_a_knee() {
        let mut shed = rung(1000, 1000.0, "ADMISSIBLE", 0.0);
        shed.rate_limited = 42;
        shed.attribution = classify(Some(99.0), 4.0, 0, 0.0, 42, &NetDelta::default());
        let rungs = vec![rung(500, 500.0, "ADMISSIBLE", 0.0), shed];
        assert_eq!(detect_knee(&rungs), Some(0));
    }

    #[test]
    fn knee_is_highest_admissible_keeping_up() {
        let rungs = vec![
            rung(500, 500.0, "ADMISSIBLE", 0.0),
            rung(1000, 1000.0, "ADMISSIBLE", 0.0),
            rung(2000, 1400.0, "ADMISSIBLE", 0.0),
        ];
        let knee = detect_knee(&rungs);
        assert_eq!(knee, Some(1));
        assert_eq!(rungs[knee.unwrap()].offered_rate, 1000);
    }

    #[test]
    fn knee_none_when_no_rung_admissible() {
        let mut r = rung(500, 500.0, "ADMISSIBLE", 0.30);
        r.attribution = classify(Some(50.0), 1.0, 3, 0.30, 0, &NetDelta::default());
        assert_eq!(detect_knee(&[r]), None);
    }

    #[test]
    fn degradation_cliff_when_throughput_collapses() {
        let rungs = vec![
            rung(1000, 1000.0, "ADMISSIBLE", 0.0),
            rung(2000, 400.0, "INADMISSIBLE", 0.0),
        ];
        assert_eq!(degradation_shape(&rungs, Some(0)), "cliff");
    }

    #[test]
    fn degradation_graceful_when_throughput_holds() {
        let rungs = vec![
            rung(1000, 1000.0, "ADMISSIBLE", 0.0),
            rung(2000, 1050.0, "INADMISSIBLE", 0.0),
        ];
        assert_eq!(degradation_shape(&rungs, Some(0)), "graceful");
    }

    #[test]
    fn loopback_targets_are_refused() {
        assert!(target_is_loopback("127.0.0.1:8420"));
        assert!(target_is_loopback("localhost:8420"));
    }

    #[test]
    fn urlencode_escapes_reserved() {
        assert_eq!(urlencode("a b+c@d"), "a+b%2Bc%40d");
        assert_eq!(urlencode("user@hearth.test"), "user%40hearth.test");
    }

    #[test]
    fn parse_authority_adds_default_port() {
        let (auth, host) = parse_authority("http://a.internal/foo").unwrap();
        assert_eq!(auth, "a.internal:80");
        assert_eq!(host, "a.internal");
        let (auth, _) = parse_authority("http://a.internal:8420").unwrap();
        assert_eq!(auth, "a.internal:8420");
    }

    #[test]
    fn parse_status_and_framing() {
        let head =
            "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Type: application/json\r\n\r\n";
        assert_eq!(parse_status(head).unwrap(), 200);
        assert_eq!(parse_body_framing(head), (Some(12), false));
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(parse_body_framing(chunked), (None, true));
    }

    #[test]
    fn read_plane_requires_live_tokens() {
        let handle = SeedHandle {
            admin_token: String::new(),
            realms: vec![SeededRealm {
                realm_id: "r1".into(),
                realm_name: "dev-realm".into(),
                cc_client_id: String::new(),
                cc_client_secret: String::new(),
                users: vec![],
                tokens: vec![],
            }],
        };
        let target = Target {
            authority: "a:80".into(),
            host: "a".into(),
            login_password: String::new(),
        };
        let err = match build_corpus(Plane::Read, &target, &handle, None) {
            Ok(_) => panic!("expected read plane to fail with no live tokens"),
            Err(e) => e,
        };
        assert!(err.contains("no live tokens"), "{err}");
    }

    fn read_handle(cc_client_id: &str, cc_client_secret: &str) -> SeedHandle {
        SeedHandle {
            admin_token: String::new(),
            realms: vec![SeededRealm {
                realm_id: "r1".into(),
                realm_name: "dev-realm".into(),
                cc_client_id: cc_client_id.into(),
                cc_client_secret: cc_client_secret.into(),
                users: vec![],
                tokens: vec![SeededToken {
                    access_token: "tok-1".into(),
                    revoked: false,
                }],
            }],
        }
    }

    #[test]
    fn read_plane_introspects_as_the_confidential_client() {
        let target = Target {
            authority: "a:80".into(),
            host: "a".into(),
            login_password: String::new(),
        };
        let corpus = build_corpus(
            Plane::Read,
            &target,
            &read_handle("cc-1", "cc-secret"),
            None,
        )
        .expect("read corpus builds with cc credentials");
        let introspect = corpus
            .templates
            .iter()
            .find(|t| t.op == "introspect")
            .expect("read plane has an introspect template");
        let req = String::from_utf8(introspect.bytes.clone()).expect("utf8");
        assert!(req.starts_with("POST /introspect "), "{req}");
        assert!(
            req.contains("\"client_id\":\"cc-1\"")
                && req.contains("\"client_secret\":\"cc-secret\""),
            "introspect must authenticate as the confidential client: {req}"
        );
    }

    #[test]
    fn read_plane_errors_without_confidential_client() {
        let target = Target {
            authority: "a:80".into(),
            host: "a".into(),
            login_password: String::new(),
        };
        let err = match build_corpus(Plane::Read, &target, &read_handle("", ""), None) {
            Ok(_) => panic!("read plane must fail without a confidential client"),
            Err(e) => e,
        };
        assert!(err.contains("confidential client"), "{err}");
    }

    #[test]
    fn build_request_is_well_formed_and_appends_in_order() {
        let raw = build_request(
            "POST",
            "/token",
            "a",
            &[("X-Realm-ID", "r1"), ("Content-Type", "application/json")],
            b"{\"k\":\"v\"}",
        );
        let s = String::from_utf8(raw).expect("utf8");
        assert!(s.starts_with("POST /token HTTP/1.1\r\n"), "{s:?}");
        assert!(s.contains("\r\nHost: a\r\n"), "{s:?}");
        assert!(s.contains("\r\nX-Realm-ID: r1\r\n"), "{s:?}");
        assert!(s.contains("\r\nContent-Length: 9\r\n"), "{s:?}");
        assert!(
            s.ends_with("\r\n\r\n{\"k\":\"v\"}"),
            "body must be last: {s:?}"
        );
    }

    fn issuance_target() -> Target {
        Target {
            authority: "a:80".into(),
            host: "a".into(),
            login_password: String::new(),
        }
    }

    #[cfg(feature = "dev-endpoints")]
    #[test]
    fn issuance_plane_mints_over_production_client_credentials_grant() {
        let handle = SeedHandle {
            admin_token: String::new(),
            realms: vec![SeededRealm {
                realm_id: "r1".into(),
                realm_name: "dev-realm".into(),
                cc_client_id: "cc-1".into(),
                cc_client_secret: "cc-secret".into(),
                users: vec![],
                tokens: vec![],
            }],
        };
        let corpus = build_corpus(Plane::Issuance, &issuance_target(), &handle, None)
            .expect("issuance corpus builds with cc credentials");
        let req = String::from_utf8(corpus.templates[0].bytes.clone()).expect("utf8");
        assert!(req.starts_with("POST /token "), "must POST /token: {req}");
        assert!(
            !req.contains("/dev/seed-token"),
            "issuance must not touch the dev-only endpoint: {req}"
        );
        assert!(req.contains("client_credentials"), "{req}");
        assert!(req.contains("cc-1") && req.contains("cc-secret"), "{req}");
        assert!(req.contains("\"scope\":\"openid\""), "{req}");
    }

    #[test]
    fn issuance_plane_errors_without_confidential_client() {
        let handle = SeedHandle {
            admin_token: String::new(),
            realms: vec![SeededRealm {
                realm_id: "r1".into(),
                realm_name: "dev-realm".into(),
                cc_client_id: String::new(),
                cc_client_secret: String::new(),
                users: vec![SeededUser {
                    id: "u1".into(),
                    email: "u1@loadtest.test".into(),
                }],
                tokens: vec![],
            }],
        };
        let err = match build_corpus(Plane::Issuance, &issuance_target(), &handle, None) {
            Ok(_) => panic!("issuance must fail without a confidential client"),
            Err(e) => e,
        };
        assert!(err.contains("client_credentials"), "{err}");
    }

    fn login_target() -> Target {
        Target {
            authority: "a:80".into(),
            host: "a".into(),
            login_password: "hunter2".into(),
        }
    }

    fn login_handle(realm_id: &str, realm_name: &str) -> SeedHandle {
        SeedHandle {
            admin_token: String::new(),
            realms: vec![SeededRealm {
                realm_id: realm_id.into(),
                realm_name: realm_name.into(),
                cc_client_id: String::new(),
                cc_client_secret: String::new(),
                users: vec![SeededUser {
                    id: "u1".into(),
                    email: "user@hearth.test".into(),
                }],
                tokens: vec![],
            }],
        }
    }

    #[test]
    fn login_plane_builds_path_from_realm_name_not_id() {
        let realm_id = "9a35bdcf-0000-4000-8000-000000000000";
        let handle = login_handle(realm_id, "dev-realm");
        let corpus = build_corpus(
            Plane::Login,
            &login_target(),
            &handle,
            Some("csrf-test-token"),
        )
        .expect("login corpus builds with a realm name, password, and csrf token");
        let req = String::from_utf8(corpus.templates[0].bytes.clone()).expect("utf8");
        let request_line = req.lines().next().unwrap_or_default();
        assert_eq!(
            request_line, "POST /ui/realms/dev-realm/login HTTP/1.1",
            "login must POST the name-keyed route, not the id-keyed one"
        );
        assert!(
            !request_line.contains(realm_id),
            "the realm id must never appear in the login path (route is name-keyed): {request_line}"
        );
        assert!(req.contains("password=hunter2"), "{req}");
        assert!(
            req.contains("Cookie: hearth_ui_csrf=csrf-test-token\r\n"),
            "Cookie header with CSRF token missing: {req}"
        );
        assert!(
            req.contains("_csrf=csrf-test-token"),
            "_csrf body field missing: {req}"
        );
    }

    #[test]
    fn login_plane_errors_without_realm_name() {
        let handle = login_handle("9a35bdcf-0000-4000-8000-000000000000", "");
        let err = match build_corpus(Plane::Login, &login_target(), &handle, None) {
            Ok(_) => panic!("login must fail when the handle carries no realm name"),
            Err(e) => e,
        };
        assert!(err.contains("realm_name"), "{err}");
    }

    #[test]
    fn login_plane_embeds_csrf_token_and_cookie_header() {
        let handle = login_handle("r1", "dev-realm");
        let corpus = build_corpus(Plane::Login, &login_target(), &handle, Some("tok-abc-123"))
            .expect("login corpus with csrf token");
        let req = String::from_utf8(corpus.templates[0].bytes.clone()).expect("utf8");
        assert!(
            req.contains("Cookie: hearth_ui_csrf=tok-abc-123\r\n"),
            "Cookie header with CSRF token missing: {req}"
        );
        assert!(
            req.contains("_csrf=tok-abc-123"),
            "_csrf body field missing: {req}"
        );
    }

    #[test]
    fn login_plane_omits_csrf_fields_when_no_token_provided() {
        let handle = login_handle("r1", "dev-realm");
        let corpus = build_corpus(Plane::Login, &login_target(), &handle, None)
            .expect("login corpus without csrf token");
        let req = String::from_utf8(corpus.templates[0].bytes.clone()).expect("utf8");
        assert!(!req.contains("Cookie:"), "unexpected Cookie header: {req}");
        assert!(!req.contains("_csrf="), "unexpected _csrf field: {req}");
    }
}
