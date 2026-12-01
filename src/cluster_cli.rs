//! `hearth cluster members`: the operator's client of the
//! `/admin/cluster/members` routes (`cluster-membership-changes` design
//! decision 1, task 3.7).
//!
//! Each subcommand calls the member at `--url`, which forwards a change to
//! the leader, with the system realm in `X-Realm-ID` and the bearer token
//! from the environment variable `--token-env` names. The token is never
//! printed or logged. `replace` adds the new node as a learner, waits while
//! the leader refuses it as not caught up, and then replaces the dead voter
//! (design decision 6).
//!
//! Exit codes: `0` done; `1` refused or failed, nothing was changed; `2` a
//! local error before any call (no token, a bad `--url` or `--ca-cert`); `3`
//! the outcome of a change is unknown, so the operator reads `list`.

use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use hearth::protocol::error_codes;
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// The members routes; a member's own routes are under it.
const MEMBERS: &str = "/admin/cluster/members";

/// `X-Realm-ID` of every call: the system realm (the nil UUID).
const SYSTEM_REALM: &str = "00000000-0000-0000-0000-000000000000";

/// How long a call may take to connect.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a call may take in all. A member answers a change within a few
/// `cluster.write_timeout_ms` (default 10 s); a call without an answer by
/// then has an unknown outcome.
const CALL_TIMEOUT: Duration = Duration::from_secs(60);

/// How often a wait asks the leader again.
const RETRY_EVERY: Duration = Duration::from_secs(1);

/// How often a wait prints the learner's progress.
const PROGRESS_EVERY: Duration = Duration::from_secs(5);

/// How often an add is sent again while no leader takes it: before an add,
/// a leader whose log was never purged builds a snapshot, which on a large
/// store takes longer than the add's bound (about 44 s for 1M users).
const ADD_RETRY_EVERY: Duration = Duration::from_secs(5);

/// `hearth cluster members` subcommands.
#[derive(Subcommand, Debug)]
pub(crate) enum MembersAction {
    /// Show the voters and learners, each with its address, matched index,
    /// lag and last contact; whether a voter change is joint; and the
    /// retired node IDs.
    List {
        #[command(flatten)]
        endpoint: Endpoint,
    },
    /// Add a node as a learner. It then catches up from the leader; promote
    /// it, or replace a voter with it, once it has.
    ///
    /// Start the node with `cluster.join_existing: true` first: it logs this
    /// command with its node ID and address.
    Add {
        /// The new node's ID. An ID that was ever removed is refused.
        #[arg(long)]
        node_id: u64,
        /// The new node's peer address, `host:port`, as the members dial
        /// it.
        #[arg(long)]
        address: String,
        /// How long to send the add again while no leader takes it
        /// (`HEARTH_CLUSTER_UNAVAILABLE`; the leader may be building a
        /// snapshot for the new learner): `<n>s`, `<n>m` or `<n>h`.
        #[arg(long, default_value = "5m", value_parser = parse_wait)]
        add_wait: Duration,
        #[command(flatten)]
        endpoint: Endpoint,
    },
    /// Make a learner a voter, once it has caught up.
    Promote {
        /// The learner's node ID.
        #[arg(long)]
        node_id: u64,
        /// How long to wait for the learner to catch up: `<n>s`, `<n>m` or
        /// `<n>h`.
        #[arg(long, default_value = "10m", value_parser = parse_wait)]
        wait: Duration,
        #[command(flatten)]
        endpoint: Endpoint,
    },
    /// Remove a voter or a learner. Its node ID is retired for the life of
    /// the cluster.
    Remove {
        /// The member's node ID. The leader cannot be removed; step it down
        /// first.
        #[arg(long)]
        node_id: u64,
        #[command(flatten)]
        endpoint: Endpoint,
    },
    /// Replace a dead voter by a new node: add the new node as a learner
    /// (unless it is one), wait until it has caught up, then swap the two
    /// in one joint change. The dead node's ID is retired.
    Replace {
        /// The node ID of the voter to replace.
        #[arg(long)]
        dead: u64,
        /// The node ID of the new node, started with
        /// `cluster.join_existing: true`.
        #[arg(long)]
        new: u64,
        /// The new node's peer address, `host:port`, as the members dial
        /// it.
        #[arg(long)]
        address: String,
        /// How long to send the add again while no leader takes it
        /// (`HEARTH_CLUSTER_UNAVAILABLE`; the leader may be building a
        /// snapshot for the new learner): `<n>s`, `<n>m` or `<n>h`.
        #[arg(long, default_value = "5m", value_parser = parse_wait)]
        add_wait: Duration,
        /// How long to wait for the new node to catch up: `<n>s`, `<n>m` or
        /// `<n>h`.
        #[arg(long, default_value = "10m", value_parser = parse_wait)]
        wait: Duration,
        #[command(flatten)]
        endpoint: Endpoint,
    },
}

impl MembersAction {
    /// The member to call, and how.
    fn endpoint(&self) -> &Endpoint {
        match self {
            Self::List { endpoint }
            | Self::Add { endpoint, .. }
            | Self::Promote { endpoint, .. }
            | Self::Remove { endpoint, .. }
            | Self::Replace { endpoint, .. } => endpoint,
        }
    }
}

/// The member every subcommand calls, and how.
#[derive(Args, Debug)]
pub(crate) struct Endpoint {
    /// Base URL of any member's HTTP API, such as `https://10.0.0.1:8443`.
    /// A follower forwards a change to the leader.
    #[arg(long)]
    pub(crate) url: String,
    /// Name of the environment variable that holds a system-realm token
    /// with `hearth.admin` (see `hearth admin token`). The token is never
    /// printed.
    #[arg(long)]
    pub(crate) token_env: String,
    /// PEM file of the CA that signed the members' HTTPS certificates.
    /// Without it the Mozilla root CAs are trusted.
    #[arg(long)]
    pub(crate) ca_cert: Option<PathBuf>,
}

/// Parses `--wait`.
fn parse_wait(s: &str) -> Result<Duration, String> {
    let micros = hearth::config::parse_duration_to_micros(s)?;
    u64::try_from(micros)
        .map(Duration::from_micros)
        .map_err(|_| format!("the wait must not be negative: {s}"))
}

/// Runs `hearth cluster members <action>` and answers its exit code. It
/// blocks on HTTP calls and sleeps between them: run it off the async
/// runtime's workers.
pub(crate) fn run(action: MembersAction) -> i32 {
    let endpoint = action.endpoint();
    let api = match HttpApi::connect(
        &endpoint.url,
        &endpoint.token_env,
        endpoint.ca_cert.as_deref(),
    ) {
        Ok(api) => api,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "error: {e}");
            return 2;
        }
    };
    let list_command = list_command(endpoint);
    let (stdout, stderr) = (std::io::stdout(), std::io::stderr());
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    let mut session = Session::new(&api, list_command, &mut out, &mut err);
    let exit = match action {
        MembersAction::List { .. } => session.list(),
        MembersAction::Add {
            node_id,
            address,
            add_wait,
            ..
        } => session.add(node_id, &address, add_wait),
        MembersAction::Promote { node_id, wait, .. } => session.promote(node_id, wait),
        MembersAction::Remove { node_id, .. } => session.remove(node_id),
        MembersAction::Replace {
            dead,
            new,
            address,
            add_wait,
            wait,
            ..
        } => session.replace(dead, new, &address, add_wait, wait),
    };
    exit.code()
}

/// The `list` command for `endpoint`, which an unknown outcome points to.
/// It names the token's variable, never the token.
fn list_command(endpoint: &Endpoint) -> String {
    let mut command = format!(
        "hearth cluster members list --url {} --token-env {}",
        endpoint.url, endpoint.token_env
    );
    if let Some(ca) = &endpoint.ca_cert {
        let _ = write!(command, " --ca-cert {}", ca.display());
    }
    command
}

/// An admin API method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `DELETE`.
    Delete,
}

/// A member's answer: its HTTP status and JSON body (`null` when empty, a
/// string when not JSON).
#[derive(Debug)]
pub(crate) struct Answer {
    /// The HTTP status.
    pub(crate) status: u16,
    /// The body.
    pub(crate) body: Value,
}

/// Why a call has no answer.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The call never reached the member (no connection, no TLS session):
    /// nothing was changed.
    Unreachable(String),
    /// The call may have reached the member, but no answer came back.
    NoAnswer(String),
}

/// The admin API calls a session makes: [`HttpApi`] in production.
pub(crate) trait AdminApi {
    /// Sends `method` to `path` with the JSON `body`, and answers the
    /// member's answer, or why there is none.
    fn send(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Answer, Failure>;
}

/// How a subcommand ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Exit {
    /// The call succeeded.
    Done,
    /// The call was refused or failed; a change was not made.
    Refused,
    /// A change may or may not have been made.
    Unknown,
}

impl Exit {
    /// The process exit code.
    pub(crate) fn code(self) -> i32 {
        match self {
            Self::Done => 0,
            Self::Refused => 1,
            Self::Unknown => 3,
        }
    }
}

/// The admin API over HTTP(S), with the token from the environment.
pub(crate) struct HttpApi {
    /// The HTTP agent: no redirects, statuses as answers, bounded calls.
    agent: ureq::Agent,
    /// `--url` without a trailing `/`.
    base: String,
    /// The bearer token, wiped on drop.
    token: Zeroizing<String>,
}

impl HttpApi {
    /// Reads the token from `token_env`, checks `url`, and trusts the CA
    /// certificates in `ca_cert`, if given.
    pub(crate) fn connect(
        url: &str,
        token_env: &str,
        ca_cert: Option<&Path>,
    ) -> Result<Self, String> {
        let raw = match std::env::var(token_env) {
            Ok(token) => Zeroizing::new(token),
            Err(std::env::VarError::NotPresent) => {
                return Err(format!(
                    "the environment variable {token_env} (--token-env) is not set"
                ))
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!(
                    "the environment variable {token_env} (--token-env) is not valid UTF-8"
                ))
            }
        };
        let token = Zeroizing::new(raw.trim().to_string());
        if token.is_empty() {
            return Err(format!(
                "the environment variable {token_env} (--token-env) is empty"
            ));
        }
        let base = checked_base(url)?;
        let mut tls = ureq::tls::TlsConfig::builder();
        if let Some(path) = ca_cert {
            tls = tls.root_certs(read_roots(path)?);
        }
        let agent = ureq::config::Config::builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(CALL_TIMEOUT))
            .tls_config(tls.build())
            .build()
            .new_agent();
        Ok(Self { agent, base, token })
    }
}

/// `url` without a trailing `/`. It must be `https://`, or `http://` to this
/// host: the token must not cross a network in clear.
fn checked_base(url: &str) -> Result<String, String> {
    let base = url.trim_end_matches('/');
    if base.starts_with("https://") {
        return Ok(base.to_string());
    }
    let Some(rest) = base.strip_prefix("http://") else {
        return Err(
            "--url must start with https:// (or http:// on this host), as in \
             https://10.0.0.1:8443"
                .to_string(),
        );
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host),
    };
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if loopback {
        Ok(base.to_string())
    } else {
        Err(
            "--url must be https:// for a member on another host: the token must not \
             cross a network in clear"
                .to_string(),
        )
    }
}

/// The CA certificates in the PEM file `path`.
fn read_roots(path: &Path) -> Result<ureq::tls::RootCerts, String> {
    let fail = |e: &dyn std::fmt::Display| format!("--ca-cert {}: {e}", path.display());
    let pem = std::fs::read(path).map_err(|e| fail(&e))?;
    let mut certs = Vec::new();
    for item in ureq::tls::parse_pem(&pem) {
        match item {
            Ok(ureq::tls::PemItem::Certificate(cert)) => certs.push(cert),
            Ok(_) => {}
            Err(e) => return Err(fail(&e)),
        }
    }
    if certs.is_empty() {
        return Err(fail(&"no PEM certificate in the file"));
    }
    Ok(ureq::tls::RootCerts::new_with_certs(&certs))
}

impl AdminApi for HttpApi {
    fn send(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Answer, Failure> {
        let url = format!("{}{path}", self.base);
        let bearer = Zeroizing::new(format!("Bearer {}", self.token.as_str()));
        let sent = match method {
            Method::Get => self
                .agent
                .get(&url)
                .header("Authorization", bearer.as_str())
                .header("X-Realm-ID", SYSTEM_REALM)
                .call(),
            Method::Delete => self
                .agent
                .delete(&url)
                .header("Authorization", bearer.as_str())
                .header("X-Realm-ID", SYSTEM_REALM)
                .call(),
            Method::Post => {
                let request = self
                    .agent
                    .post(&url)
                    .header("Authorization", bearer.as_str())
                    .header("X-Realm-ID", SYSTEM_REALM);
                match body {
                    Some(body) => request.send_json(body),
                    None => request.send_empty(),
                }
            }
        };
        let mut response = sent.map_err(|e| failure(&e))?;
        let status = response.status().as_u16();
        let text = response.body_mut().read_to_string().unwrap_or_default();
        let body = serde_json::from_str(&text).unwrap_or_else(|_| {
            let text = text.trim();
            if text.is_empty() {
                Value::Null
            } else {
                Value::String(text.chars().take(200).collect())
            }
        });
        Ok(Answer { status, body })
    }
}

/// Whether a call that failed with `e` never reached the member.
fn failure(e: &ureq::Error) -> Failure {
    use std::io::ErrorKind;
    let unreachable = match e {
        ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::Tls(_)
        | ureq::Error::Rustls(_) => true,
        ureq::Error::Timeout(timeout) => {
            matches!(timeout, ureq::Timeout::Resolve | ureq::Timeout::Connect)
        }
        ureq::Error::Io(io) => matches!(
            io.kind(),
            ErrorKind::ConnectionRefused | ErrorKind::AddrNotAvailable
        ),
        _ => false,
    };
    if unreachable {
        Failure::Unreachable(e.to_string())
    } else {
        Failure::NoAnswer(e.to_string())
    }
}

/// One subcommand's run: the API, the `list` command an unknown outcome
/// points to, where output goes, and how often a wait retries and prints
/// progress.
pub(crate) struct Session<'a> {
    /// The admin API.
    api: &'a dyn AdminApi,
    /// The `list` command for this `--url`.
    list_command: String,
    /// Results and progress.
    out: &'a mut dyn Write,
    /// Refusals and failures.
    err: &'a mut dyn Write,
    /// How often a wait asks the leader again.
    retry_every: Duration,
    /// How often a wait prints progress.
    progress_every: Duration,
    /// How often an add is sent again while no leader takes it.
    add_retry_every: Duration,
}

impl<'a> Session<'a> {
    /// A session that writes results to `out` and refusals to `err`.
    pub(crate) fn new(
        api: &'a dyn AdminApi,
        list_command: String,
        out: &'a mut dyn Write,
        err: &'a mut dyn Write,
    ) -> Self {
        Self {
            api,
            list_command,
            out,
            err,
            retry_every: RETRY_EVERY,
            progress_every: PROGRESS_EVERY,
            add_retry_every: ADD_RETRY_EVERY,
        }
    }

    /// Sets how often a wait retries (an add too) and prints progress.
    #[cfg(test)]
    pub(crate) fn with_pacing(mut self, retry_every: Duration, progress_every: Duration) -> Self {
        self.retry_every = retry_every;
        self.add_retry_every = retry_every;
        self.progress_every = progress_every;
        self
    }

    /// `list`: prints the membership.
    pub(crate) fn list(&mut self) -> Exit {
        match self.call(Method::Get, MEMBERS, None, false) {
            Ok(members) => {
                self.write_members(&members);
                Exit::Done
            }
            Err(exit) => exit,
        }
    }

    /// `add`: adds `node_id` at `address` as a learner, sending the add
    /// again for up to `add_wait` while no leader takes it.
    pub(crate) fn add(&mut self, node_id: u64, address: &str, add_wait: Duration) -> Exit {
        match self.add_learner(node_id, address, add_wait) {
            Ok(record) => {
                let role = record["role"].as_str().unwrap_or("learner");
                let _ = write!(self.out, "Node {node_id} is a {role} at {address}.");
                if role == "learner" {
                    let _ = write!(
                        self.out,
                        " It catches up from the leader; promote it, or replace a voter with \
                         it, once it has."
                    );
                }
                let _ = writeln!(self.out);
                self.write_table(std::slice::from_ref(&record));
                Exit::Done
            }
            Err(exit) => exit,
        }
    }

    /// `promote`: makes the learner `node_id` a voter once it has caught
    /// up, waiting up to `wait`.
    pub(crate) fn promote(&mut self, node_id: u64, wait: Duration) -> Exit {
        let _ = writeln!(
            self.out,
            "Promoting node {node_id} once it has caught up (waiting up to {} s).",
            wait.as_secs()
        );
        let path = format!("{MEMBERS}/{node_id}/promote");
        match self.until_caught_up(node_id, wait, &path, None) {
            Ok(members) => {
                let _ = writeln!(self.out, "Node {node_id} is a voter.");
                self.write_members(&members);
                Exit::Done
            }
            Err(exit) => exit,
        }
    }

    /// `remove`: removes `node_id` and retires its ID.
    pub(crate) fn remove(&mut self, node_id: u64) -> Exit {
        let path = format!("{MEMBERS}/{node_id}");
        match self.call(Method::Delete, &path, None, true) {
            Ok(members) => {
                let _ = writeln!(
                    self.out,
                    "Node {node_id} is removed. Node ID {node_id} is retired: never reuse it or \
                     the data directory of node {node_id}."
                );
                self.write_members(&members);
                Exit::Done
            }
            Err(exit) => exit,
        }
    }

    /// `replace`: adds `new` at `address` as a learner unless it is already
    /// a member there (for up to `add_wait`, as `add`), waits up to `wait`
    /// while the leader refuses it as not caught up, then replaces the voter
    /// `dead` by it (design decision 6).
    pub(crate) fn replace(
        &mut self,
        dead: u64,
        new: u64,
        address: &str,
        add_wait: Duration,
        wait: Duration,
    ) -> Exit {
        let members = match self.call(Method::Get, MEMBERS, None, false) {
            Ok(members) => members,
            Err(exit) => return exit,
        };
        let known = find_member(&members, new)
            .filter(|m| m["address"].as_str() == Some(address))
            .and_then(|m| m["role"].as_str().map(str::to_string));
        let added = if let Some(role) = known {
            let _ = writeln!(
                self.out,
                "Node {new} is already a {role} at {address}; not adding it."
            );
            String::new()
        } else {
            let _ = writeln!(self.out, "Adding node {new} as a learner at {address}.");
            if let Err(exit) = self.add_learner(new, address, add_wait) {
                return exit;
            }
            format!("Node {new} is a learner. ")
        };
        let _ = writeln!(
            self.out,
            "{added}Replacing node {dead} by node {new} once node {new} has caught up (waiting \
             up to {} s).",
            wait.as_secs()
        );
        let path = format!("{MEMBERS}/{dead}/replace");
        let body = json!({"new_node_id": new});
        match self.until_caught_up(new, wait, &path, Some(&body)) {
            Ok(members) => {
                let _ = writeln!(
                    self.out,
                    "Node {dead} is replaced by node {new}. Node ID {dead} is retired: never \
                     reuse it or the data directory of node {dead}."
                );
                self.write_members(&members);
                Exit::Done
            }
            Err(exit) => exit,
        }
    }

    /// Sends one call and answers its body on success. Otherwise reports
    /// the refusal or failure; a `change` that may have been made is
    /// [`Exit::Unknown`].
    fn call(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        change: bool,
    ) -> Result<Value, Exit> {
        match self.api.send(method, path, body) {
            Ok(answer) if is_success(answer.status) => Ok(answer.body),
            Ok(answer) => Err(self.refused(&answer, change)),
            Err(failure) => Err(self.failed(&failure, change)),
        }
    }

    /// POSTs the add of `node_id` at `address`, again every few seconds
    /// for up to `add_wait` while no leader takes it, with one line per
    /// retry. Before an add, a leader whose log was never purged builds a
    /// snapshot, and until it has, the add answers `503`
    /// `HEARTH_CLUSTER_UNAVAILABLE` with nothing changed. Every other answer
    /// ends the add at once.
    fn add_learner(
        &mut self,
        node_id: u64,
        address: &str,
        add_wait: Duration,
    ) -> Result<Value, Exit> {
        let body = json!({"node_id": node_id, "address": address});
        let retry = Retry {
            wait: add_wait,
            every: self.add_retry_every,
            retries: add_retries,
            gave_up: format!("No leader took the add of node {node_id} within"),
            then: "Run the command again to keep waiting.".to_string(),
        };
        self.post_until(MEMBERS, Some(&body), &retry, |session, waited, pause| {
            let _ = writeln!(
                session.out,
                "No leader took the add of node {node_id} yet (HEARTH_CLUSTER_UNAVAILABLE): the \
                 leader may still be building a snapshot for the new learner. Retrying in {} s \
                 ({} s of {} s).",
                pause.as_secs(),
                waited.as_secs(),
                add_wait.as_secs()
            );
        })
    }

    /// POSTs `body` to `path` until the leader no longer refuses `node` as
    /// not caught up, for up to `wait`, printing its progress. Every other
    /// refusal ends the wait at once: no time fixes another cluster, node
    /// ID, build or key-encryption key.
    fn until_caught_up(
        &mut self,
        node: u64,
        wait: Duration,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, Exit> {
        let retry = Retry {
            wait,
            every: self.retry_every,
            retries: is_not_caught_up,
            gave_up: format!("Node {node} did not catch up within"),
            then: format!("Node {node} stays a learner; run the command again to wait longer."),
        };
        let mut reported: Option<Instant> = None;
        self.post_until(path, body, &retry, |session, waited, _| {
            if reported.map_or(true, |at| at.elapsed() >= session.progress_every) {
                session.write_progress(node, waited, wait);
                reported = Some(Instant::now());
            }
        })
    }

    /// POSTs `body` to `path`, again after each answer that
    /// `retry.retries`, for up to `retry.wait`; `before_retry` gets the
    /// time waited and the pause before the next try. A success answers its
    /// body. Any other answer, or a retried one after `retry.wait`, is
    /// reported as a refused change.
    fn post_until(
        &mut self,
        path: &str,
        body: Option<&Value>,
        retry: &Retry,
        mut before_retry: impl FnMut(&mut Self, Duration, Duration),
    ) -> Result<Value, Exit> {
        let start = Instant::now();
        loop {
            let answer = match self.api.send(Method::Post, path, body) {
                Ok(answer) => answer,
                Err(failure) => return Err(self.failed(&failure, true)),
            };
            if is_success(answer.status) {
                return Ok(answer.body);
            }
            if !(retry.retries)(&answer) {
                return Err(self.refused(&answer, true));
            }
            let waited = start.elapsed();
            if waited >= retry.wait {
                let _ = writeln!(self.err, "{} {} s.", retry.gave_up, retry.wait.as_secs());
                let exit = self.refused(&answer, true);
                let _ = writeln!(self.err, "{}", retry.then);
                return Err(exit);
            }
            let pause = retry.every.min(retry.wait.saturating_sub(waited));
            before_retry(self, waited, pause);
            std::thread::sleep(pause);
        }
    }

    /// Prints how far `node` is behind the leader.
    fn write_progress(&mut self, node: u64, waited: Duration, wait: Duration) {
        let progress = match self.api.send(Method::Get, MEMBERS, None) {
            Ok(answer) if is_success(answer.status) => match find_member(&answer.body, node) {
                Some(member) => match member["lag"].as_u64() {
                    Some(1) => "1 entry behind".to_string(),
                    Some(lag) => format!("{lag} entries behind"),
                    None => "not matched yet".to_string(),
                },
                None => "not a member".to_string(),
            },
            _ => "progress unknown".to_string(),
        };
        let _ = writeln!(
            self.out,
            "Waiting for node {node} to catch up: {progress} ({} s of {} s).",
            waited.as_secs(),
            wait.as_secs()
        );
    }

    /// Reports a refused call: its status, code, message and reason. An
    /// unknown outcome of a `change` points to `list`.
    fn refused(&mut self, answer: &Answer, change: bool) -> Exit {
        let body = &answer.body;
        let code = body.get("error_code").and_then(Value::as_str);
        let message = body
            .get("error")
            .and_then(Value::as_str)
            .or_else(|| body.as_str())
            .unwrap_or("no message");
        let mut text = code.map_or_else(String::new, |code| format!("{code}: "));
        text.push_str(message);
        if let Some(reason) = body.get("reason").and_then(Value::as_str) {
            let _ = write!(text, " (reason: {reason})");
        }
        if let Some(node_id) = body.get("node_id").and_then(Value::as_u64) {
            let _ = write!(text, " (node_id: {node_id})");
        }
        let status = answer.status;
        if change && code == Some(error_codes::CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN) {
            let _ = writeln!(self.err, "outcome unknown (HTTP {status}): {text}");
            self.point_to_list();
            return Exit::Unknown;
        }
        let _ = writeln!(self.err, "refused (HTTP {status}): {text}");
        Exit::Refused
    }

    /// Reports a call without an answer.
    fn failed(&mut self, failure: &Failure, change: bool) -> Exit {
        match failure {
            Failure::Unreachable(why) => {
                let nothing = if change { "; nothing was changed" } else { "" };
                let _ = writeln!(self.err, "cannot reach the member: {why}{nothing}");
                Exit::Refused
            }
            Failure::NoAnswer(why) => {
                let _ = writeln!(self.err, "no answer from the member: {why}");
                if change {
                    self.point_to_list();
                    Exit::Unknown
                } else {
                    Exit::Refused
                }
            }
        }
    }

    /// Tells the operator to read the membership before repeating a change
    /// whose outcome is unknown.
    fn point_to_list(&mut self) {
        let _ = writeln!(
            self.err,
            "The change may or may not have been made. Run `{}` to see the membership, then \
             run this command again if the change is not there: a change that already holds \
             is not made twice.",
            self.list_command
        );
    }

    /// Prints a membership body.
    fn write_members(&mut self, members: &Value) {
        match members["leader_id"].as_u64() {
            Some(leader) => {
                let _ = writeln!(self.out, "Leader: node {leader}");
            }
            None => {
                let _ = writeln!(self.out, "Leader: unknown");
            }
        }
        let rows: Vec<Value> = ["voters", "learners"]
            .iter()
            .filter_map(|key| members[*key].as_array())
            .flatten()
            .cloned()
            .collect();
        self.write_table(&rows);
        let joint = if members["joint"].as_bool() == Some(true) {
            let sets: Vec<String> = members["voter_sets"]
                .as_array()
                .map(|sets| sets.iter().map(id_list).collect())
                .unwrap_or_default();
            if sets.is_empty() {
                "yes".to_string()
            } else {
                format!("yes, voters {}", sets.join(" to "))
            }
        } else {
            "no".to_string()
        };
        let _ = writeln!(self.out, "Joint: {joint}");
        let retired = members["retired"]
            .as_array()
            .filter(|ids| !ids.is_empty())
            .map_or_else(
                || "none".to_string(),
                |ids| ids.iter().map(cell).collect::<Vec<_>>().join(", "),
            );
        let _ = writeln!(self.out, "Retired node IDs: {retired}");
        let drift = match members["peers_drift"].as_bool() {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        let _ = writeln!(self.out, "Peers drift on the answering node: {drift}");
    }

    /// Prints member records as a table.
    fn write_table(&mut self, members: &[Value]) {
        const HEADERS: [&str; 6] = ["NODE", "ROLE", "ADDRESS", "MATCHED", "LAG", "LAST CONTACT"];
        let rows: Vec<[String; 6]> = members
            .iter()
            .map(|m| {
                [
                    cell(&m["node_id"]),
                    cell(&m["role"]),
                    cell(&m["address"]),
                    cell(&m["matched_index"]),
                    cell(&m["lag"]),
                    m["last_contact_ms"]
                        .as_u64()
                        .map_or_else(|| "-".to_string(), |ms| format!("{ms} ms")),
                ]
            })
            .collect();
        let mut widths = HEADERS.map(str::len);
        for row in &rows {
            for (width, value) in widths.iter_mut().zip(row) {
                *width = (*width).max(value.chars().count());
            }
        }
        let line = |cells: [&str; 6]| {
            let mut line = String::new();
            for (i, value) in cells.iter().enumerate() {
                if i + 1 == cells.len() {
                    line.push_str(value);
                } else {
                    let _ = write!(line, "{value:<width$}  ", width = widths[i]);
                }
            }
            line
        };
        let _ = writeln!(self.out, "{}", line(HEADERS));
        for row in &rows {
            let _ = writeln!(self.out, "{}", line(row.each_ref().map(String::as_str)));
        }
    }
}

/// A 2xx status.
fn is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

/// Whether `answer` refuses a learner only because it has not caught up,
/// which passes with time.
fn is_not_caught_up(answer: &Answer) -> bool {
    is_refusal(answer, 409, error_codes::CLUSTER_LEARNER_NOT_READY)
        && answer.body.get("reason").and_then(Value::as_str) == Some("not_caught_up")
}

/// Whether an add answered by `answer` is sent again: `503`
/// `HEARTH_CLUSTER_UNAVAILABLE` says no leader took it and nothing was
/// changed, and the leader may still be building a snapshot for the new
/// learner. An unknown outcome, or any refusal, is not.
fn add_retries(answer: &Answer) -> bool {
    is_refusal(answer, 503, error_codes::CLUSTER_UNAVAILABLE)
}

/// Whether `answer` has `status` and the error code `code`.
fn is_refusal(answer: &Answer, status: u16, code: &str) -> bool {
    answer.status == status && answer.body.get("error_code").and_then(Value::as_str) == Some(code)
}

/// What [`Session::post_until`] retries, how long and how often, and what
/// it says when it gives up.
struct Retry {
    /// How long to retry.
    wait: Duration,
    /// The pause between tries.
    every: Duration,
    /// Whether an answer is retried.
    retries: fn(&Answer) -> bool,
    /// The start of the give-up line, before ` <wait> s.`.
    gave_up: String,
    /// The line after the refusal when it gives up.
    then: String,
}

/// The voter or learner record of `node_id` in a membership body.
fn find_member(members: &Value, node_id: u64) -> Option<&Value> {
    ["voters", "learners"]
        .iter()
        .filter_map(|key| members[*key].as_array())
        .flatten()
        .find(|m| m["node_id"].as_u64() == Some(node_id))
}

/// A table cell: `-` for `null`, a string without quotes.
fn cell(value: &Value) -> String {
    match value {
        Value::Null => "-".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A voter set as `[1, 2, 3]`.
fn id_list(set: &Value) -> String {
    let ids: Vec<String> = set
        .as_array()
        .map(|ids| ids.iter().map(cell).collect())
        .unwrap_or_default();
    format!("[{}]", ids.join(", "))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::time::Duration;

    use serde_json::{json, Value};

    use super::*;

    /// Answers each call from a script, in order, and records the calls.
    struct Scripted {
        answers: RefCell<VecDeque<Result<Answer, Failure>>>,
        calls: RefCell<Vec<(Method, String, Option<Value>)>>,
    }

    impl Scripted {
        fn new(answers: Vec<Result<Answer, Failure>>) -> Self {
            Self {
                answers: RefCell::new(answers.into()),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(Method, String, Option<Value>)> {
            self.calls.borrow().clone()
        }
    }

    impl AdminApi for Scripted {
        fn send(
            &self,
            method: Method,
            path: &str,
            body: Option<&Value>,
        ) -> Result<Answer, Failure> {
            self.calls
                .borrow_mut()
                .push((method, path.to_string(), body.cloned()));
            self.answers
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| panic!("no scripted answer for {method:?} {path}"))
        }
    }

    const LIST: &str = "hearth cluster members list --url https://10.0.0.1:8443 --token-env TOKEN";

    /// The add's default bound.
    const ADD_WAIT: Duration = Duration::from_secs(300);

    /// Runs `f` on a session over `api` that does not pause between
    /// retries and reports progress on each one. Returns its exit, stdout
    /// and stderr.
    fn run(api: &Scripted, f: impl FnOnce(&mut Session<'_>) -> Exit) -> (Exit, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = {
            let mut session = Session::new(api, LIST.to_string(), &mut out, &mut err)
                .with_pacing(Duration::ZERO, Duration::ZERO);
            f(&mut session)
        };
        (
            exit,
            String::from_utf8(out).expect("utf-8"),
            String::from_utf8(err).expect("utf-8"),
        )
    }

    fn answer(status: u16, body: Value) -> Result<Answer, Failure> {
        Ok(Answer { status, body })
    }

    fn member(node_id: u64, role: &str, lag: Option<u64>) -> Value {
        json!({
            "node_id": node_id,
            "address": format!("10.0.0.{node_id}:8421"),
            "role": role,
            "matched_index": lag.map(|l| 1000 - l),
            "lag": lag,
            "last_contact_ms": lag.map(|_| 12),
        })
    }

    /// Voters 1, 2 and 3, led by 1, with `learners`.
    fn members(learners: Vec<Value>, retired: &[u64]) -> Value {
        json!({
            "leader_id": 1,
            "voters": [member(1, "voter", Some(0)), member(2, "voter", Some(0)), member(3, "voter", None)],
            "learners": learners,
            "joint": false,
            "voter_sets": [[1, 2, 3]],
            "retired": retired,
            "peers_drift": false,
        })
    }

    fn not_caught_up() -> Result<Answer, Failure> {
        answer(
            409,
            json!({
                "error": "the learner is not ready to become a voter",
                "error_code": "HEARTH_CLUSTER_LEARNER_NOT_READY",
                "reason": "not_caught_up",
            }),
        )
    }

    #[test]
    fn list_prints_the_membership() {
        let api = Scripted::new(vec![answer(
            200,
            members(vec![member(4, "learner", Some(7))], &[5]),
        )]);
        let (exit, out, err) = run(&api, |s| s.list());
        assert_eq!(exit, Exit::Done, "{err}");
        assert_eq!(exit.code(), 0);
        assert_eq!(
            api.calls(),
            [(Method::Get, "/admin/cluster/members".to_string(), None)]
        );
        assert_eq!(
            out,
            "Leader: node 1\n\
             NODE  ROLE     ADDRESS        MATCHED  LAG  LAST CONTACT\n\
             1     voter    10.0.0.1:8421  1000     0    12 ms\n\
             2     voter    10.0.0.2:8421  1000     0    12 ms\n\
             3     voter    10.0.0.3:8421  -        -    -\n\
             4     learner  10.0.0.4:8421  993      7    12 ms\n\
             Joint: no\n\
             Retired node IDs: 5\n\
             Peers drift on the answering node: no\n"
        );
    }

    #[test]
    fn list_shows_a_joint_configuration_and_its_two_voter_sets() {
        let mut body = members(vec![], &[]);
        body["joint"] = json!(true);
        body["voter_sets"] = json!([[1, 2, 3], [1, 2, 4]]);
        body["leader_id"] = Value::Null;
        let api = Scripted::new(vec![answer(200, body)]);
        let (exit, out, _) = run(&api, |s| s.list());
        assert_eq!(exit, Exit::Done);
        assert!(out.starts_with("Leader: unknown\n"), "{out}");
        assert!(
            out.contains("Joint: yes, voters [1, 2, 3] to [1, 2, 4]\n"),
            "{out}"
        );
        assert!(out.contains("Retired node IDs: none\n"), "{out}");
    }

    /// The add command a joining node logs (`join_add_command`) adds it.
    #[test]
    fn add_sends_the_node_id_and_address() {
        let api = Scripted::new(vec![answer(202, member(4, "learner", None))]);
        let (exit, out, err) = run(&api, |s| s.add(4, "10.0.0.4:8421", ADD_WAIT));
        assert_eq!(exit, Exit::Done, "{err}");
        assert_eq!(
            api.calls(),
            [(
                Method::Post,
                "/admin/cluster/members".to_string(),
                Some(json!({"node_id": 4, "address": "10.0.0.4:8421"}))
            )]
        );
        assert!(
            out.starts_with("Node 4 is a learner at 10.0.0.4:8421."),
            "{out}"
        );
        assert!(out.contains("4     learner  10.0.0.4:8421"), "{out}");
    }

    #[test]
    fn a_refusal_prints_its_code_and_message_and_exits_1() {
        let api = Scripted::new(vec![answer(
            409,
            json!({
                "error": "the change would leave fewer voters than now, and fewer than 3",
                "error_code": "HEARTH_CLUSTER_TOO_FEW_VOTERS",
            }),
        )]);
        let (exit, out, err) = run(&api, |s| s.remove(2));
        assert_eq!(exit, Exit::Refused);
        assert_eq!(exit.code(), 1);
        assert_eq!(
            api.calls(),
            [(Method::Delete, "/admin/cluster/members/2".to_string(), None)]
        );
        assert_eq!(out, "");
        assert_eq!(
            err,
            "refused (HTTP 409): HEARTH_CLUSTER_TOO_FEW_VOTERS: the change would leave fewer \
             voters than now, and fewer than 3\n"
        );
    }

    /// A refusal's extra fields (the not-ready reason, the node without
    /// the role) are printed, and an answer without a code still prints
    /// its message.
    #[test]
    fn a_refusal_names_its_reason_or_node() {
        let cases = [
            (
                json!({"error": "not ready", "error_code": "HEARTH_CLUSTER_LEARNER_NOT_READY", "reason": "kek_mismatch"}),
                409,
                "refused (HTTP 409): HEARTH_CLUSTER_LEARNER_NOT_READY: not ready (reason: kek_mismatch)\n",
            ),
            (
                json!({"error": "wrong role", "error_code": "HEARTH_CLUSTER_WRONG_ROLE", "node_id": 9}),
                409,
                "refused (HTTP 409): HEARTH_CLUSTER_WRONG_ROLE: wrong role (node_id: 9)\n",
            ),
            (
                json!({"error": "not in cluster mode"}),
                503,
                "refused (HTTP 503): not in cluster mode\n",
            ),
            (Value::Null, 401, "refused (HTTP 401): no message\n"),
        ];
        for (body, status, expected) in cases {
            let api = Scripted::new(vec![answer(status, body)]);
            let (exit, _, err) = run(&api, |s| s.remove(2));
            assert_eq!(exit, Exit::Refused);
            assert_eq!(err, expected);
        }
    }

    #[test]
    fn an_unknown_outcome_says_so_and_points_to_list() {
        let api = Scripted::new(vec![answer(
            503,
            json!({
                "error": "the membership change was proposed and its outcome is unknown",
                "error_code": "HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN",
            }),
        )]);
        let (exit, _, err) = run(&api, |s| s.promote(4, Duration::from_secs(60)));
        assert_eq!(exit, Exit::Unknown);
        assert_eq!(exit.code(), 3);
        assert!(
            err.starts_with(
                "outcome unknown (HTTP 503): HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN: the \
                 membership change was proposed and its outcome is unknown\n"
            ),
            "{err}"
        );
        assert!(err.contains(&format!("Run `{LIST}`")), "{err}");
    }

    /// A change with no answer may have been made; a member never reached
    /// changed nothing.
    #[test]
    fn no_answer_to_a_change_is_an_unknown_outcome() {
        let api = Scripted::new(vec![Err(Failure::NoAnswer("timed out".to_string()))]);
        let (exit, _, err) = run(&api, |s| s.remove(2));
        assert_eq!(exit, Exit::Unknown);
        assert!(
            err.contains("no answer from the member: timed out"),
            "{err}"
        );
        assert!(err.contains(&format!("Run `{LIST}`")), "{err}");

        let api = Scripted::new(vec![Err(Failure::Unreachable(
            "connection refused".to_string(),
        ))]);
        let (exit, _, err) = run(&api, |s| s.remove(2));
        assert_eq!(exit, Exit::Refused);
        assert_eq!(
            err,
            "cannot reach the member: connection refused; nothing was changed\n"
        );

        let api = Scripted::new(vec![Err(Failure::NoAnswer("timed out".to_string()))]);
        let (exit, _, err) = run(&api, |s| s.list());
        assert_eq!(exit, Exit::Refused, "a list changes nothing");
        assert_eq!(err, "no answer from the member: timed out\n");
    }

    /// Design decision 6: add the new node as a learner, wait while the
    /// leader refuses it as not caught up (with progress), then replace.
    #[test]
    fn replace_adds_the_learner_waits_until_it_caught_up_then_replaces() {
        let done = members(vec![], &[3]);
        let api = Scripted::new(vec![
            answer(200, members(vec![], &[])),
            answer(202, member(4, "learner", None)),
            not_caught_up(),
            answer(200, members(vec![member(4, "learner", None)], &[])),
            not_caught_up(),
            answer(200, members(vec![member(4, "learner", Some(250))], &[])),
            answer(200, done),
        ]);
        let (exit, out, err) = run(&api, |s| {
            s.replace(3, 4, "10.0.0.4:8421", ADD_WAIT, Duration::from_secs(600))
        });
        assert_eq!(exit, Exit::Done, "{err}");
        let replace = (
            Method::Post,
            "/admin/cluster/members/3/replace".to_string(),
            Some(json!({"new_node_id": 4})),
        );
        let list = (Method::Get, "/admin/cluster/members".to_string(), None);
        assert_eq!(
            api.calls(),
            [
                list.clone(),
                (
                    Method::Post,
                    "/admin/cluster/members".to_string(),
                    Some(json!({"node_id": 4, "address": "10.0.0.4:8421"}))
                ),
                replace.clone(),
                list.clone(),
                replace.clone(),
                list,
                replace,
            ]
        );
        let lines: Vec<&str> = out.lines().take(5).collect();
        assert_eq!(
            lines,
            [
                "Adding node 4 as a learner at 10.0.0.4:8421.",
                "Node 4 is a learner. Replacing node 3 by node 4 once node 4 has caught up \
                 (waiting up to 600 s).",
                "Waiting for node 4 to catch up: not matched yet (0 s of 600 s).",
                "Waiting for node 4 to catch up: 250 entries behind (0 s of 600 s).",
                "Node 3 is replaced by node 4. Node ID 3 is retired: never reuse it or the \
                 data directory of node 3.",
            ]
        );
        assert!(out.contains("Retired node IDs: 3\n"), "{out}");
    }

    /// A node that is already a member is not added again.
    #[test]
    fn replace_does_not_add_a_node_that_is_already_a_member() {
        let api = Scripted::new(vec![
            answer(200, members(vec![member(4, "learner", Some(0))], &[])),
            answer(200, members(vec![], &[3])),
        ]);
        let (exit, out, err) = run(&api, |s| {
            s.replace(3, 4, "10.0.0.4:8421", ADD_WAIT, Duration::from_secs(600))
        });
        assert_eq!(exit, Exit::Done, "{err}");
        assert_eq!(api.calls().len(), 2);
        assert!(
            out.starts_with("Node 4 is already a learner at 10.0.0.4:8421; not adding it.\n"),
            "{out}"
        );
    }

    /// Only `not_caught_up` passes with time. A learner that fails its
    /// preflight (another KEK, node ID, cluster or build) is refused at once.
    #[test]
    fn replace_stops_at_once_on_a_learner_that_fails_its_preflight() {
        let api = Scripted::new(vec![
            answer(200, members(vec![member(4, "learner", Some(0))], &[])),
            answer(
                409,
                json!({
                    "error": "the learner is not ready to become a voter",
                    "error_code": "HEARTH_CLUSTER_LEARNER_NOT_READY",
                    "reason": "kek_mismatch",
                }),
            ),
        ]);
        let (exit, _, err) = run(&api, |s| {
            s.replace(3, 4, "10.0.0.4:8421", ADD_WAIT, Duration::from_secs(600))
        });
        assert_eq!(exit, Exit::Refused);
        assert_eq!(api.calls().len(), 2);
        assert!(err.contains("(reason: kek_mismatch)"), "{err}");
    }

    #[test]
    fn replace_gives_up_after_the_wait() {
        let api = Scripted::new(vec![
            answer(200, members(vec![member(4, "learner", Some(900))], &[])),
            not_caught_up(),
        ]);
        let (exit, _, err) = run(&api, |s| {
            s.replace(3, 4, "10.0.0.4:8421", ADD_WAIT, Duration::ZERO)
        });
        assert_eq!(exit, Exit::Refused);
        assert!(
            err.starts_with("Node 4 did not catch up within 0 s.\n"),
            "{err}"
        );
        assert!(err.contains("(reason: not_caught_up)"), "{err}");
    }

    #[test]
    fn promote_waits_until_the_learner_caught_up() {
        let api = Scripted::new(vec![
            not_caught_up(),
            answer(200, members(vec![member(4, "learner", Some(3))], &[])),
            answer(200, members(vec![], &[])),
        ]);
        let (exit, out, err) = run(&api, |s| s.promote(4, Duration::from_secs(60)));
        assert_eq!(exit, Exit::Done, "{err}");
        assert!(
            out.contains("Waiting for node 4 to catch up: 3 entries behind"),
            "{out}"
        );
        assert!(out.contains("Node 4 is a voter.\n"), "{out}");
    }

    fn unavailable() -> Result<Answer, Failure> {
        answer(
            503,
            json!({
                "error": "no leader took the call, or the leader is still building the \
                          snapshot a new learner needs; nothing was changed; retry",
                "error_code": "HEARTH_CLUSTER_UNAVAILABLE",
            }),
        )
    }

    /// Only `503 HEARTH_CLUSTER_UNAVAILABLE` retries an add: the leader may
    /// still be building the snapshot the learner will receive, and nothing
    /// was changed. An unknown outcome, a refusal or a node in single-node
    /// mode does not.
    #[test]
    fn an_add_retries_only_while_no_leader_took_it() {
        let retries = |status: u16, body: Value| add_retries(&Answer { status, body });
        assert!(retries(
            503,
            json!({"error": "x", "error_code": "HEARTH_CLUSTER_UNAVAILABLE"})
        ));
        for (status, body) in [
            (
                503,
                json!({"error": "x", "error_code": "HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN"}),
            ),
            (503, json!({"error": "not in cluster mode"})),
            (
                409,
                json!({"error": "x", "error_code": "HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS"}),
            ),
            (
                409,
                json!({"error": "x", "error_code": "HEARTH_CLUSTER_NODE_ID_USED"}),
            ),
            (
                409,
                json!({"error": "x", "error_code": "HEARTH_CLUSTER_UNAVAILABLE"}),
            ),
            (401, Value::Null),
        ] {
            assert!(!retries(status, body.clone()), "{status} {body}");
        }
    }

    #[test]
    fn add_retries_while_the_leader_may_be_building_a_snapshot() {
        let api = Scripted::new(vec![
            unavailable(),
            unavailable(),
            answer(202, member(4, "learner", None)),
        ]);
        let (exit, out, err) = run(&api, |s| s.add(4, "10.0.0.4:8421", ADD_WAIT));
        assert_eq!(exit, Exit::Done, "{err}");
        assert_eq!(api.calls().len(), 3);
        let retry =
            "No leader took the add of node 4 yet (HEARTH_CLUSTER_UNAVAILABLE): the leader \
                     may still be building a snapshot for the new learner. Retrying in 0 s (0 s \
                     of 300 s).";
        let lines: Vec<&str> = out.lines().take(3).collect();
        assert_eq!(lines[..2], [retry, retry]);
        assert!(
            lines[2].starts_with("Node 4 is a learner at 10.0.0.4:8421."),
            "{out}"
        );
    }

    #[test]
    fn add_gives_up_after_its_wait_and_other_refusals_do_not_retry() {
        let api = Scripted::new(vec![unavailable()]);
        let (exit, _, err) = run(&api, |s| s.add(4, "10.0.0.4:8421", Duration::ZERO));
        assert_eq!(exit, Exit::Refused);
        assert_eq!(
            err,
            "No leader took the add of node 4 within 0 s.\n\
             refused (HTTP 503): HEARTH_CLUSTER_UNAVAILABLE: no leader took the call, or the \
             leader is still building the snapshot a new learner needs; nothing was changed; \
             retry\n\
             Run the command again to keep waiting.\n"
        );

        let api = Scripted::new(vec![answer(
            409,
            json!({"error": "in progress", "error_code": "HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS"}),
        )]);
        let (exit, out, _) = run(&api, |s| s.add(4, "10.0.0.4:8421", ADD_WAIT));
        assert_eq!(exit, Exit::Refused);
        assert_eq!((api.calls().len(), out.as_str()), (1, ""));
    }

    /// The add step of a replace retries the same way.
    #[test]
    fn replace_retries_its_add_while_no_leader_took_it() {
        let api = Scripted::new(vec![
            answer(200, members(vec![], &[])),
            unavailable(),
            answer(202, member(4, "learner", None)),
            answer(200, members(vec![], &[3])),
        ]);
        let (exit, out, err) = run(&api, |s| {
            s.replace(3, 4, "10.0.0.4:8421", ADD_WAIT, Duration::from_secs(600))
        });
        assert_eq!(exit, Exit::Done, "{err}");
        assert_eq!(api.calls().len(), 4);
        let lines: Vec<&str> = out.lines().take(4).collect();
        assert_eq!(lines[0], "Adding node 4 as a learner at 10.0.0.4:8421.");
        assert!(
            lines[1].starts_with("No leader took the add of node 4 yet"),
            "{out}"
        );
        assert!(
            lines[2].starts_with("Node 4 is a learner. Replacing node 3"),
            "{out}"
        );
        assert!(
            lines[3].starts_with("Node 3 is replaced by node 4."),
            "{out}"
        );
    }

    #[test]
    fn connect_reads_the_token_from_the_named_variable() {
        let var = "HEARTH_CLUSTER_CLI_TEST_TOKEN";
        std::env::remove_var(var);
        let Err(e) = HttpApi::connect("https://10.0.0.1:8443", var, None) else {
            panic!("an unset variable must be refused");
        };
        assert_eq!(
            e,
            format!("the environment variable {var} (--token-env) is not set")
        );
        std::env::set_var(var, "  ");
        let Err(e) = HttpApi::connect("https://10.0.0.1:8443", var, None) else {
            panic!("an empty token must be refused");
        };
        assert_eq!(
            e,
            format!("the environment variable {var} (--token-env) is empty")
        );
        std::env::set_var(var, " a-token\n");
        let api = HttpApi::connect("https://10.0.0.1:8443/", var, None)
            .unwrap_or_else(|e| panic!("a valid call: {e}"));
        assert_eq!(api.base, "https://10.0.0.1:8443");
        assert_eq!(api.token.as_str(), "a-token");
        for loopback in [
            "http://127.0.0.1:8420",
            "http://localhost:8420/",
            "http://[::1]:8420",
        ] {
            let api =
                HttpApi::connect(loopback, var, None).unwrap_or_else(|e| panic!("{loopback}: {e}"));
            assert_eq!(api.base, loopback.trim_end_matches('/'));
        }
        let Err(e) = HttpApi::connect("http://10.0.0.1:8443", var, None) else {
            panic!("a token must not cross a network in clear");
        };
        assert_eq!(
            e,
            "--url must be https:// for a member on another host: the token must not cross a \
             network in clear"
        );
        let Err(e) = HttpApi::connect("10.0.0.1:8443", var, None) else {
            panic!("a URL without a scheme must be refused");
        };
        assert_eq!(
            e,
            "--url must start with https:// (or http:// on this host), as in \
             https://10.0.0.1:8443"
        );
        let Err(e) = HttpApi::connect(
            "https://10.0.0.1:8443",
            var,
            Some(std::path::Path::new("/nonexistent/ca.pem")),
        ) else {
            panic!("a missing CA file must be refused");
        };
        assert!(e.starts_with("--ca-cert /nonexistent/ca.pem: "), "{e}");
        std::env::remove_var(var);
    }
}
