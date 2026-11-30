//! Cluster admin HTTP handlers.
//!
//! Implements the operator-facing endpoints that expose the Raft consensus
//! layer to cluster administrators:
//!
//! | Method | Route | Purpose |
//! |--------|-------|---------|
//! | `POST` | `/admin/cluster/bootstrap` | Initialize cluster membership |
//! | `GET`  | `/admin/cluster/status`    | Node role, term, peer health |
//! | `POST` | `/admin/cluster/transfer-leadership` | Graceful leader handoff |
//! | `GET`  | `/admin/cluster/members` | Voters, learners, voter sets, retired IDs |
//! | `POST` | `/admin/cluster/members` | Add a learner (`202`) |
//! | `POST` | `/admin/cluster/members/{node_id}/promote` | Learner to voter |
//! | `DELETE` | `/admin/cluster/members/{node_id}` | Remove a voter or learner; retires its ID |
//! | `POST` | `/admin/cluster/members/{node_id}/replace` | Replace a voter by a learner in one joint change |
//!
//! The `/admin/cluster/members` routes are `cluster-membership-changes`
//! design decision 1. Each call is idempotent on its target state: a call
//! whose target state already holds answers success and changes nothing. A
//! refused call answers `409` (or `503`) with an `error_code`: design
//! decision 7's table, and `HEARTH_CLUSTER_WRONG_ROLE` for a node ID without
//! the role the call acts on.
//!
//! All endpoints require a valid admin token (`hearth.admin` permission) via
//! `Authorization: Bearer <token>` and `X-Realm-ID: <nil-uuid>` headers.
//! The realm ID **must** be the system (nil) realm; tenant-realm tokens are
//! rejected with 403 to prevent privilege escalation (HEA-763).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use openraft::ServerState;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{Actor, AuditAction, AuditEngine, CreateAuditEvent};
use crate::cluster::members::{ChangeOrigin, MemberRole, MemberView, MembersView, MembershipAudit};
use crate::cluster::membership_plan::{MembershipRequest, NotReady, Refusal};
use crate::cluster::{ClusterEngine, ClusterError, MembershipAuditor};
use crate::core::RealmId;
use crate::protocol::http::{extract_cluster_admin_auth, AppState};
use crate::protocol::{audit_log, error_codes};

// ── Bootstrap ─────────────────────────────────────────────────────────────────

/// `POST /admin/cluster/bootstrap`
///
/// Initializes Raft membership from the node's configured `cluster.peers`.
/// Only the designated initialiser, the lowest node ID in that membership,
/// may call it (it also initialises itself at start-up); any other node
/// answers 409 and writes nothing. On an initialised node it writes nothing
/// either, no cluster ID included, and answers 409. A node with
/// `cluster.join_existing` answers 409 too: it never initialises a cluster.
///
/// Returns 503 when the server is running in single-node mode.
pub(crate) async fn admin_cluster_bootstrap(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = extract_cluster_admin_auth(&headers, &state) {
        return e.into_response();
    }

    let Some(cluster) = state.cluster.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "not in cluster mode"})),
        )
            .into_response();
    };

    let members = cluster.initial_members().cloned().unwrap_or_default();

    if let Err(e) = cluster.initialize_cluster(members).await {
        let status = if matches!(
            e,
            ClusterError::AlreadyInitialized(_)
                | ClusterError::NotTheInitialiser { .. }
                | ClusterError::JoinsExisting
        ) {
            StatusCode::CONFLICT
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        return (status, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }

    // Wait up to 3 s for this node to confirm leadership after the election.
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(3);
    loop {
        if let Some(m) = cluster.raft_metrics() {
            if m.current_leader.is_some() {
                break;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
    }

    let node_id = cluster.node_id().unwrap_or(0);
    let (term, leader_id) = cluster.raft_metrics().map_or((0, node_id), |m| {
        (m.current_term, m.current_leader.unwrap_or(node_id))
    });

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "node_id": node_id,
            "term": term,
            "leader_id": leader_id,
        })),
    )
        .into_response()
}

// ── Status ────────────────────────────────────────────────────────────────────

/// `GET /admin/cluster/status`
///
/// Returns the current Raft state for this node: role, term,
/// last-applied log index, and per-peer health. Peer health is derived from
/// the leader's replication map; on a follower all peers show
/// `is_healthy: false` (the follower has no replication state).
/// `peers_drift` is `true` when this node's `cluster.peers` names other
/// voters than its Raft membership (see `ClusterEngine::peers_drift`).
///
/// Returns 503 when the server is running in single-node mode.
pub(crate) async fn admin_cluster_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = extract_cluster_admin_auth(&headers, &state) {
        return e.into_response();
    }

    let Some(cluster) = state.cluster.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "not in cluster mode"})),
        )
            .into_response();
    };

    let Some(metrics) = cluster.raft_metrics() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "raft not initialized"})),
        )
            .into_response();
    };

    let role = match metrics.state {
        ServerState::Leader => "leader",
        ServerState::Follower => "follower",
        ServerState::Candidate => "candidate",
        ServerState::Learner => "learner",
        _ => "unknown",
    };

    let last_applied_index = metrics.last_applied.as_ref().map(|l| l.index);

    let self_id = metrics.id;
    let peers: Vec<serde_json::Value> = metrics
        .membership_config
        .nodes()
        .filter(|(id, _)| **id != self_id)
        .map(|(id, node)| {
            // Replication map is only present on the leader.
            let is_healthy = metrics
                .replication
                .as_ref()
                .map_or(false, |r| r.contains_key(id));
            serde_json::json!({
                "id": id,
                "addr": node.addr,
                "is_healthy": is_healthy,
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "role": role,
            "term": metrics.current_term,
            "last_applied_index": last_applied_index,
            "peers": peers,
            "peers_drift": cluster.peers_drift(),
        })),
    )
        .into_response()
}

// ── Transfer leadership ───────────────────────────────────────────────────────

/// Request body for `POST /admin/cluster/transfer-leadership`.
// A-47: admin request bodies use deny_unknown_fields. Here it also closes the
// task 26.60 hole from the other side: a target sent under any other spelling
// (`targetNodeId`, `target`, `node_id`) is refused with 400 instead of being
// dropped and followed by a step-down that answers 200.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransferLeadershipRequest {
    /// Node the caller wants to become leader.
    ///
    /// **Not supported; a request that sets it is refused with 422** (task
    /// 26.60). openraft 0.9.25 has no targeted-transfer API, so the winner of
    /// the election this node stands down from is whichever voter's timer
    /// fires first. Accepting the field and stepping down anyway would report
    /// success for a request the server did not carry out. The field stays in
    /// the schema so its refusal names the reason (422) rather than the
    /// generic unknown-field 400 every other key gets; `null` is treated as
    /// absent.
    pub target_node_id: Option<u64>,
}

/// Error returned when a caller names a `target_node_id`.
pub(crate) const TARGETED_TRANSFER_UNSUPPORTED: &str =
    "targeted leadership transfer is not supported: the Raft library Hearth pins (openraft \
     0.9.25) cannot hand leadership to a chosen node. Omit target_node_id to step this node \
     down; the response's new_leader_id reports which voter won the election";

/// `POST /admin/cluster/transfer-leadership`
///
/// Steps this node down so another voter takes over. This node must be the
/// current leader; returns 409 otherwise.
///
/// This is a **step-down, not a targeted transfer.** openraft 0.9.25 exposes
/// no API for handing leadership to a chosen peer (`Trigger::transfer_leader`
/// arrived in 0.10). A body naming a `target_node_id` is therefore refused
/// with **422** before anything is changed, rather than answered with a
/// step-down to whichever voter happens to win, and any other body field is
/// refused with **400**. The response reports the winner in `new_leader_id`
/// (plus the deprecated, always-`false` `exact_target`).
///
/// Why no targeted transfer can be built from the 0.9.25 public API: asking
/// the target to `trigger().elect()` fails while the followers' leader
/// leases are live (`Engine::handle_vote_req` rejects every vote inside the
/// lease), and once the leases lapse every other follower's election timer
/// races the target's. Only suppressing elections cluster-wide would make the
/// outcome deterministic, and a lost "re-enable" would leave a voter that can
/// never stand again.
///
/// **Availability note:** this deliberately lets the followers' leader leases
/// expire, so the cluster is without a leader for
/// `leader_lease + election_timeout` — 4.5–6 s under Hearth's Raft config —
/// and writes fail with `NoLeader`/`NotLeader` throughout. Do not call it
/// during a write burst. The call itself waits up to 20 s (task 26.57; the
/// previous 5 s bound was *below* openraft's own floor, so it reported
/// failure on transfers that were about to succeed).
///
/// Returns 503 when the server is running in single-node mode.
pub(crate) async fn admin_cluster_transfer_leadership(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    // Use Bytes (no content-type check) so auth/cluster checks fire before
    // body parsing — otherwise Json<T> returns 415 before the handler runs.
    raw: axum::body::Bytes,
) -> Response {
    if let Err(e) = extract_cluster_admin_auth(&headers, &state) {
        return e.into_response();
    }

    let body: TransferLeadershipRequest = if raw.is_empty() {
        TransferLeadershipRequest {
            target_node_id: None,
        }
    } else {
        match serde_json::from_slice(&raw) {
            Ok(b) => b,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": e.to_string()})),
                )
                    .into_response();
            }
        }
    };

    // Refuse a named target before touching Raft: the step-down below cannot
    // choose its winner, so going ahead would report success for a request
    // the server did not carry out (task 26.60).
    if body.target_node_id.is_some() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": TARGETED_TRANSFER_UNSUPPORTED})),
        )
            .into_response();
    }

    let Some(cluster) = state.cluster.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "not in cluster mode"})),
        )
            .into_response();
    };

    match cluster.transfer_leadership().await {
        Ok(new_leader_id) => (StatusCode::OK, Json(step_down_body(new_leader_id))).into_response(),
        Err(ClusterError::NotLeader { .. }) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "this node is not the leader"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// JSON body of a successful `POST /admin/cluster/transfer-leadership`.
///
/// `exact_target` is **deprecated** and always `false`. 1.0.0 documented the
/// body as `{new_leader_id, exact_target}`, and dropping a documented field is
/// a breaking change under VERSIONING.md, so it stays until 2.0. It is still
/// accurate: a request naming a target is refused with 422 and never gets
/// here, so no request reaching this body had its target matched.
fn step_down_body(new_leader_id: u64) -> serde_json::Value {
    serde_json::json!({ "new_leader_id": new_leader_id, "exact_target": false })
}

// ── Members ───────────────────────────────────────────────────────────────────

/// Request body for `POST /admin/cluster/members`.
// A-47: admin request bodies use deny_unknown_fields.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddMemberRequest {
    /// The new node's `cluster.node_id`.
    pub node_id: u64,
    /// The new node's peer address, `host:port`, as the members dial it.
    pub address: String,
}

/// Request body for `POST /admin/cluster/members/{node_id}/replace`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplaceMemberRequest {
    /// The learner that takes the replaced voter's place.
    pub new_node_id: u64,
}

/// `GET /admin/cluster/members`
///
/// The membership as the leader sees it: voters and learners, each with its
/// address, matched index, lag and last contact; whether a voter change is
/// joint, and its voter sets; the retired IDs; and `peers_drift`.
pub(crate) async fn admin_cluster_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let (_, cluster) = match members_cluster(&state, &headers) {
        Ok(checked) => checked,
        Err(resp) => return resp,
    };
    match cluster.members().await {
        Ok(view) => (StatusCode::OK, Json(members_body(&view, cluster))).into_response(),
        Err(e) => membership_error(&e),
    }
}

/// `POST /admin/cluster/members`
///
/// Adds a learner (`add_learner(.., blocking: false)`): answers `202` with
/// its member record once the entry that adds it commits; it then catches
/// up. An add of a member at the same address answers the same.
pub(crate) async fn admin_cluster_add_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    // Bytes, so the auth and cluster checks answer before the body parse.
    raw: axum::body::Bytes,
) -> Response {
    let (caller, cluster) = match members_cluster(&state, &headers) {
        Ok(checked) => checked,
        Err(resp) => return resp,
    };
    let body: AddMemberRequest = match parse_body(&raw) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    if !is_peer_address(&body.address) {
        return bad_request(
            "address must be host:port with a port from 1 to 65535 (an IPv6 address in \
             brackets), as the members dial it",
        );
    }
    let node_id = body.node_id;
    let request = MembershipRequest::Add {
        node_id,
        addr: body.address.clone(),
    };
    match cluster.change_members(request, &caller).await {
        Ok((_, view)) => {
            let record = view.member(node_id).cloned().unwrap_or(MemberView {
                node_id,
                address: body.address,
                role: MemberRole::Learner,
                matched_index: None,
                lag: None,
                last_contact_ms: None,
            });
            (StatusCode::ACCEPTED, Json(member_body(&record))).into_response()
        }
        Err(e) => membership_error(&e),
    }
}

/// `POST /admin/cluster/members/{node_id}/promote`
///
/// Makes a caught-up learner a voter; answers `200` with the membership
/// once the uniform configuration commits. A voter answers the same.
pub(crate) async fn admin_cluster_promote_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> Response {
    member_change(&state, &headers, &node_id, |node_id| {
        Ok(MembershipRequest::Promote { node_id })
    })
    .await
}

/// `DELETE /admin/cluster/members/{node_id}`
///
/// Removes a voter or a learner and retires its ID for the life of the
/// cluster; answers `200` with the membership once the change commits. A
/// retired ID answers the same.
pub(crate) async fn admin_cluster_remove_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> Response {
    member_change(&state, &headers, &node_id, |node_id| {
        Ok(MembershipRequest::Remove { node_id })
    })
    .await
}

/// `POST /admin/cluster/members/{node_id}/replace`
///
/// Replaces the voter `node_id` by the caught-up learner `new_node_id` in
/// one joint change and retires `node_id`; answers `200` with the
/// membership once the uniform configuration commits.
pub(crate) async fn admin_cluster_replace_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    raw: axum::body::Bytes,
) -> Response {
    member_change(&state, &headers, &node_id, |dead| {
        let body: ReplaceMemberRequest = parse_body(&raw)?;
        Ok(MembershipRequest::Replace {
            dead,
            new: body.new_node_id,
        })
    })
    .await
}

/// Runs the change `request` builds from the path's node ID, after the
/// auth and cluster checks, and answers the membership after it.
async fn member_change(
    state: &AppState,
    headers: &HeaderMap,
    node_id: &str,
    request: impl FnOnce(u64) -> Result<MembershipRequest, Response>,
) -> Response {
    let (caller, cluster) = match members_cluster(state, headers) {
        Ok(checked) => checked,
        Err(resp) => return resp,
    };
    let Ok(node_id) = node_id.parse::<u64>() else {
        return bad_request("node_id must be a non-negative integer");
    };
    let request = match request(node_id) {
        Ok(request) => request,
        Err(resp) => return resp,
    };
    match cluster.change_members(request, &caller).await {
        Ok((_, view)) => (StatusCode::OK, Json(members_body(&view, cluster))).into_response(),
        Err(e) => membership_error(&e),
    }
}

/// The checks every members route makes first: a system-realm admin
/// (`403` otherwise, even on a single node), then cluster mode (`503`).
/// Answers the admin's user ID, the caller a change is audited under, and
/// the cluster engine.
fn members_cluster<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
) -> Result<(String, &'a Arc<ClusterEngine>), Response> {
    let auth = extract_cluster_admin_auth(headers, state).map_err(IntoResponse::into_response)?;
    let cluster = state.cluster.as_ref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "not in cluster mode"})),
        )
            .into_response()
    })?;
    Ok((auth.user_id.as_uuid().to_string(), cluster))
}

/// The largest members request body, in bytes. A body holds a node ID and
/// at most a peer address (255 bytes or fewer), so 1 KiB leaves room for
/// whitespace and nothing more.
const MEMBERS_BODY_LIMIT: usize = 1024;

/// Parses a JSON request body of at most [`MEMBERS_BODY_LIMIT`] bytes
/// (`413` otherwise), or answers `400`.
fn parse_body<T: DeserializeOwned>(raw: &[u8]) -> Result<T, Response> {
    if raw.len() > MEMBERS_BODY_LIMIT {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "request body too large"})),
        )
            .into_response());
    }
    serde_json::from_slice(raw).map_err(|e| bad_request(&e.to_string()))
}

/// A `400` with `HEARTH_INVALID_INPUT`.
fn bad_request(error: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": error, "error_code": error_codes::INVALID_INPUT})),
    )
        .into_response()
}

/// Whether `addr` is a peer address the members can dial: `host:port`, the
/// port from 1 to 65535, an IPv6 host in brackets.
fn is_peer_address(addr: &str) -> bool {
    if addr.len() > 255
        || addr
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '@')
    {
        return false;
    }
    let Some((host, port)) = addr.rsplit_once(':') else {
        return false;
    };
    let host_ok = match host.strip_prefix('[') {
        Some(inner) => inner
            .strip_suffix(']')
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok()),
        None => !host.is_empty() && !host.contains(':'),
    };
    host_ok && port.parse::<u16>().is_ok_and(|p| p != 0)
}

/// Records each committed membership change in the system realm's audit
/// log (`cluster-membership-changes` task 3.3). [`AppState::with_cluster`]
/// installs one on the engine it attaches, so the node records the changes
/// it makes as the leader, whichever node took the operator's call.
pub(crate) struct ClusterMemberAudit {
    audit: Arc<dyn AuditEngine>,
}

impl ClusterMemberAudit {
    /// An auditor that appends to `audit`.
    pub(crate) fn new(audit: Arc<dyn AuditEngine>) -> Self {
        Self { audit }
    }
}

impl MembershipAuditor for ClusterMemberAudit {
    /// Appends the event best-effort ([`audit_log::record`]): the change has
    /// committed, so a lost event is logged at the severity its action's
    /// failure policy gives, and the call still answers success.
    fn record(&self, change: &MembershipAudit) {
        audit_log::record(&*self.audit, &member_audit_event(change));
    }
}

/// The system-realm audit event of a committed membership change: actor
/// the caller's user ID, resource the node it changed (for a replace, the
/// replaced voter), metadata the node IDs, the address of an added node,
/// and the log index of the entry that committed last.
///
/// A change the leader finished for a previous leader (design decision 8)
/// has no caller: its actor is the system ([`Actor::System`], as for other
/// system-initiated events), and its metadata adds `voters`, the voter set
/// the finishing entry committed.
fn member_audit_event(change: &MembershipAudit) -> CreateAuditEvent {
    let log_index = change.log_index;
    let (action, node_id, mut metadata) = match &change.request {
        MembershipRequest::Add { node_id, addr } => (
            AuditAction::ClusterMemberAdded,
            *node_id,
            json!({"node_id": node_id, "address": addr, "log_index": log_index}),
        ),
        MembershipRequest::Promote { node_id } => (
            AuditAction::ClusterMemberPromoted,
            *node_id,
            json!({"node_id": node_id, "log_index": log_index}),
        ),
        MembershipRequest::Remove { node_id } => (
            AuditAction::ClusterMemberRemoved,
            *node_id,
            json!({"node_id": node_id, "log_index": log_index}),
        ),
        MembershipRequest::Replace { dead, new } => (
            AuditAction::ClusterMemberReplaced,
            *dead,
            json!({"node_id": dead, "new_node_id": new, "log_index": log_index}),
        ),
    };
    let actor = match &change.origin {
        ChangeOrigin::Call { caller } => caller.clone(),
        ChangeOrigin::Finisher { voters } => {
            metadata["voters"] = json!(voters);
            Actor::System.label()
        }
    };
    CreateAuditEvent {
        realm_id: RealmId::new(uuid::Uuid::nil()),
        actor,
        action,
        resource_type: "cluster_member".to_string(),
        resource_id: node_id.to_string(),
        metadata: Some(metadata),
    }
}

/// The JSON body of `GET /admin/cluster/members`, and of a promote, remove
/// or replace. `peers_drift` is the answering node's own.
fn members_body(view: &MembersView, cluster: &ClusterEngine) -> Value {
    json!({
        "leader_id": view.leader_id,
        "voters": view.voters.iter().map(member_body).collect::<Vec<_>>(),
        "learners": view.learners.iter().map(member_body).collect::<Vec<_>>(),
        "joint": view.is_joint(),
        "voter_sets": view.voter_sets,
        "retired": view.retired,
        "peers_drift": cluster.peers_drift(),
    })
}

/// The JSON member record: in the membership body, and the `202` of an add.
fn member_body(member: &MemberView) -> Value {
    json!({
        "node_id": member.node_id,
        "address": member.address,
        "role": match member.role {
            MemberRole::Voter => "voter",
            MemberRole::Learner => "learner",
        },
        "matched_index": member.matched_index,
        "lag": member.lag,
        "last_contact_ms": member.last_contact_ms,
    })
}

/// The answer to a membership call that failed.
fn membership_error(e: &ClusterError) -> Response {
    let (status, body) = match e {
        ClusterError::MembershipRefused(refusal) => refusal_answer(*refusal),
        ClusterError::MembershipOutcomeUnknown { reason } => (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": format!(
                    "the membership change was proposed and its outcome is unknown ({reason}); \
                     read GET /admin/cluster/members before retrying"
                ),
                "error_code": error_codes::CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN,
            }),
        ),
        other => (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": other.to_string(), "error_code": error_codes::CLUSTER_UNAVAILABLE}),
        ),
    };
    (status, Json(body)).into_response()
}

/// The status and JSON body of a refused membership call (design decision
/// 7's table; `HEARTH_CLUSTER_WRONG_ROLE` for [`Refusal::WrongRole`]).
fn refusal_answer(refusal: Refusal) -> (StatusCode, Value) {
    use error_codes as c;
    let conflict = |code: &str, error: &str| {
        (
            StatusCode::CONFLICT,
            json!({"error": error, "error_code": code}),
        )
    };
    match refusal {
        Refusal::Unavailable | Refusal::NotLeader { .. } => (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": "no leader took the call, or the leader is still building the \
                          snapshot a new learner needs; nothing was changed; retry",
                "error_code": c::CLUSTER_UNAVAILABLE,
            }),
        ),
        Refusal::InProgress => conflict(
            c::CLUSTER_MEMBERSHIP_IN_PROGRESS,
            "another membership change is in progress: an uncommitted membership entry, a \
             joint configuration, or another call on the node",
        ),
        Refusal::TooFewVoters => conflict(
            c::CLUSTER_TOO_FEW_VOTERS,
            "the change would leave fewer voters than now, and fewer than 3",
        ),
        Refusal::NoQuorumAfterChange => conflict(
            c::CLUSTER_NO_QUORUM_AFTER_CHANGE,
            "the new voter set, or the joint configuration, has no majority among the voters \
             that recently acknowledged the leader",
        ),
        Refusal::NodeIdUsed => conflict(
            c::CLUSTER_NODE_ID_USED,
            "the node ID is a member at another address, or it was removed; a removed ID is \
             never reused",
        ),
        Refusal::AddressInUse => {
            conflict(c::CLUSTER_ADDRESS_IN_USE, "another member has this address")
        }
        Refusal::LearnerNotReady(reason) => (
            StatusCode::CONFLICT,
            json!({
                "error": "the learner is not ready to become a voter",
                "error_code": c::CLUSTER_LEARNER_NOT_READY,
                "reason": not_ready_reason(reason),
            }),
        ),
        Refusal::TargetIsLeader => conflict(
            c::CLUSTER_TARGET_IS_LEADER,
            "the node is the leader; step it down first (POST /admin/cluster/transfer-leadership)",
        ),
        Refusal::WrongRole { node_id } => (
            StatusCode::CONFLICT,
            json!({
                "error": format!(
                    "node {node_id} does not have the role this call acts on: promote needs a \
                     learner, remove a member, and replace a voter and a learner to take its place"
                ),
                "error_code": c::CLUSTER_WRONG_ROLE,
                "node_id": node_id,
            }),
        ),
    }
}

/// The `reason` of a `HEARTH_CLUSTER_LEARNER_NOT_READY` answer.
fn not_ready_reason(reason: NotReady) -> &'static str {
    match reason {
        NotReady::NotCaughtUp => "not_caught_up",
        NotReady::WrongNodeId => "wrong_node_id",
        NotReady::WrongCluster => "wrong_cluster",
        NotReady::BuildMismatch => "build_mismatch",
        NotReady::KekMismatch => "kek_mismatch",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_down_body_keeps_the_documented_exact_target_field() {
        // 1.0.0 documented the 200 body as `{new_leader_id, exact_target}`
        // (VERSIONING.md: dropping a documented response field is breaking).
        // Every request reaching the 200 path names no target, so the field
        // is always `false` — deprecated, but still present.
        assert_eq!(
            step_down_body(2),
            serde_json::json!({ "new_leader_id": 2, "exact_target": false })
        );
    }

    #[test]
    fn transfer_request_refuses_unknown_fields() {
        // A-47: a target under any other spelling must not be dropped
        // silently and then followed by a step-down (task 26.60).
        for body in [
            r#"{"targetNodeId": 2}"#,
            r#"{"target": 2}"#,
            r#"{"node_id": 2}"#,
        ] {
            let err = serde_json::from_str::<TransferLeadershipRequest>(body)
                .expect_err(&format!("{body} must be refused"));
            assert!(
                err.to_string().contains("unknown field"),
                "{body}: expected an unknown-field error, got {err}"
            );
        }
        let ok: TransferLeadershipRequest =
            serde_json::from_str(r#"{"target_node_id": null}"#).expect("known field");
        assert_eq!(ok.target_node_id, None);
    }
    /// Each refusal answers decision 7's status and code; a node ID without
    /// the role answers `409` `HEARTH_CLUSTER_WRONG_ROLE` naming it; a
    /// learner that is not ready names the failed check.
    #[test]
    fn each_refusal_answers_its_status_and_code() {
        let cases = [
            (Refusal::Unavailable, 503, "HEARTH_CLUSTER_UNAVAILABLE"),
            (
                Refusal::NotLeader { leader_id: 2 },
                503,
                "HEARTH_CLUSTER_UNAVAILABLE",
            ),
            (
                Refusal::InProgress,
                409,
                "HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS",
            ),
            (Refusal::TooFewVoters, 409, "HEARTH_CLUSTER_TOO_FEW_VOTERS"),
            (
                Refusal::NoQuorumAfterChange,
                409,
                "HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE",
            ),
            (Refusal::NodeIdUsed, 409, "HEARTH_CLUSTER_NODE_ID_USED"),
            (Refusal::AddressInUse, 409, "HEARTH_CLUSTER_ADDRESS_IN_USE"),
            (
                Refusal::LearnerNotReady(NotReady::KekMismatch),
                409,
                "HEARTH_CLUSTER_LEARNER_NOT_READY",
            ),
            (
                Refusal::TargetIsLeader,
                409,
                "HEARTH_CLUSTER_TARGET_IS_LEADER",
            ),
            (
                Refusal::WrongRole { node_id: 7 },
                409,
                "HEARTH_CLUSTER_WRONG_ROLE",
            ),
        ];
        for (refusal, status, code) in cases {
            let (got, body) = refusal_answer(refusal);
            assert_eq!(got.as_u16(), status, "{refusal:?}");
            assert_eq!(body["error_code"], code, "{refusal:?}");
            assert!(body["error"].is_string(), "{refusal:?}");
        }
        assert_eq!(
            refusal_answer(Refusal::WrongRole { node_id: 7 }).1["node_id"],
            7
        );
        for (reason, text) in [
            (NotReady::NotCaughtUp, "not_caught_up"),
            (NotReady::WrongNodeId, "wrong_node_id"),
            (NotReady::WrongCluster, "wrong_cluster"),
            (NotReady::BuildMismatch, "build_mismatch"),
            (NotReady::KekMismatch, "kek_mismatch"),
        ] {
            let (_, body) = refusal_answer(Refusal::LearnerNotReady(reason));
            assert_eq!(body["reason"], text, "{reason:?}");
        }
    }

    /// 3.3: each committed change becomes one system-realm event naming the
    /// caller and the node it changed; a replace names the dead node and
    /// its replacement.
    #[test]
    fn each_committed_change_becomes_one_system_realm_audit_event() {
        let caller = "0190d6b6-5e2c-7c3e-8a51-4f2f3d9a1b2c";
        let event = |request| {
            member_audit_event(&MembershipAudit {
                origin: ChangeOrigin::Call {
                    caller: caller.to_string(),
                },
                request,
                log_index: 17,
            })
        };
        let cases = [
            (
                MembershipRequest::Add {
                    node_id: 4,
                    addr: "10.0.0.4:8421".to_string(),
                },
                AuditAction::ClusterMemberAdded,
                "4",
                json!({"node_id": 4, "address": "10.0.0.4:8421", "log_index": 17}),
            ),
            (
                MembershipRequest::Promote { node_id: 4 },
                AuditAction::ClusterMemberPromoted,
                "4",
                json!({"node_id": 4, "log_index": 17}),
            ),
            (
                MembershipRequest::Remove { node_id: 4 },
                AuditAction::ClusterMemberRemoved,
                "4",
                json!({"node_id": 4, "log_index": 17}),
            ),
            (
                MembershipRequest::Replace { dead: 2, new: 5 },
                AuditAction::ClusterMemberReplaced,
                "2",
                json!({"node_id": 2, "new_node_id": 5, "log_index": 17}),
            ),
        ];
        for (request, action, resource_id, metadata) in cases {
            let got = event(request);
            assert_eq!(got.realm_id, RealmId::new(uuid::Uuid::nil()));
            assert_eq!(got.actor, caller);
            assert_eq!(got.action, action);
            assert_eq!(got.resource_type, "cluster_member");
            assert_eq!(got.resource_id, resource_id);
            assert_eq!(got.metadata, Some(metadata));
        }
    }

    /// Owner decision 2026-11-30 (design decision 8): a change the next
    /// leader finished has no caller. Its event names the system as the
    /// actor, as other system-initiated events do, and the voter set the
    /// finishing entry committed.
    #[test]
    fn a_finished_change_is_audited_with_the_system_as_actor_and_its_voters() {
        let event = member_audit_event(&MembershipAudit {
            origin: ChangeOrigin::Finisher {
                voters: std::collections::BTreeSet::from([1, 3, 4]),
            },
            request: MembershipRequest::Replace { dead: 2, new: 4 },
            log_index: 21,
        });
        assert_eq!(event.realm_id, RealmId::new(uuid::Uuid::nil()));
        assert_eq!(event.actor, crate::audit::Actor::System.label());
        assert_eq!(event.actor, "system");
        assert_eq!(event.action, AuditAction::ClusterMemberReplaced);
        assert_eq!(event.resource_type, "cluster_member");
        assert_eq!(event.resource_id, "2");
        assert_eq!(
            event.metadata,
            Some(json!({
                "node_id": 2,
                "new_node_id": 4,
                "log_index": 21,
                "voters": [1, 3, 4],
            }))
        );
    }

    #[test]
    fn a_peer_address_is_host_and_port() {
        for good in [
            "10.0.0.4:8421",
            "node-4.internal:8421",
            "[fd00::4]:8421",
            "localhost:1",
        ] {
            assert!(is_peer_address(good), "{good} was refused");
        }
        for bad in [
            "",
            "10.0.0.4",
            "10.0.0.4:",
            "10.0.0.4:0",
            "10.0.0.4:65536",
            ":8421",
            "fd00::4:8421",
            "[not-ipv6]:8421",
            "https://10.0.0.4:8421",
            "10.0.0.4 :8421",
            "user@10.0.0.4:8421",
        ] {
            assert!(!is_peer_address(bad), "{bad} was accepted");
        }
    }

    #[test]
    fn a_member_record_names_its_role_and_keeps_unknown_progress_null() {
        let record = member_body(&MemberView {
            node_id: 4,
            address: "10.0.0.4:8421".to_string(),
            role: MemberRole::Learner,
            matched_index: None,
            lag: None,
            last_contact_ms: None,
        });
        assert_eq!(
            record,
            json!({
                "node_id": 4,
                "address": "10.0.0.4:8421",
                "role": "learner",
                "matched_index": null,
                "lag": null,
                "last_contact_ms": null,
            })
        );
    }
}
