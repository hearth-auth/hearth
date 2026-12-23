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

pub(crate) async fn admin_cluster_bootstrap(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = extract_cluster_admin_auth(&headers, &state).await {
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
                | ClusterError::PeerDataDiffers { .. }
        ) {
            StatusCode::CONFLICT
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        return (status, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }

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

pub(crate) async fn admin_cluster_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = extract_cluster_admin_auth(&headers, &state).await {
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
        ServerState::Shutdown => "unknown",
    };

    let last_applied_index = metrics.last_applied.as_ref().map(|l| l.index);

    let self_id = metrics.id;
    let peers: Vec<serde_json::Value> = metrics
        .membership_config
        .nodes()
        .filter(|(id, _)| **id != self_id)
        .map(|(id, node)| {
            let is_healthy = metrics
                .replication
                .as_ref()
                .is_some_and(|r| r.contains_key(id));
            serde_json::json!({
                "id": id,
                "addr": node.addr,
                "is_healthy": is_healthy,
            })
        })
        .collect();

    let differences = cluster.settings_differ();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "role": role,
            "term": metrics.current_term,
            "last_applied_index": last_applied_index,
            "peers": peers,
            "peers_drift": cluster.peers_drift(),
            "config_not_applied": state.config_status.not_applied(),
            "config_differs": cluster.config_differs().then_some(crate::cluster::CONFIG_DIFFERS_WAY_OUT),
            "settings_not_ready": differences.not_ready,
            "settings_differ": differences.named,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransferLeadershipRequest {
    pub target_node_id: Option<u64>,
}

pub(crate) const TARGETED_TRANSFER_UNSUPPORTED: &str =
    "targeted leadership transfer is not supported: the Raft library Hearth pins (openraft \
     0.9.25) cannot hand leadership to a chosen node. Omit target_node_id to step this node \
     down; the response's new_leader_id reports which voter won the election";

pub(crate) async fn admin_cluster_transfer_leadership(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    raw: axum::body::Bytes,
) -> Response {
    if let Err(e) = extract_cluster_admin_auth(&headers, &state).await {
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

    step_down_answer(cluster.transfer_leadership().await)
}

fn step_down_answer(outcome: Result<u64, ClusterError>) -> Response {
    match outcome {
        Ok(new_leader_id) => (StatusCode::OK, Json(step_down_body(new_leader_id))).into_response(),
        Err(ClusterError::NotLeader { .. }) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "this node is not the leader"})),
        )
            .into_response(),
        Err(e @ ClusterError::StepDownInProgress) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

fn step_down_body(new_leader_id: u64) -> serde_json::Value {
    serde_json::json!({ "new_leader_id": new_leader_id, "exact_target": false })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddMemberRequest {
    pub node_id: u64,
    pub address: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplaceMemberRequest {
    pub new_node_id: u64,
}

pub(crate) async fn admin_cluster_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let (_, cluster) = match members_cluster(&state, &headers).await {
        Ok(checked) => checked,
        Err(resp) => return resp,
    };
    match cluster.members().await {
        Ok(view) => (StatusCode::OK, Json(members_body(&view, cluster))).into_response(),
        Err(e) => membership_error(&e),
    }
}

pub(crate) async fn admin_cluster_add_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    raw: axum::body::Bytes,
) -> Response {
    let (caller, cluster) = match members_cluster(&state, &headers).await {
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
             brackets), as the members dial it; a wildcard such as 0.0.0.0 cannot be dialled",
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

async fn member_change(
    state: &AppState,
    headers: &HeaderMap,
    node_id: &str,
    request: impl FnOnce(u64) -> Result<MembershipRequest, Response>,
) -> Response {
    let (caller, cluster) = match members_cluster(state, headers).await {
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

async fn members_cluster<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
) -> Result<(String, &'a Arc<ClusterEngine>), Response> {
    let auth = extract_cluster_admin_auth(headers, state)
        .await
        .map_err(IntoResponse::into_response)?;
    let cluster = state.cluster.as_ref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "not in cluster mode"})),
        )
            .into_response()
    })?;
    Ok((auth.user_id.as_uuid().to_string(), cluster))
}

const MEMBERS_BODY_LIMIT: usize = 1024;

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

fn bad_request(error: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": error, "error_code": error_codes::INVALID_INPUT})),
    )
        .into_response()
}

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
    host_ok
        && port.parse::<u16>().is_ok_and(|p| p != 0)
        && !crate::cluster::is_wildcard_address(addr)
}

pub(crate) struct ClusterMemberAudit {
    audit: Arc<dyn AuditEngine>,
}

impl ClusterMemberAudit {
    pub(crate) fn new(audit: Arc<dyn AuditEngine>) -> Self {
        Self { audit }
    }
}

impl MembershipAuditor for ClusterMemberAudit {
    fn record(&self, change: &MembershipAudit) {
        audit_log::record(&*self.audit, &member_audit_event(change));
    }
}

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
        metadata: Some(crate::audit::AuditMetadata::of(&metadata)),
    }
}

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
    fn a_second_step_down_call_answers_409() {
        let answer = step_down_answer(Err(ClusterError::StepDownInProgress));
        assert_eq!(answer.status(), StatusCode::CONFLICT);
        let failed = step_down_answer(Err(ClusterError::Raft("no replacement".to_string())));
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn step_down_body_keeps_the_documented_exact_target_field() {
        assert_eq!(
            step_down_body(2),
            serde_json::json!({ "new_leader_id": 2, "exact_target": false })
        );
    }

    #[test]
    fn transfer_request_refuses_unknown_fields() {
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
            assert_eq!(
                got.metadata,
                Some(crate::audit::AuditMetadata::of(&metadata))
            );
        }
    }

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
            Some(crate::audit::AuditMetadata::of(&json!({
                "node_id": 2,
                "new_node_id": 4,
                "log_index": 21,
                "voters": [1, 3, 4],
            })))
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
            "0.0.0.0:8421",
            "[::]:8421",
            "[::ffff:0.0.0.0]:8421",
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
