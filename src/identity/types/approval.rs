use serde::{Deserialize, Serialize};

use crate::core::{AgentId, Timestamp};

use super::token::ApprovalRequestStatus;

#[derive(Clone, Debug)]
pub struct CreateApprovalRequestInput {
    pub agent_id: AgentId,
    pub tool: String,
    pub action: String,
    pub context: serde_json::Value,
    pub delegation_chain: Vec<String>,
    pub expires_in_secs: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub agent_id: AgentId,
    pub tool: String,
    pub action: String,
    pub context: serde_json::Value,
    pub delegation_chain: Vec<String>,
    pub status: ApprovalRequestStatus,
    pub requested_at: Timestamp,
    pub expires_at: Timestamp,
    pub resolved_at: Option<Timestamp>,
    pub denial_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalWebhookPayload {
    pub delivery_id: String,
    pub request_id: String,
    pub agent_id: String,
    pub tool: String,
    pub action: String,
    pub context: serde_json::Value,
    pub delegation_chain: Vec<String>,
    pub approve_url: String,
    pub deny_url: String,
    pub expires_at_secs: i64,
}
