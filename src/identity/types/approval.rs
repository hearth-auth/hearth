use serde::{Deserialize, Deserializer, Serialize};

use crate::core::{AgentId, ClaimValue, ClientId, Timestamp, UserId};

use super::call_parameters::CallParameters;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRequestStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Clone, Debug)]
pub struct CapabilityTokenInfo {
    pub token: String,
    pub expires_in_secs: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolCall {
    pub tool: String,
    pub action: String,
    pub parameters: CallParameters,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolCaller {
    Agent(AgentId),
    App(ClientId),
}

#[derive(Clone, Debug)]
pub struct CreateApprovalRequestInput {
    pub call: ToolCall,
    pub context: Option<String>,
    pub expires_in_secs: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalDecider {
    User(UserId),
    AgentAdmin(UserId),
}

impl ApprovalDecider {
    #[must_use]
    pub fn user_id(&self) -> &UserId {
        match self {
            Self::User(id) | Self::AgentAdmin(id) => id,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub agent_id: AgentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<ClientId>,
    #[serde(default)]
    pub user_id: Option<UserId>,
    pub tool: String,
    pub action: String,
    #[serde(default)]
    pub parameters: CallParameters,
    #[serde(default, deserialize_with = "text_or_older_json")]
    pub context: Option<String>,
    pub delegation_chain: Vec<String>,
    pub status: ApprovalRequestStatus,
    pub requested_at: Timestamp,
    pub expires_at: Timestamp,
    pub resolved_at: Option<Timestamp>,
    #[serde(default)]
    pub decided_by: Option<UserId>,
    #[serde(default)]
    pub capability_expires_at: Option<Timestamp>,
    pub denial_reason: Option<String>,
}

impl ApprovalRequest {
    #[must_use]
    pub fn asked_by(&self) -> ToolCaller {
        self.client_id
            .clone()
            .map_or_else(|| ToolCaller::Agent(self.agent_id.clone()), ToolCaller::App)
    }

    #[must_use]
    pub fn covers(&self, call: &ToolCall) -> bool {
        self.tool == call.tool && self.action == call.action && self.parameters == call.parameters
    }
}

fn text_or_older_json<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let value = Option::<ClaimValue>::deserialize(deserializer)?;
    Ok(value.map(|value| {
        value
            .as_text()
            .map_or_else(|| value.to_string(), str::to_string)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_stored_by_an_older_version_still_reads() {
        let json = r#"{"request_id":"r","agent_id":"5f0c1d3e-0000-4000-8000-000000000001","tool":"t","action":"invoke","context":{"why":"x"},"delegation_chain":[],"status":"denied","requested_at":1,"expires_at":2,"resolved_at":null,"denial_reason":null}"#;
        let request: ApprovalRequest = serde_json::from_str(json).unwrap();
        assert_eq!(request.user_id, None);
        assert_eq!(request.client_id, None);
        assert_eq!(request.context.as_deref(), Some(r#"{"why":"x"}"#));
        assert_eq!(request.parameters, CallParameters::default());
    }
}
