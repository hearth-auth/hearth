use crate::core::{ClientId, UserId};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Actor {
    User(UserId),
    Client(ClientId),
    System,
    Anonymous,
}

impl Actor {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Actor::User(id) => id.as_uuid().to_string(),
            Actor::Client(id) => id.as_uuid().to_string(),
            Actor::System => "system".to_string(),
            Actor::Anonymous => "anonymous".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditContext {
    pub actor: Actor,
    pub metadata: Option<serde_json::Value>,
}
