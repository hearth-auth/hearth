use std::fmt;

use uuid::Uuid;

use super::types::{AgentId, ClientId, UserId};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenSubject {
    User(UserId),
    Client(ClientId),
    Agent(AgentId),
}

const CLIENT_PREFIX: &str = "client_";
const AGENT_PREFIX: &str = "agt_";
const LEGACY_USER_PREFIX: &str = "user_";

impl TokenSubject {
    pub fn parse(sub: &str) -> Option<Self> {
        let canonical = |text: &str| {
            let uuid = Uuid::try_parse(text).ok()?;
            let mut buf = Uuid::encode_buffer();
            (uuid.hyphenated().encode_lower(&mut buf) == text).then_some(uuid)
        };
        if let Some(rest) = sub.strip_prefix(CLIENT_PREFIX) {
            return canonical(rest).map(|u| Self::Client(ClientId::new(u)));
        }
        if let Some(rest) = sub.strip_prefix(AGENT_PREFIX) {
            return canonical(rest).map(|u| Self::Agent(AgentId::new(u)));
        }
        let user = sub.strip_prefix(LEGACY_USER_PREFIX).unwrap_or(sub);
        canonical(user).map(|u| Self::User(UserId::new(u)))
    }
}

impl fmt::Display for TokenSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(id) => write!(f, "{id}"),
            Self::Client(id) => write!(f, "{CLIENT_PREFIX}{id}"),
            Self::Agent(id) => write!(f, "{AGENT_PREFIX}{id}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_subject_is_the_bare_uuid() {
        let uuid = Uuid::new_v4();
        let sub = TokenSubject::User(UserId::new(uuid)).to_string();
        assert_eq!(sub, uuid.to_string());
    }

    #[test]
    fn a_client_and_an_agent_keep_their_kind_prefix() {
        let uuid = Uuid::new_v4();
        assert_eq!(
            TokenSubject::Client(ClientId::new(uuid)).to_string(),
            format!("client_{uuid}")
        );
        assert_eq!(
            TokenSubject::Agent(AgentId::new(uuid)).to_string(),
            format!("agt_{uuid}")
        );
    }

    #[test]
    fn parse_reads_back_every_subject_it_writes() {
        let uuid = Uuid::new_v4();
        for subject in [
            TokenSubject::User(UserId::new(uuid)),
            TokenSubject::Client(ClientId::new(uuid)),
            TokenSubject::Agent(AgentId::new(uuid)),
        ] {
            assert_eq!(TokenSubject::parse(&subject.to_string()), Some(subject));
        }
    }

    #[test]
    fn parse_reads_a_legacy_user_subject() {
        let uuid = Uuid::new_v4();
        assert_eq!(
            TokenSubject::parse(&format!("user_{uuid}")),
            Some(TokenSubject::User(UserId::new(uuid)))
        );
    }

    #[test]
    fn parse_refuses_anything_else() {
        let uuid = Uuid::new_v4();
        for sub in [
            String::new(),
            "none".to_string(),
            "client_".to_string(),
            format!("session_{uuid}"),
            format!("org_{uuid}"),
            format!("agent:agt_{uuid}"),
            format!("client_user_{uuid}"),
            format!(" {uuid}"),
        ] {
            assert_eq!(TokenSubject::parse(&sub), None, "{sub:?}");
        }
    }
}
