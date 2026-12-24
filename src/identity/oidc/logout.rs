use crate::core::{ClientId, SessionId, UserId};

#[derive(Debug, Clone)]
pub struct BackchannelTarget {
    pub uri: String,
    pub logout_token: String,
}

#[derive(Debug, Clone)]
pub struct FrontchannelTarget {
    pub issuer: String,
    pub uri: String,
    pub session_id: SessionId,
    pub client_id: ClientId,
}

#[derive(Debug, Default)]
pub(crate) struct LogoutTargets {
    pub(crate) backchannel: Vec<BackchannelTarget>,
    pub(crate) frontchannel: Vec<FrontchannelTarget>,
    pub(crate) not_told: Vec<ClientId>,
}

impl LogoutTargets {
    pub(crate) fn add(&mut self, other: Self) {
        self.backchannel.extend(other.backchannel);
        self.frontchannel.extend(other.frontchannel);
        self.not_told.extend(other.not_told);
    }
}

#[derive(Debug, Clone, Default)]
pub struct RpLogoutRequest {
    pub id_token_hint: Option<String>,
    pub session_id: Option<SessionId>,
    pub post_logout_redirect_uri: Option<String>,
    pub client_id: Option<ClientId>,
    pub state: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RpLogoutResult {
    pub issuer: String,
    pub user_id: UserId,
    pub session_id: SessionId,
    pub frontchannel_targets: Vec<FrontchannelTarget>,
    pub clients_not_told: Vec<ClientId>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}
