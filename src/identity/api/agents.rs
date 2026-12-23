use crate::core::{AgentId, RealmId};
use crate::identity::oidc::{GeneratedClientSecret, OAuthClient};
use crate::identity::{types, IdentityError};

pub trait AgentEngine: Send + Sync {
    fn create_agent_with_login(
        &self,
        realm_id: &RealmId,
        request: &types::CreateAgentRequest,
        login: &types::AgentLoginRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::CreatedAgent, IdentityError>;

    fn serve_token_agent(
        &self,
        realm_id: &RealmId,
        claims: &crate::identity::tokens::TokenClaims,
    ) -> Result<(), IdentityError>;

    fn create_agent(
        &self,
        realm_id: &RealmId,
        request: &types::CreateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError> {
        let login = types::AgentLoginRequest::default();
        self.create_agent_with_login(realm_id, request, &login, caller)
            .map(|created| created.agent)
    }

    fn get_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Option<types::Agent>, IdentityError>;

    fn agents_not_served(
        &self,
        realm_id: &RealmId,
        agents: &[types::Agent],
    ) -> Result<Vec<Option<types::AgentNotServed>>, IdentityError>;

    fn update_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &types::UpdateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn delete_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError>;

    fn list_agents(
        &self,
        realm_id: &RealmId,
        query: &types::ListAgentsQuery,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<types::Page<types::Agent>, IdentityError>;

    fn suspend_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn reactivate_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn revoke_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn update_agent_login(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &types::UpdateAgentLoginRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<OAuthClient, IdentityError>;

    fn issue_agent_secret(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(OAuthClient, GeneratedClientSecret), IdentityError>;
}
