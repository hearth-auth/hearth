use crate::core::{AgentId, RealmId};
use crate::identity::{types, IdentityError};

pub trait AgentEngine: Send + Sync {
    fn create_agent(
        &self,
        realm_id: &RealmId,
        request: &types::CreateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::Agent, IdentityError>;

    fn get_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Option<types::Agent>, IdentityError>;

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

    fn create_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &types::CreateAgentApiKeyRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<types::CreateAgentApiKeyResponse, IdentityError>;

    fn list_agent_credentials(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Vec<types::AgentCredential>, IdentityError>;

    fn revoke_agent_credential(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        cred_id: &crate::core::AgentCredentialId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError>;

    fn verify_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        plaintext_key_hex: &str,
    ) -> Result<bool, IdentityError>;

    fn register_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        request: &types::RegisterSpiffeIdRequest,
    ) -> Result<types::SpiffeIdentityMapping, IdentityError>;

    fn lookup_agent_by_spiffe_id(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> Result<Option<AgentId>, IdentityError>;

    fn delete_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError>;

    fn validate_spiffe_svid(
        &self,
        realm_id: &RealmId,
        der_cert: &[u8],
    ) -> Result<AgentId, IdentityError>;
}
