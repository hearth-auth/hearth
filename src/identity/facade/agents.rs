use std::sync::Arc;

use super::{off_thread, Carried, IdentityFacade};
use crate::core::{AgentId, RealmId, UserId};
use crate::identity::tokens::TokenClaims;
use crate::identity::{oidc, types, IdentityError};

identity_facade! {
    hot_path {}
    blocking {
        fn create_agent_with_login(
            realm_id: &RealmId,
            request: &types::CreateAgentRequest,
            login: &types::AgentLoginRequest,
            caller: Option<&UserId>,
        ) -> Result<types::CreatedAgent, IdentityError>;
        fn get_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
        ) -> Result<Option<types::Agent>, IdentityError>;
        fn agents_not_served(
            realm_id: &RealmId,
            agents: &[types::Agent],
        ) -> Result<Vec<Option<types::AgentNotServed>>, IdentityError>;
        fn update_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
            request: &types::UpdateAgentRequest,
            caller: Option<&UserId>,
        ) -> Result<types::Agent, IdentityError>;
        fn delete_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
            caller: Option<&UserId>,
        ) -> Result<(), IdentityError>;
        fn list_agents(
            realm_id: &RealmId,
            query: &types::ListAgentsQuery,
            cursor: Option<&str>,
            limit: usize,
        ) -> Result<types::Page<types::Agent>, IdentityError>;
        fn suspend_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
            caller: Option<&UserId>,
        ) -> Result<types::Agent, IdentityError>;
        fn reactivate_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
            caller: Option<&UserId>,
        ) -> Result<types::Agent, IdentityError>;
        fn revoke_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
            caller: Option<&UserId>,
        ) -> Result<types::Agent, IdentityError>;
        fn serve_token_agent(
            realm_id: &RealmId,
            claims: &TokenClaims,
        ) -> Result<(), IdentityError>;
        fn update_agent_login(
            realm_id: &RealmId,
            agent_id: &AgentId,
            request: &types::UpdateAgentLoginRequest,
            caller: Option<&UserId>,
        ) -> Result<oidc::OAuthClient, IdentityError>;
        fn issue_agent_secret(
            realm_id: &RealmId,
            agent_id: &AgentId,
            caller: Option<&UserId>,
        ) -> Result<(oidc::OAuthClient, oidc::GeneratedClientSecret), IdentityError>;
        fn create_approval_request(
            realm_id: &RealmId,
            claims: &TokenClaims,
            request: &types::CreateApprovalRequestInput,
        ) -> Result<types::ApprovalRequest, IdentityError>;
        fn get_approval_request(
            realm_id: &RealmId,
            request_id: &str,
        ) -> Result<types::ApprovalRequest, IdentityError>;
        fn get_approval_request_of_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
            request_id: &str,
        ) -> Result<(types::ApprovalRequest, Option<types::CapabilityTokenInfo>), IdentityError>;
        fn get_approval_request_of_app(
            realm_id: &RealmId,
            claims: &TokenClaims,
            request_id: &str,
        ) -> Result<(types::ApprovalRequest, Option<types::CapabilityTokenInfo>), IdentityError>;
        fn approve_approval_request(
            realm_id: &RealmId,
            request_id: &str,
            decider: &types::ApprovalDecider,
            capability_ttl_secs: Option<i64>,
        ) -> Result<types::ApprovalRequest, IdentityError>;
        fn deny_approval_request(
            realm_id: &RealmId,
            request_id: &str,
            decider: &types::ApprovalDecider,
            reason: Option<String>,
        ) -> Result<types::ApprovalRequest, IdentityError>;
        fn claim_approval_notice(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<bool, IdentityError>;
        fn list_approval_requests(
            realm_id: &RealmId,
            user_id: Option<&UserId>,
            status_filter: Option<types::ApprovalRequestStatus>,
            cursor: Option<&str>,
            limit: usize,
        ) -> Result<types::Page<types::ApprovalRequest>, IdentityError>;
        fn authorize_approved_call(
            realm_id: &RealmId,
            claims: &TokenClaims,
            capability_token: &str,
            call: &types::ToolCall,
        ) -> Result<types::ToolCaller, IdentityError>;
        fn record_tool_call(
            realm_id: &RealmId,
            claims: &TokenClaims,
            call: &types::ToolCall,
            allowed: bool,
        ) -> Result<Option<types::ToolCaller>, IdentityError>;
        fn issue_aat(
            realm_id: &RealmId,
            request: &types::IssueAatRequest,
        ) -> Result<types::AatResponse, IdentityError>;
        fn derive_aat(
            realm_id: &RealmId,
            request: &types::DeriveAatRequest,
        ) -> Result<types::AatResponse, IdentityError>;
        fn validate_aat(
            realm_id: &RealmId,
            aat: &str,
            expected_aud: Option<&str>,
        ) -> Result<types::AatClaims, IdentityError>;
        fn validate_aat_with_token(
            realm_id: &RealmId,
            token: &crate::identity::tokens::TokenClaims,
            aat: &str,
            expected_aud: Option<&str>,
        ) -> Result<types::AatClaims, IdentityError>;
        fn revoke_aat(realm_id: &RealmId, jti: &str) -> Result<(), IdentityError>;
        fn issue_transaction_token(
            realm_id: &RealmId,
            request: &types::CreateTransactionTokenRequest,
        ) -> Result<types::TransactionTokenResponse, IdentityError>;
        fn consume_transaction_token(
            realm_id: &RealmId,
            token: &str,
        ) -> Result<types::TransactionTokenClaims, IdentityError>;
        fn issue_agent_aat(
            realm_id: &RealmId,
            token: &TokenClaims,
            request: &types::AgentAatRequest,
        ) -> Result<types::AatResponse, IdentityError>;
        fn derive_aat_for_agent(
            realm_id: &RealmId,
            token: &TokenClaims,
            request: &types::DeriveAatRequest,
        ) -> Result<types::AatResponse, IdentityError>;
        fn revoke_own_aat(
            realm_id: &RealmId,
            token: &TokenClaims,
            jti: &str,
        ) -> Result<bool, IdentityError>;
        fn issue_agent_transaction_token(
            realm_id: &RealmId,
            token: &TokenClaims,
            request: &types::AgentTransactionRequest,
        ) -> Result<types::TransactionTokenResponse, IdentityError>;
        fn consume_own_transaction_token(
            realm_id: &RealmId,
            token: &TokenClaims,
            transaction_token: &str,
        ) -> Result<types::TransactionTokenClaims, IdentityError>;
        fn block_dpop_jkt(realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError>;
        fn unblock_dpop_jkt(realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError>;
        fn create_cross_realm_policy(
            realm_id: &RealmId,
            request: &types::CreateCrossRealmPolicyRequest,
        ) -> Result<types::CrossRealmTrustPolicy, IdentityError>;
        fn get_cross_realm_policy(
            realm_id: &RealmId,
            policy_id: &str,
        ) -> Result<Option<types::CrossRealmTrustPolicy>, IdentityError>;
        fn list_cross_realm_policies(
            realm_id: &RealmId,
        ) -> Result<Vec<types::CrossRealmTrustPolicy>, IdentityError>;
        fn delete_cross_realm_policy(
            realm_id: &RealmId,
            policy_id: &str,
        ) -> Result<(), IdentityError>;
        fn check_cross_realm_policy(
            target_realm: &RealmId,
            source_realm: &RealmId,
            capability: &str,
        ) -> Result<bool, IdentityError>;
    }
    hashing {}
    infallible {}
    own_error {}
    effect_only {}
}
