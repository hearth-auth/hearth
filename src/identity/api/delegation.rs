use crate::core::{ClientId, RealmId, ResourceServerId, UserId};
use crate::identity::{types, IdentityError};

pub trait DelegationEngine: Send + Sync {
    fn sweep_approval_requests(&self, realm_id: &RealmId) -> Result<u64, IdentityError>;

    fn register_protected_resource(
        &self,
        realm_id: &RealmId,
        request: &types::RegisterProtectedResourceRequest,
    ) -> Result<types::ProtectedResource, IdentityError>;

    fn get_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &ResourceServerId,
    ) -> Result<Option<types::ProtectedResource>, IdentityError>;

    fn list_protected_resources(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<types::ProtectedResource>, IdentityError>;

    fn update_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &ResourceServerId,
        request: &types::UpdateProtectedResourceRequest,
    ) -> Result<types::ProtectedResource, IdentityError>;

    fn delete_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &ResourceServerId,
    ) -> Result<(), IdentityError>;

    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        declared: &[types::RegisterProtectedResourceRequest],
    ) -> Result<types::ProtectedResourceReconcileReport, IdentityError>;

    fn canonical_protected_resource(
        &self,
        realm_id: &RealmId,
        resource: &str,
    ) -> Result<String, IdentityError>;

    fn rfc8693_token_exchange(
        &self,
        realm_id: &RealmId,
        request: &types::Rfc8693Request,
    ) -> Result<types::Rfc8693Response, IdentityError>;

    fn check_and_record_actor_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        now_secs: i64,
        exp_secs: i64,
    ) -> Result<(), IdentityError>;

    fn list_delegation_grants(
        &self,
        realm_id: &RealmId,
        user_sub: &str,
    ) -> Result<Vec<types::DelegationGrantEntry>, IdentityError>;

    fn revoke_delegation_grant(
        &self,
        realm_id: &RealmId,
        delegation_id: &str,
        user_sub: &str,
    ) -> Result<(), IdentityError>;

    fn revoke_delegations_of_actor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        actor: &ClientId,
    ) -> Result<(), IdentityError>;

    fn create_approval_request(
        &self,
        realm_id: &RealmId,
        claims: &crate::identity::tokens::TokenClaims,
        request: &types::CreateApprovalRequestInput,
    ) -> Result<types::ApprovalRequest, IdentityError>;

    fn get_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
    ) -> Result<types::ApprovalRequest, IdentityError>;

    fn get_approval_request_of_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &crate::core::AgentId,
        request_id: &str,
    ) -> Result<(types::ApprovalRequest, Option<types::CapabilityTokenInfo>), IdentityError>;

    fn get_approval_request_of_app(
        &self,
        realm_id: &RealmId,
        claims: &crate::identity::tokens::TokenClaims,
        request_id: &str,
    ) -> Result<(types::ApprovalRequest, Option<types::CapabilityTokenInfo>), IdentityError>;

    fn approve_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        decider: &types::ApprovalDecider,
        capability_ttl_secs: Option<i64>,
    ) -> Result<types::ApprovalRequest, IdentityError>;

    fn deny_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        decider: &types::ApprovalDecider,
        reason: Option<String>,
    ) -> Result<types::ApprovalRequest, IdentityError>;

    fn claim_approval_notice(
        &self,
        realm_id: &RealmId,
        user_id: &crate::core::UserId,
    ) -> Result<bool, IdentityError>;

    fn list_approval_requests(
        &self,
        realm_id: &RealmId,
        user_id: Option<&crate::core::UserId>,
        status_filter: Option<types::ApprovalRequestStatus>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<types::Page<types::ApprovalRequest>, IdentityError>;

    fn authorize_approved_call(
        &self,
        realm_id: &RealmId,
        claims: &crate::identity::tokens::TokenClaims,
        capability_token: &str,
        call: &types::ToolCall,
    ) -> Result<types::ToolCaller, IdentityError>;

    fn record_tool_call(
        &self,
        realm_id: &RealmId,
        claims: &crate::identity::tokens::TokenClaims,
        call: &types::ToolCall,
        allowed: bool,
    ) -> Result<Option<types::ToolCaller>, IdentityError>;

    fn issue_aat(
        &self,
        realm_id: &RealmId,
        request: &types::IssueAatRequest,
    ) -> Result<types::AatResponse, IdentityError>;

    fn derive_aat(
        &self,
        realm_id: &RealmId,
        request: &types::DeriveAatRequest,
    ) -> Result<types::AatResponse, IdentityError>;

    fn validate_aat(
        &self,
        realm_id: &RealmId,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<types::AatClaims, IdentityError>;

    fn validate_aat_with_token(
        &self,
        realm_id: &RealmId,
        token: &crate::identity::tokens::TokenClaims,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<types::AatClaims, IdentityError>;

    fn revoke_aat(&self, realm_id: &RealmId, jti: &str) -> Result<(), IdentityError>;
    fn issue_transaction_token(
        &self,
        realm_id: &RealmId,
        request: &types::CreateTransactionTokenRequest,
    ) -> Result<types::TransactionTokenResponse, IdentityError>;

    fn consume_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<types::TransactionTokenClaims, IdentityError>;

    fn issue_agent_aat(
        &self,
        realm_id: &RealmId,
        token: &crate::identity::tokens::TokenClaims,
        request: &types::AgentAatRequest,
    ) -> Result<types::AatResponse, IdentityError>;

    fn derive_aat_for_agent(
        &self,
        realm_id: &RealmId,
        token: &crate::identity::tokens::TokenClaims,
        request: &types::DeriveAatRequest,
    ) -> Result<types::AatResponse, IdentityError>;

    fn revoke_own_aat(
        &self,
        realm_id: &RealmId,
        token: &crate::identity::tokens::TokenClaims,
        jti: &str,
    ) -> Result<bool, IdentityError>;

    fn issue_agent_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &crate::identity::tokens::TokenClaims,
        request: &types::AgentTransactionRequest,
    ) -> Result<types::TransactionTokenResponse, IdentityError>;

    fn consume_own_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &crate::identity::tokens::TokenClaims,
        transaction_token: &str,
    ) -> Result<types::TransactionTokenClaims, IdentityError>;
}
