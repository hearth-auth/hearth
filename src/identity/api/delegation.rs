use crate::core::{RealmId, ResourceServerId};
use crate::identity::{types, IdentityError};

pub trait DelegationEngine: Send + Sync {
    fn flush_approval_webhook_outbox(&self, realm_id: &RealmId) -> (u64, u64);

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

    fn create_approval_request(
        &self,
        realm_id: &RealmId,
        request: &types::CreateApprovalRequestInput,
    ) -> Result<types::ApprovalRequest, IdentityError>;

    fn get_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
    ) -> Result<types::ApprovalRequest, IdentityError>;

    fn approve_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        capability_ttl_secs: Option<i64>,
    ) -> Result<types::ApprovalRequestResponse, IdentityError>;

    fn deny_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        reason: Option<String>,
    ) -> Result<types::ApprovalRequestResponse, IdentityError>;

    fn list_approval_requests(
        &self,
        realm_id: &RealmId,
        status_filter: Option<types::ApprovalRequestStatus>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<types::Page<types::ApprovalRequest>, IdentityError>;

    fn validate_capability_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        tool_name: &str,
        action: &str,
        caller_sub: &str,
    ) -> Result<crate::core::AgentId, IdentityError>;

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
}
