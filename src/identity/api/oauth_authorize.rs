use crate::core::{ClientId, OrganizationId, RealmId, SessionId, UserId};
use crate::identity::{
    oidc, AuthorizationRequest, AuthorizationResponse, AuthorizationScopes, CodeChallengeMethod,
    IdentityError, JarClaims, MfaProof, PendingAuthorizationRequest, PushedAuthorizationRequest,
    PushedAuthorizationResponse, ResponseMode, TokenClaims,
};

pub trait AuthorizeEngine: Send + Sync {
    fn authorize(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationResponse, IdentityError>;

    fn authorization_scopes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        scope: &str,
        resource: Option<&str>,
        organization: Option<&str>,
    ) -> Result<AuthorizationScopes, IdentityError>;

    fn authorize_from_session(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        mfa_proof: MfaProof,
        session_id: Option<&SessionId>,
    ) -> Result<AuthorizationResponse, IdentityError>;

    fn authorize_non_interactive(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: &TokenClaims,
    ) -> Result<AuthorizationResponse, IdentityError>;

    fn verify_jar(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        request_jwt: &str,
    ) -> Result<JarClaims, IdentityError>;

    fn read_jar(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        request_jwt: &str,
        step: oidc::RequestUse,
    ) -> Result<JarClaims, IdentityError>;

    fn push_authorization_request(
        &self,
        realm_id: &RealmId,
        request: &PushedAuthorizationRequest,
    ) -> Result<PushedAuthorizationResponse, IdentityError>;

    fn consume_par(
        &self,
        realm_id: &RealmId,
        request_uri: &str,
    ) -> Result<oidc::StoredPushedAuthorizationRequest, IdentityError>;

    fn read_par(
        &self,
        realm_id: &RealmId,
        request_uri: &str,
        step: oidc::RequestUse,
    ) -> Result<oidc::StoredPushedAuthorizationRequest, IdentityError>;

    fn check_silent_auth_probe(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &str,
        outcome: &str,
    ) -> Result<(), IdentityError>;

    fn put_pending_authorization(
        &self,
        realm_id: &RealmId,
        request: &PendingAuthorizationRequest,
    ) -> Result<String, IdentityError>;

    fn take_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<PendingAuthorizationRequest, IdentityError>;

    fn get_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<Option<PendingAuthorizationRequest>, IdentityError>;

    fn issue_authorization_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        redirect_uri: &str,
        scope: &str,
        state: &str,
        code_challenge: Option<String>,
        code_challenge_method: Option<CodeChallengeMethod>,
        nonce: Option<String>,
        amr_values: Vec<String>,
        response_mode: Option<ResponseMode>,
        jar_request: Option<String>,
    ) -> Result<AuthorizationResponse, IdentityError>;

    fn active_org_context(
        &self,
        realm_id: &RealmId,
        org_id: Option<OrganizationId>,
    ) -> Option<OrganizationId>;
}
