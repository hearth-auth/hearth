use crate::core::RealmId;
use crate::identity::{
    oidc, ClientCredentialsRequest, ClientCredentialsResponse, IdentityError,
    IntrospectionResponse, JwtBearerRequest, OidcDiscoveryDocument, OidcTokenResponse, TokenClaims,
    TokenExchangeRequest, TokenIntrospectionRequest, TokenRevocationRequest, UserInfoResponse,
};
use crate::rbac::tool_permissions::ToolAccessDecision;

pub trait OidcEndpointEngine: Send + Sync {
    fn exchange_authorization_code(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
    ) -> Result<OidcTokenResponse, IdentityError>;

    fn oidc_discovery(&self) -> OidcDiscoveryDocument;

    fn id_token_subject(
        &self,
        realm_id: &RealmId,
        id_token: &str,
    ) -> Result<crate::core::UserId, IdentityError>;

    fn initiate_logout(
        &self,
        realm_id: &RealmId,
        request: &oidc::RpLogoutRequest,
    ) -> Result<oidc::RpLogoutResult, IdentityError>;

    fn realm_oidc_discovery(
        &self,
        realm_id: &RealmId,
    ) -> Result<OidcDiscoveryDocument, IdentityError>;

    fn client_credentials_token(
        &self,
        realm_id: &RealmId,
        request: &ClientCredentialsRequest,
    ) -> Result<ClientCredentialsResponse, IdentityError>;

    fn jwt_bearer_token(
        &self,
        realm_id: &RealmId,
        request: &JwtBearerRequest,
    ) -> Result<ClientCredentialsResponse, IdentityError>;

    fn revoke_token(
        &self,
        realm_id: &RealmId,
        request: &TokenRevocationRequest,
    ) -> Result<bool, IdentityError>;

    fn introspect_token(
        &self,
        realm_id: &RealmId,
        request: &TokenIntrospectionRequest,
    ) -> Result<IntrospectionResponse, IdentityError>;

    fn decide_token_permission(
        &self,
        realm_id: &RealmId,
        request: &oidc::DecidePermissionRequest,
    ) -> Result<oidc::DecidePermissionResponse, IdentityError>;

    fn tool_access(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        tool: &str,
    ) -> Result<ToolAccessDecision, IdentityError>;

    fn live_token_authority(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        org_id: Option<&crate::core::OrganizationId>,
        narrow_scope: Option<&str>,
    ) -> Result<oidc::LiveTokenAuthority, IdentityError>;

    fn userinfo(
        &self,
        realm_id: &RealmId,
        access_token: &str,
    ) -> Result<UserInfoResponse, IdentityError>;
}
