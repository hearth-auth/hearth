use crate::core::{RealmId, SessionId, UserId};
use crate::identity::{
    IdentityError, OperatorToken, OperatorTokenIssuer, RefreshBindContext, TokenClaims,
    TokenIssuanceContext, TokenPair,
};

pub trait TokenEngine: Send + Sync {
    fn issue_tokens(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
    ) -> Result<TokenPair, IdentityError>;

    fn issue_tokens_with_context(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
        ctx: &TokenIssuanceContext,
    ) -> Result<TokenPair, IdentityError>;

    fn issue_operator_token(
        &self,
        user_id: &UserId,
        ttl: std::time::Duration,
        issuer: &OperatorTokenIssuer,
    ) -> Result<OperatorToken, IdentityError>;

    fn validate_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<std::sync::Arc<TokenClaims>, IdentityError>;

    fn validate_resource_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<std::sync::Arc<TokenClaims>, IdentityError>;

    fn refresh_tokens(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
    ) -> Result<TokenPair, IdentityError>;

    fn refresh_tokens_for_resource(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
        resource: Option<&str>,
        scope: Option<&str>,
    ) -> Result<TokenPair, IdentityError>;

    fn check_and_record_dpop_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        now_secs: i64,
    ) -> Result<(), IdentityError>;

    fn web_cookie_secret(&self) -> Result<[u8; 32], IdentityError>;

    fn get_realm_dpop_nonce_secret(&self, realm_id: &RealmId) -> Result<[u8; 32], IdentityError>;

    fn block_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError>;

    fn unblock_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError>;
}
