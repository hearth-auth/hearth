use std::sync::Arc;

use super::kdf_gate::admitted_for_hashing;
use super::migration::cross_realm::{CrossRealmMigrateOptions, CrossRealmMigrationReport};
use super::migration::MigrationHistoryRecord;
use super::prelude::*;
use super::RealmConfig;
use super::{
    email, federation, oidc, ra_token, types, AgentExport, AgentId, AuditContext,
    AuthenticationOptions, AuthorizationRequest, AuthorizationResponse, AuthorizationScopes,
    BulkResult, CleartextPassword, ClientCredentialsRequest, ClientCredentialsResponse,
    ClientExtensionResults, ClientId, CodeChallengeMethod, CompleteAuthenticationParams,
    ConsentExport, ConsentGrant, ConsentKey, ConsentListEntry, ConsentPreview, ConsentRecord,
    CreateInvitationRequest, CreateOrganizationRequest, CreateRealmRequest, CreateScimUserRequest,
    CreateUserRequest, CreateWebhookRequest, DemoSeedOutcome, DemoSeedSpec,
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, FederationLinkExport, IdentityError,
    ImportClientRequest, ImportOutcome, ImportUserRequest, IntrospectionResponse,
    InvitationAcceptor, InvitationDetails, InvitationId, JarClaims, JwksDocument, JwtBearerRequest,
    MagicLinkResponse, MfaFactorExport, MfaProof, OAuthClient, OidcDiscoveryDocument,
    OidcTokenResponse, OperatorToken, OperatorTokenIssuer, Organization, OrganizationId,
    OrganizationInvitation, OrganizationMembership, OrganizationRole, Page, PageRequest,
    PagedResult, PasswordEmail, PasswordEmailKind, PendingAuthorizationRequest,
    PushedAuthorizationRequest, PushedAuthorizationResponse, Realm, RealmId, RealmStatus,
    RefreshBindContext, RegisterClientRequest, RegisterUserRequest, RegisterUserResponse,
    RegistrationOptions, RequiredAction, ResourceServerId, ResponseMode, RetiringSigningKeyExport,
    RevocationExport, ScimMappingExport, ScimMembersStored, ScimUserChange, SecondFactors, Session,
    SessionContext, SessionId, SignInMethod, SignedIn, Timestamp, TokenClaims,
    TokenExchangeRequest, TokenIntrospectionRequest, TokenIssuanceContext, TokenPair,
    TokenRevocationRequest, TotpEnrollment, UpdateClientRequest, UpdateOrganizationRequest,
    UpdateRealmRequest, UpdateScimOrganizationRequest, UpdateScimUserRequest, UpdateUserRequest,
    UpdateWebhookRequest, User, UserId, UserInfoResponse, UserStatus, VerificationOrigin,
    WebAuthnAuthResult, WebAuthnCredentialInfo, Webhook, WebhookId,
};
use crate::storage::Precondition;

#[macro_use]
mod calls;
mod carried;
mod construct;
mod off_thread;
use carried::Carried;
pub(super) use off_thread::off_thread;
pub use off_thread::MAX_IDENTITY_CALLS;

#[derive(Clone)]
pub struct IdentityFacade {
    pub(in crate::identity) engine: Arc<dyn IdentityEngine>,
    acting: Option<AuditContext>,
}

identity_facade! {
    hot_path {
        fn get_user(realm_id: &RealmId, user_id: &UserId) -> Result<Option<User>, IdentityError>;
        fn get_user_by_email(
            realm_id: &RealmId,
            email: &str,
        ) -> Result<Option<User>, IdentityError>;
        fn access_generation(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<uuid::Uuid, IdentityError>;
        fn get_session(
            realm_id: &RealmId,
            session_id: &SessionId,
        ) -> Result<Option<Session>, IdentityError>;
        fn validate_token(
            realm_id: &RealmId,
            token: &str,
        ) -> Result<std::sync::Arc<TokenClaims>, IdentityError>;
    }
    blocking {
        fn validate_resource_token(
            realm_id: &RealmId,
            token: &str,
        ) -> Result<std::sync::Arc<TokenClaims>, IdentityError>;
        fn create_realm(request: &CreateRealmRequest) -> Result<Realm, IdentityError>;
        fn get_realm(realm_id: &RealmId) -> Result<Option<Realm>, IdentityError>;
        fn get_realm_by_name(name: &str) -> Result<Option<Realm>, IdentityError>;
        fn update_realm(
            realm_id: &RealmId,
            request: &UpdateRealmRequest,
        ) -> Result<Realm, IdentityError>;
        fn effective_mfa_requirement(
            realm_id: &RealmId,
            user_id: &UserId,
            client_id: Option<&ClientId>,
        ) -> Result<bool, IdentityError>;
        fn apply_system_realm_mfa_required(required: bool) -> Result<bool, IdentityError>;
        fn set_realm_suspended(
            realm_id: &RealmId,
            suspended: bool,
            audit_ctx: &AuditContext,
        ) -> Result<(RealmStatus, Realm), IdentityError>;
        fn delete_realm(realm_id: &RealmId) -> Result<(), IdentityError>;
        fn realm_jwks(realm_id: &RealmId) -> Result<JwksDocument, IdentityError>;
        fn generate_ra_token(
            realm_id: &RealmId,
            user_id: &UserId,
            pending_actions: Vec<RequiredAction>,
            oidc_params: ra_token::OidcParams,
            access_generation: uuid::Uuid,
            flow: Option<&str>,
            now: Timestamp,
        ) -> Result<String, IdentityError>;
        fn generate_browser_ra_token(
            realm_id: &RealmId,
            user_id: &UserId,
            pending_actions: Vec<RequiredAction>,
            return_to: Option<String>,
            mfa_proof: MfaProof,
            inbox_first_factor: bool,
            sign_in: SignInMethod,
            access_generation: uuid::Uuid,
            old_factor_proved: bool,
            replaces: Option<(SessionId, RealmId)>,
            flow: Option<&str>,
            now: Timestamp,
        ) -> Result<String, IdentityError>;
        fn consume_required_action_flow(
            realm_id: &RealmId,
            claims: &ra_token::RaClaims,
        ) -> Result<(), IdentityError>;
        fn rotate_realm_signing_key(
            realm_id: &RealmId,
            grace_period_secs: u64,
        ) -> Result<(), IdentityError>;
        fn create_user(
            realm_id: &RealmId,
            request: &CreateUserRequest,
        ) -> Result<User, IdentityError>;
        fn provision_federated_user(
            realm_id: &RealmId,
            request: &CreateUserRequest,
            identity: &federation::ExternalIdentity,
            address: federation::FederatedAddress,
        ) -> Result<User, IdentityError>;
        fn create_admin_user(request: &CreateUserRequest) -> Result<User, IdentityError>;
        fn update_user(
            realm_id: &RealmId,
            user_id: &UserId,
            request: &UpdateUserRequest,
        ) -> Result<User, IdentityError>;
        fn sign_in_methods(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Vec<&'static str>, IdentityError>;
        fn awaits_first_proof(realm_id: &RealmId, user: &User) -> Result<bool, IdentityError>;
        fn unproven_sign_in_methods(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Vec<&'static str>, IdentityError>;
        fn create_scim_user(
            realm_id: &RealmId,
            request: &CreateScimUserRequest,
        ) -> Result<User, IdentityError>;
        fn update_scim_user(
            realm_id: &RealmId,
            user_id: &UserId,
            request: &UpdateScimUserRequest,
            turn: Option<&crate::rbac::OperatorTurn>,
        ) -> Result<ScimUserChange, IdentityError>;
        fn delete_user(realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError>;
        fn update_user_in_turn(
            realm_id: &RealmId,
            user_id: &UserId,
            request: &UpdateUserRequest,
            audit_ctx: Option<&AuditContext>,
            turn: Option<&crate::rbac::OperatorTurn>,
        ) -> Result<User, IdentityError>;
        fn delete_user_in_turn(
            realm_id: &RealmId,
            user_id: &UserId,
            audit_ctx: Option<&AuditContext>,
            turn: Option<&crate::rbac::OperatorTurn>,
        ) -> Result<(), IdentityError>;
        fn create_user_attributed(
            realm_id: &RealmId,
            request: &CreateUserRequest,
            audit_ctx: &AuditContext,
        ) -> Result<User, IdentityError>;
        fn update_user_attributed(
            realm_id: &RealmId,
            user_id: &UserId,
            request: &UpdateUserRequest,
            audit_ctx: &AuditContext,
        ) -> Result<User, IdentityError>;
        fn complete_profile(
            realm_id: &RealmId,
            user_id: &UserId,
            answers: &std::collections::BTreeMap<String, String>,
        ) -> Result<bool, IdentityError>;
        fn delete_user_attributed(
            realm_id: &RealmId,
            user_id: &UserId,
            audit_ctx: &AuditContext,
        ) -> Result<(), IdentityError>;
        fn password_has_expired(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<bool, IdentityError>;
        fn has_password_credential(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<bool, IdentityError>;
        fn check_ip_login_rate_limit(realm_id: &RealmId, ip: &str) -> Result<(), IdentityError>;
        fn change_password(
            realm_id: &RealmId,
            user_id: &UserId,
            old_password: CleartextPassword,
            new_password: CleartextPassword,
        ) -> Result<(), IdentityError>;
        fn complete_required_password_update(
            realm_id: &RealmId,
            user_id: &UserId,
            ra_session_token: &str,
            ra_expires_at: Timestamp,
            access_generation: uuid::Uuid,
            current_password: CleartextPassword,
            new_password: CleartextPassword,
        ) -> Result<uuid::Uuid, IdentityError>;
        fn start_session(
            realm_id: &RealmId,
            user_id: &UserId,
            access_generation: uuid::Uuid,
            context: &SessionContext,
        ) -> Result<Session, IdentityError>;
        fn sign_out(
            realm_id: &RealmId,
            session_id: &SessionId,
        ) -> Result<Vec<oidc::FrontchannelTarget>, IdentityError>;
        fn require_new_sign_in(
            realm_id: &RealmId,
            session_id: &SessionId,
        ) -> Result<(), IdentityError>;
        fn revoke_session(realm_id: &RealmId, session_id: &SessionId) -> Result<(), IdentityError>;
        fn refresh_session(
            realm_id: &RealmId,
            session_id: &SessionId,
        ) -> Result<Session, IdentityError>;
        fn record_session_use(
            realm_id: &RealmId,
            session_id: &SessionId,
        ) -> Result<(), IdentityError>;
        fn list_sessions_by_user(
            realm_id: &RealmId,
            user_id: &UserId,
            page: &PageRequest,
        ) -> Result<PagedResult<Session>, IdentityError>;
        fn names_of_opened_apps(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<std::collections::HashMap<SessionId, String>, IdentityError>;
        fn count_live_sessions() -> Result<u64, IdentityError>;
        fn list_sessions_by_realm(
            realm_id: &RealmId,
            page: &PageRequest,
        ) -> Result<PagedResult<Session>, IdentityError>;
        fn session_page_by_cursor(
            realm_id: &RealmId,
            dir: crate::identity::search::SortDir,
            status: crate::identity::search::SessionStatusFilter,
            cursor: &crate::identity::search::SessionPageCursor,
            limit: u32,
        ) -> Result<crate::identity::search::SessionCursorPage, IdentityError>;
        fn revoke_all_user_sessions(
            realm_id: &RealmId,
            user_id: &UserId,
            keep: Option<&SessionId>,
        ) -> Result<u32, IdentityError>;
        fn issue_tokens(
            realm_id: &RealmId,
            user_id: &UserId,
            session_id: &SessionId,
        ) -> Result<TokenPair, IdentityError>;
        fn issue_tokens_with_context(
            realm_id: &RealmId,
            user_id: &UserId,
            session_id: &SessionId,
            ctx: &TokenIssuanceContext,
        ) -> Result<TokenPair, IdentityError>;
        fn issue_operator_token(
            user_id: &UserId,
            ttl: std::time::Duration,
            issuer: &OperatorTokenIssuer,
        ) -> Result<OperatorToken, IdentityError>;
        fn refresh_tokens(
            realm_id: &RealmId,
            refresh_token: &str,
            dpop_jkt: Option<&str>,
            bind_ctx: Option<&RefreshBindContext>,
        ) -> Result<TokenPair, IdentityError>;
        fn refresh_tokens_for_resource(
            realm_id: &RealmId,
            refresh_token: &str,
            dpop_jkt: Option<&str>,
            bind_ctx: Option<&RefreshBindContext>,
            resource: Option<&str>,
            scope: Option<&str>,
        ) -> Result<TokenPair, IdentityError>;
        fn client_of_metadata_document(
            realm_id: &RealmId,
            user_id: &UserId,
            url: &str,
            http: &Arc<dyn federation::FederationHttpTransport>,
        ) -> Result<OAuthClient, IdentityError>;
        fn register_client(
            realm_id: &RealmId,
            request: &RegisterClientRequest,
        ) -> Result<OAuthClient, IdentityError>;
        fn authorize(
            realm_id: &RealmId,
            request: &AuthorizationRequest,
        ) -> Result<AuthorizationResponse, IdentityError>;
        fn authorization_scopes(
            realm_id: &RealmId,
            user_id: &UserId,
            client_id: &crate::core::ClientId,
            scope: &str,
            resource: Option<&str>,
            organization: Option<&str>,
        ) -> Result<AuthorizationScopes, IdentityError>;
        fn authorize_from_session(
            realm_id: &RealmId,
            request: &AuthorizationRequest,
            mfa_proof: MfaProof,
            session_id: Option<&SessionId>,
            client_ip: Option<&str>,
            scope_narrowed: bool,
        ) -> Result<AuthorizationResponse, IdentityError>;
        fn authorize_non_interactive(
            realm_id: &RealmId,
            request: &AuthorizationRequest,
            bearer: &TokenClaims,
        ) -> Result<AuthorizationResponse, IdentityError>;
        fn exchange_authorization_code(
            realm_id: &RealmId,
            request: &TokenExchangeRequest,
        ) -> Result<OidcTokenResponse, IdentityError>;
        fn id_token_subject(realm_id: &RealmId, id_token: &str) -> Result<UserId, IdentityError>;
        fn initiate_logout(
            realm_id: &RealmId,
            request: &oidc::RpLogoutRequest,
        ) -> Result<oidc::RpLogoutResult, IdentityError>;
        fn realm_oidc_discovery(realm_id: &RealmId) -> Result<OidcDiscoveryDocument, IdentityError>;
        fn client_credentials_token(
            realm_id: &RealmId,
            request: &ClientCredentialsRequest,
        ) -> Result<ClientCredentialsResponse, IdentityError>;
        fn jwt_bearer_token(
            realm_id: &RealmId,
            request: &JwtBearerRequest,
        ) -> Result<ClientCredentialsResponse, IdentityError>;
        fn verify_client_assertion(
            realm_id: &RealmId,
            client_id: &ClientId,
            assertion: &str,
        ) -> Result<(), IdentityError>;
        fn session_signed_in_at(
            realm_id: &RealmId,
            session_id: &SessionId,
        ) -> Result<Option<crate::core::Timestamp>, IdentityError>;
        fn verify_jar(
            realm_id: &RealmId,
            client_id: &ClientId,
            request_jwt: &str,
        ) -> Result<JarClaims, IdentityError>;
        fn device_authorize(
            realm_id: &RealmId,
            request: &DeviceAuthorizationRequest,
        ) -> Result<DeviceAuthorizationResponse, IdentityError>;
        fn approve_device(
            realm_id: &RealmId,
            user_code: &str,
            user_id: &UserId,
        ) -> Result<(), IdentityError>;
        fn approve_device_from_session(
            realm_id: &RealmId,
            user_code: &str,
            session_id: &SessionId,
            client_ip: Option<&str>,
        ) -> Result<(), IdentityError>;
        fn pending_device_authorization(
            realm_id: &RealmId,
            user_code: &str,
        ) -> Result<Option<oidc::PendingDeviceAuthorization>, IdentityError>;
        fn deny_device(
            realm_id: &RealmId,
            user_code: &str,
            user_id: &UserId,
        ) -> Result<(), IdentityError>;
        fn poll_device_token(
            realm_id: &RealmId,
            device_code: &str,
            client_id: &crate::core::ClientId,
            dpop_jkt: Option<&str>,
            resource: Option<&str>,
        ) -> Result<OidcTokenResponse, IdentityError>;
        fn push_authorization_request(
            realm_id: &RealmId,
            request: &PushedAuthorizationRequest,
        ) -> Result<PushedAuthorizationResponse, IdentityError>;
        fn consume_par(
            realm_id: &RealmId,
            request_uri: &str,
        ) -> Result<oidc::StoredPushedAuthorizationRequest, IdentityError>;
        fn revoke_token(
            realm_id: &RealmId,
            request: &TokenRevocationRequest,
        ) -> Result<(), IdentityError>;
        fn introspect_token(
            realm_id: &RealmId,
            request: &TokenIntrospectionRequest,
        ) -> Result<IntrospectionResponse, IdentityError>;
        fn decide_token_permission(
            realm_id: &RealmId,
            request: &oidc::DecidePermissionRequest,
        ) -> Result<oidc::DecidePermissionResponse, IdentityError>;
        fn tool_access(
            realm_id: &RealmId,
            claims: &TokenClaims,
            tool: &str,
        ) -> Result<crate::rbac::tool_permissions::ToolAccessDecision, IdentityError>;
        fn live_token_authority(
            realm_id: &RealmId,
            claims: &TokenClaims,
            org_id: Option<&crate::core::OrganizationId>,
            narrow_scope: Option<&str>,
        ) -> Result<oidc::LiveTokenAuthority, IdentityError>;
        fn enroll_totp(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<TotpEnrollment, IdentityError>;
        fn enroll_totp_in_session(
            realm_id: &RealmId,
            user_id: &UserId,
            session: Option<&SessionId>,
        ) -> Result<TotpEnrollment, IdentityError>;
        #[cfg(feature = "dev-endpoints")]
        fn dev_totp_secret(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Option<String>, IdentityError>;
        fn start_totp_replacement(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<(), IdentityError>;
        fn pending_totp_replacement(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Option<TotpEnrollment>, IdentityError>;
        fn verify_totp(
            realm_id: &RealmId,
            user_id: &UserId,
            code: &str,
        ) -> Result<(), IdentityError>;
        fn disable_mfa(realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError>;
        fn mfa_enabled(realm_id: &RealmId, user_id: &UserId) -> Result<bool, IdentityError>;
        fn second_factors(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<SecondFactors, IdentityError>;
        fn verify_withdrawn_totp(
            realm_id: &RealmId,
            user_id: &UserId,
            code: &str,
        ) -> Result<(), IdentityError>;
        fn claim_second_factor_guess(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<(), IdentityError>;
        fn check_realm_network_policy(
            realm_id: &RealmId,
            client_ip: Option<&str>,
        ) -> Result<(), IdentityError>;
        fn check_session_network(
            realm_id: &RealmId,
            session_id: &SessionId,
            client_ip: Option<&str>,
        ) -> Result<(), IdentityError>;
        fn burn_mfa_nonce(
            realm_id: &RealmId,
            nonce: &str,
            exp_secs: u64,
        ) -> Result<(), IdentityError>;
        fn is_mfa_nonce_burned(realm_id: &RealmId, nonce: &str) -> Result<bool, IdentityError>;
        fn redeem_mfa_nonce(
            realm_id: &RealmId,
            nonce: &str,
            exp_secs: u64,
        ) -> Result<bool, IdentityError>;
        fn load_pending_recovery_codes(
            realm_id: &RealmId,
            user_id: &UserId,
            session: Option<&SessionId>,
        ) -> Result<Option<Vec<String>>, IdentityError>;
        fn load_pending_totp_secret(
            realm_id: &RealmId,
            user_id: &UserId,
            session: Option<&SessionId>,
        ) -> Result<Option<String>, IdentityError>;
        fn start_webauthn_registration_under(
            realm_id: &RealmId,
            user_id: &UserId,
            access_generation: uuid::Uuid,
            options: &RegistrationOptions,
        ) -> Result<Vec<u8>, IdentityError>;
        fn complete_webauthn_registration(
            realm_id: &RealmId,
            user_id: &UserId,
            client_data_json: &[u8],
            attestation_object: &[u8],
            origin: &str,
            discoverable: bool,
            client_extensions: &ClientExtensionResults,
        ) -> Result<WebAuthnCredentialInfo, IdentityError>;
        fn complete_webauthn_registration_user_verified(
            realm_id: &RealmId,
            user_id: &UserId,
            client_data_json: &[u8],
            attestation_object: &[u8],
            origin: &str,
            discoverable: bool,
            client_extensions: &ClientExtensionResults,
        ) -> Result<WebAuthnCredentialInfo, IdentityError>;
        fn start_webauthn_authentication(
            realm_id: &RealmId,
            user_id: Option<&UserId>,
            options: &AuthenticationOptions,
        ) -> Result<Vec<u8>, IdentityError>;
        fn complete_webauthn_authentication(
            realm_id: &RealmId,
            params: CompleteAuthenticationParams<'_>,
        ) -> Result<WebAuthnAuthResult, IdentityError>;
        fn complete_webauthn_second_factor(
            realm_id: &RealmId,
            user_id: &UserId,
            params: CompleteAuthenticationParams<'_>,
        ) -> Result<WebAuthnAuthResult, IdentityError>;
        fn sign_in_with_passkey(
            realm_id: &RealmId,
            params: CompleteAuthenticationParams<'_>,
        ) -> Result<WebAuthnAuthResult, IdentityError>;
        fn list_webauthn_credentials(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Vec<WebAuthnCredentialInfo>, IdentityError>;
        fn passkey_prompt_due(
            realm_id: &RealmId,
            user_id: &UserId,
            signed_in: SignedIn,
        ) -> Result<bool, IdentityError>;
        fn dismiss_passkey_prompt(realm: &RealmId, user: &UserId) -> Result<(), IdentityError>;
        fn revoke_webauthn_credential(
            realm_id: &RealmId,
            user_id: &UserId,
            credential_id: &[u8],
        ) -> Result<(), IdentityError>;
        fn remove_own_passkey(
            realm_id: &RealmId,
            user_id: &UserId,
            credential_id: &[u8],
        ) -> Result<(), IdentityError>;
        fn rename_webauthn_credential(
            realm_id: &RealmId,
            user_id: &UserId,
            credential_id: &[u8],
            name: &str,
        ) -> Result<(), IdentityError>;
        fn request_magic_link_to(
            realm_id: &RealmId,
            email: &str,
            return_to: Option<&str>,
        ) -> Result<MagicLinkResponse, IdentityError>;
        fn magic_link_user(
            realm_id: &RealmId,
            token: &str,
        ) -> Result<Option<UserId>, IdentityError>;
        fn redeem_magic_link(
            realm_id: &RealmId,
            token: &str,
        ) -> Result<crate::identity::MagicLinkSignIn, IdentityError>;
        fn register_user(
            realm_id: &RealmId,
            request: RegisterUserRequest,
        ) -> Result<RegisterUserResponse, IdentityError>;
        fn request_password_reset(
            realm_id: &RealmId,
            email: &str,
        ) -> Result<Option<String>, IdentityError>;
        fn reset_password_with_token(
            realm_id: &RealmId,
            token: &str,
            new_password: CleartextPassword,
        ) -> Result<UserId, IdentityError>;
        fn request_password_email(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<PasswordEmail, IdentityError>;
        fn password_link_kind(
            realm_id: &RealmId,
            token: &str,
        ) -> Result<Option<PasswordEmailKind>, IdentityError>;
        fn issue_email_verification_token(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<String, IdentityError>;
        fn request_verification_link(
            realm_id: &RealmId,
            user_id: &UserId,
            asked: bool,
        ) -> Result<Option<String>, IdentityError>;
        fn issue_provider_verification_token(
            realm_id: &RealmId,
            user: &User,
            identity: &crate::identity::federation::ExternalIdentity,
        ) -> Result<String, IdentityError>;
        fn admit_provider_mail(
            realm_id: &RealmId,
            email: &str,
            vouched: bool,
        ) -> Result<(), IdentityError>;
        fn verify_email_token(realm_id: &RealmId, token: &str) -> Result<UserId, IdentityError>;
        fn verify_email_token_from(
            realm_id: &RealmId,
            token: &str,
            origin: VerificationOrigin,
        ) -> Result<UserId, IdentityError>;
        fn verification_asks_for_password(
            realm_id: &RealmId,
            token: &str,
        ) -> Result<bool, IdentityError>;
        fn verify_email_with_password(
            realm_id: &RealmId,
            token: &str,
            password: CleartextPassword,
        ) -> Result<UserId, IdentityError>;
        fn verify_email_with_new_password(
            realm_id: &RealmId,
            token: &str,
            password: CleartextPassword,
        ) -> Result<UserId, IdentityError>;
        fn initiate_email_change(
            realm_id: &RealmId,
            user_id: &UserId,
            new_email: &str,
            access_generation: uuid::Uuid,
        ) -> Result<String, IdentityError>;
        fn get_user_by_former_email(
            realm_id: &RealmId,
            email: &str,
        ) -> Result<Option<User>, IdentityError>;
        fn pending_email_change(realm_id: &RealmId, token: &str) -> Result<types::PendingEmailChange, IdentityError>;
        fn confirm_email_change(realm_id: &RealmId, token: &str) -> Result<types::ChangedEmail, IdentityError>;
        fn check_silent_auth_probe(
            realm_id: &RealmId,
            user_id: &UserId,
            client_id: &str,
            outcome: &str,
        ) -> Result<(), IdentityError>;
        fn userinfo(
            realm_id: &RealmId,
            access_token: &str,
        ) -> Result<UserInfoResponse, IdentityError>;
        fn list_users(
            realm_id: &RealmId,
            page: &PageRequest,
        ) -> Result<PagedResult<User>, IdentityError>;
        fn walk_users(
            realm_id: &RealmId,
            walk: crate::identity::search::UserWalk,
            after: Option<&UserId>,
            limit: u32,
        ) -> Result<crate::identity::search::UserWalkPage, IdentityError>;
        fn user_page_by_cursor(
            realm_id: &RealmId,
            field: crate::identity::search::UserSortField,
            dir: crate::identity::search::SortDir,
            cursor: &crate::identity::search::UserPageCursor,
            limit: u32,
        ) -> Result<crate::identity::search::UserCursorPage, IdentityError>;
        fn list_users_at_position(
            realm_id: &RealmId,
            position: u64,
            limit: u32,
        ) -> Result<PagedResult<User>, IdentityError>;
        fn search_users(
            realm_id: &RealmId,
            query: &str,
            page: &PageRequest,
            sort_field: Option<crate::identity::search::UserSortField>,
            sort_dir: crate::identity::search::SortDir,
        ) -> Result<PagedResult<User>, IdentityError>;
        fn list_realms(page: &PageRequest) -> Result<PagedResult<Realm>, IdentityError>;
        fn search_realms(
            query: &str,
            page: &PageRequest,
            sort_field: Option<crate::identity::search::RealmSortField>,
            sort_dir: crate::identity::search::SortDir,
        ) -> Result<PagedResult<Realm>, IdentityError>;
        fn list_clients(
            realm_id: &RealmId,
            page: &PageRequest,
        ) -> Result<PagedResult<OAuthClient>, IdentityError>;
        fn get_client(
            realm_id: &RealmId,
            client_id: &crate::core::ClientId,
        ) -> Result<Option<OAuthClient>, IdentityError>;
        fn authenticate_client(
            realm_id: &RealmId,
            client_id: &crate::core::ClientId,
            client_secret: Option<&str>,
        ) -> Result<(), IdentityError>;
        fn authenticate_confidential_client(
            realm_id: &RealmId,
            client_id: &crate::core::ClientId,
            client_secret: Option<&str>,
        ) -> Result<(), IdentityError>;
        fn update_client(
            realm_id: &RealmId,
            client_id: &crate::core::ClientId,
            request: &UpdateClientRequest,
        ) -> Result<OAuthClient, IdentityError>;
        fn mark_client_declared(
            realm_id: &RealmId,
            client_id: &ClientId,
        ) -> Result<(), IdentityError>;
        fn update_client_from_config(
            realm_id: &RealmId,
            client_id: &crate::core::ClientId,
            declared: &crate::identity::DeclaredClient,
        ) -> Result<OAuthClient, IdentityError>;
        fn regenerate_client_secret(
            realm_id: &RealmId,
            client_id: &crate::core::ClientId,
        ) -> Result<String, IdentityError>;
        fn delete_client(
            realm_id: &RealmId,
            client_id: &crate::core::ClientId,
        ) -> Result<(), IdentityError>;
        fn bulk_create_users(
            realm_id: &RealmId,
            requests: &[CreateUserRequest],
        ) -> Result<Vec<BulkResult<User>>, IdentityError>;
        fn bulk_disable_users(
            realm_id: &RealmId,
            user_ids: &[UserId],
        ) -> Result<Vec<BulkResult<()>>, IdentityError>;
        fn create_scim_organization(
            realm_id: &RealmId,
            request: &CreateOrganizationRequest,
            external_id: Option<&str>,
        ) -> Result<Organization, IdentityError>;
        fn update_scim_organization(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            request: &UpdateScimOrganizationRequest,
        ) -> Result<ScimMembersStored, IdentityError>;
        fn create_organization(
            realm_id: &RealmId,
            request: &CreateOrganizationRequest,
        ) -> Result<Organization, IdentityError>;
        fn get_organization(
            realm_id: &RealmId,
            org_id: &OrganizationId,
        ) -> Result<Option<Organization>, IdentityError>;
        fn get_organization_by_slug(
            realm_id: &RealmId,
            slug: &str,
        ) -> Result<Option<Organization>, IdentityError>;
        fn update_organization(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            request: &UpdateOrganizationRequest,
        ) -> Result<Organization, IdentityError>;
        fn delete_organization(
            realm_id: &RealmId,
            org_id: &OrganizationId,
        ) -> Result<(), IdentityError>;
        fn list_organizations(
            realm_id: &RealmId,
            page: &PageRequest,
        ) -> Result<PagedResult<Organization>, IdentityError>;
        fn import_organization(
            realm_id: &RealmId,
            org: &Organization,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn add_member(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            user_id: &UserId,
            role: OrganizationRole,
        ) -> Result<OrganizationMembership, IdentityError>;
        fn grant_organization_role(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            user_id: &UserId,
            role_name: &str,
        ) -> Result<bool, IdentityError>;
        fn remove_member(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            user_id: &UserId,
        ) -> Result<(), IdentityError>;
        fn update_member_role(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            user_id: &UserId,
            new_role: OrganizationRole,
        ) -> Result<OrganizationMembership, IdentityError>;
        fn get_membership(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            user_id: &UserId,
        ) -> Result<Option<OrganizationMembership>, IdentityError>;
        fn membership_as_stored(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            user_id: &UserId,
        ) -> Result<Option<Precondition>, IdentityError>;
        fn list_members(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            cursor: Option<&str>,
            limit: usize,
        ) -> Result<Page<OrganizationMembership>, IdentityError>;
        fn list_user_organizations(
            realm_id: &RealmId,
            user_id: &UserId,
            cursor: Option<&str>,
            limit: usize,
        ) -> Result<Page<OrganizationMembership>, IdentityError>;
        fn create_invitation(
            realm_id: &RealmId,
            request: &CreateInvitationRequest,
        ) -> Result<(OrganizationInvitation, String), IdentityError>;
        fn accept_invitation(
            realm_id: &RealmId,
            token: &str,
            acceptor: InvitationAcceptor,
        ) -> Result<OrganizationMembership, IdentityError>;
        fn invitation_details(
            realm_id: &RealmId,
            token: &str,
        ) -> Result<InvitationDetails, IdentityError>;
        fn revoke_invitation(
            realm_id: &RealmId,
            invitation_id: &InvitationId,
        ) -> Result<(), IdentityError>;
        fn list_invitations(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            cursor: Option<&str>,
            limit: usize,
        ) -> Result<Page<OrganizationInvitation>, IdentityError>;
        fn get_consent(
            realm_id: &RealmId,
            key: &ConsentKey,
        ) -> Result<Option<ConsentRecord>, IdentityError>;
        fn list_consents_by_user(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Vec<ConsentListEntry>, IdentityError>;
        fn consent_preview(
            realm_id: &RealmId,
            key: &ConsentKey,
            scopes: &[String],
        ) -> Result<ConsentPreview, IdentityError>;
        fn grant_consent(
            realm_id: &RealmId,
            grant: &ConsentGrant,
        ) -> Result<ConsentRecord, IdentityError>;
        fn revoke_consent(
            realm_id: &RealmId,
            user_id: &UserId,
            client_id: &crate::core::ClientId,
            actor: &crate::audit::Actor,
        ) -> Result<usize, IdentityError>;
        fn revoke_all_consents_for_user(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<usize, IdentityError>;
        fn put_pending_authorization(
            realm_id: &RealmId,
            request: &PendingAuthorizationRequest,
        ) -> Result<String, IdentityError>;
        fn take_pending_authorization(
            realm_id: &RealmId,
            ticket: &str,
        ) -> Result<PendingAuthorizationRequest, IdentityError>;
        fn get_pending_authorization(
            realm_id: &RealmId,
            ticket: &str,
        ) -> Result<Option<PendingAuthorizationRequest>, IdentityError>;
        fn issue_authorization_code(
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
        fn register_idp(config: &federation::IdpConfig) -> Result<(), IdentityError>;
        fn get_idp(
            realm_id: &RealmId,
            idp_id: &crate::core::IdpId,
        ) -> Result<Option<federation::IdpConfig>, IdentityError>;
        fn get_idp_by_name(
            realm_id: &RealmId,
            name: &str,
        ) -> Result<Option<federation::IdpConfig>, IdentityError>;
        fn list_idps(realm_id: &RealmId) -> Result<Vec<federation::IdpConfig>, IdentityError>;
        fn disable_idp(realm_id: &RealmId, idp_id: &crate::core::IdpId) -> Result<(), IdentityError>;
        fn is_administrator(realm_id: &RealmId, user_id: &UserId) -> Result<bool, IdentityError>;
        fn put_federation_state(bag: &federation::StateBag) -> Result<(), IdentityError>;
        fn take_federation_state(
            realm_id: &RealmId,
            state_token: &str,
        ) -> Result<federation::StateBag, IdentityError>;
        fn put_confirm_link_ticket(
            ticket: &federation::ConfirmLinkTicket,
        ) -> Result<(), IdentityError>;
        fn take_confirm_link_ticket(
            realm_id: &RealmId,
            ticket: &str,
        ) -> Result<federation::ConfirmLinkTicket, IdentityError>;
        fn get_federation_state(
            realm_id: &RealmId,
            state_token: &str,
        ) -> Result<federation::StateBag, IdentityError>;
        fn get_confirm_link_ticket(
            realm_id: &RealmId,
            ticket: &str,
        ) -> Result<federation::ConfirmLinkTicket, IdentityError>;
        fn link_external_identity(
            realm_id: &RealmId,
            user_id: &UserId,
            idp_id: &crate::core::IdpId,
            issuer: &str,
            external_sub: &str,
        ) -> Result<(), IdentityError>;
        fn link_confirmed_identity(
            ticket: &federation::ConfirmLinkTicket,
        ) -> Result<(), IdentityError>;
        fn unlink_external_identity(
            realm_id: &RealmId,
            user_id: &UserId,
            idp_id: &crate::core::IdpId,
        ) -> Result<(), IdentityError>;
        fn find_user_by_external_identity(
            realm_id: &RealmId,
            idp_id: &crate::core::IdpId,
            external_sub: &str,
        ) -> Result<Option<UserId>, IdentityError>;
        fn list_external_identities_for_user(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Vec<(crate::core::IdpId, String)>, IdentityError>;
        fn get_or_create_saml_signing_key(
            realm_id: &RealmId,
            issuer_cn: &str,
        ) -> Result<std::sync::Arc<crate::identity::tokens::RsaSigningKey>, IdentityError>;
        fn saml_signing_certificates(
            realm_id: &RealmId,
            issuer_cn: &str,
        ) -> Result<Vec<Vec<u8>>, IdentityError>;
        fn replace_saml_signing_key(
            realm_id: &RealmId,
            step: crate::identity::SamlKeyStep,
        ) -> Result<Vec<u8>, IdentityError>;
        fn put_saml_state(bag: &federation::saml::SamlStateBag) -> Result<(), IdentityError>;
        fn take_saml_state(
            realm_id: &RealmId,
            token: &str,
        ) -> Result<federation::saml::SamlStateBag, IdentityError>;
        fn mark_saml_assertion_consumed(
            realm_id: &RealmId,
            idp_id: &crate::core::IdpId,
            assertion_id: &str,
            expires_at_secs: i64,
        ) -> Result<(), IdentityError>;
        fn import_realm(
            request: &CreateRealmRequest,
            requested_id: Option<RealmId>,
            signing_key_pkcs8: Option<&[u8]>,
            restore: Option<&types::RealmRestoreStart>,
        ) -> Result<Realm, IdentityError>;
        fn continue_realm_restore(
            realm_id: &RealmId,
            restore: &types::RealmRestoreStart,
        ) -> Result<(), IdentityError>;
        fn restart_realm_restore(
            realm_id: &RealmId,
            request: &CreateRealmRequest,
            signing_key_pkcs8: Option<&[u8]>,
            restore: &types::RealmRestoreStart,
        ) -> Result<(), IdentityError>;
        fn renew_realm_restore(
            realm_id: &RealmId,
            run: types::RestoreRunId,
        ) -> Result<(), IdentityError>;
        fn stop_realm_restore(
            realm_id: &RealmId,
            run: types::RestoreRunId,
        ) -> Result<(), IdentityError>;
        fn finish_realm_restore(
            realm_id: &RealmId,
            run: types::RestoreRunId,
        ) -> Result<(), IdentityError>;
        fn check_importable_hash(
            realm_id: &RealmId,
            phc_string: &str,
        ) -> Result<(), IdentityError>;
        fn import_user(
            realm_id: &RealmId,
            request: &ImportUserRequest,
        ) -> Result<User, IdentityError>;
        fn import_admin_user(request: &ImportUserRequest) -> Result<User, IdentityError>;
        fn import_system_realm_signing_key(
            pkcs8: &[u8],
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn preview_system_realm_signing_key(
            pkcs8: &[u8],
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn check_archived_realm_keys(
            realm_id: &RealmId,
            signing_key_pkcs8: Option<&[u8]>,
            id_token_rsa_pkcs8: Option<&[u8]>,
        ) -> Result<(), IdentityError>;
        fn restorable_realm_settings(config: &RealmConfig) -> Result<RealmConfig, IdentityError>;
        fn import_client(
            realm_id: &RealmId,
            request: &ImportClientRequest,
        ) -> Result<OAuthClient, IdentityError>;
        fn validate_import_client(
            realm_id: &RealmId,
            request: &ImportClientRequest,
        ) -> Result<(), IdentityError>;
        fn seed_demo_users(
            realm_id: &RealmId,
            password: CleartextPassword,
            spec: &DemoSeedSpec,
        ) -> Result<DemoSeedOutcome, IdentityError>;
        fn set_scim_external_id(
            realm_id: &RealmId,
            user_id: &UserId,
            external_id: &str,
        ) -> Result<(), IdentityError>;
        fn clear_scim_external_id(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<(), IdentityError>;
        fn get_scim_external_id(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Option<String>, IdentityError>;
        fn find_user_by_scim_external_id(
            realm_id: &RealmId,
            external_id: &str,
        ) -> Result<Option<User>, IdentityError>;
        fn set_scim_group_external_id(
            realm_id: &RealmId,
            org_id: &OrganizationId,
            external_id: &str,
        ) -> Result<(), IdentityError>;
        fn clear_scim_group_external_id(
            realm_id: &RealmId,
            org_id: &OrganizationId,
        ) -> Result<(), IdentityError>;
        fn get_scim_group_external_id(
            realm_id: &RealmId,
            org_id: &OrganizationId,
        ) -> Result<Option<String>, IdentityError>;
        fn find_group_by_scim_external_id(
            realm_id: &RealmId,
            external_id: &str,
        ) -> Result<Option<Organization>, IdentityError>;
        fn create_webhook(
            realm_id: &RealmId,
            req: &CreateWebhookRequest,
        ) -> Result<Webhook, IdentityError>;
        fn get_webhook(
            realm_id: &RealmId,
            webhook_id: &WebhookId,
        ) -> Result<Option<Webhook>, IdentityError>;
        fn list_webhooks(
            realm_id: &RealmId,
            page: &PageRequest,
        ) -> Result<PagedResult<Webhook>, IdentityError>;
        fn update_webhook(
            realm_id: &RealmId,
            webhook_id: &WebhookId,
            req: &UpdateWebhookRequest,
        ) -> Result<Webhook, IdentityError>;
        fn delete_webhook(realm_id: &RealmId, webhook_id: &WebhookId) -> Result<(), IdentityError>;
        fn create_agent_with_login(
            realm_id: &RealmId,
            request: &types::CreateAgentRequest,
            login: &types::AgentLoginRequest,
            caller: Option<&crate::core::UserId>,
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
            caller: Option<&crate::core::UserId>,
        ) -> Result<types::Agent, IdentityError>;
        fn delete_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
            caller: Option<&crate::core::UserId>,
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
            caller: Option<&crate::core::UserId>,
        ) -> Result<types::Agent, IdentityError>;
        fn reactivate_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
            caller: Option<&crate::core::UserId>,
        ) -> Result<types::Agent, IdentityError>;
        fn revoke_agent(
            realm_id: &RealmId,
            agent_id: &AgentId,
            caller: Option<&crate::core::UserId>,
        ) -> Result<types::Agent, IdentityError>;
        fn serve_token_agent(realm_id: &RealmId, claims: &TokenClaims) -> Result<(), IdentityError>;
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
        fn sweep_expired(
            realm_id: &RealmId,
        ) -> Result<crate::identity::cleanup::CleanupStats, IdentityError>;
        fn merge_search_index(
            realm_id: &RealmId,
            max_entries: usize,
        ) -> Result<usize, IdentityError>;
        fn import_mfa_factor(
            realm_id: &RealmId,
            factor: &MfaFactorExport,
            overwrite: bool,
        ) -> Result<crate::core::ImportOutcome, IdentityError>;
        fn import_organization_membership(
            realm_id: &RealmId,
            membership: &OrganizationMembership,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn import_consent(
            realm_id: &RealmId,
            consent: &ConsentExport,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn export_all_agents(realm_id: &RealmId) -> Result<Vec<AgentExport>, IdentityError>;
        fn import_agent(
            realm_id: &RealmId,
            export: &AgentExport,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn export_all_identity_providers(
            realm_id: &RealmId,
        ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError>;
        fn import_identity_provider(
            realm_id: &RealmId,
            idp: &crate::identity::federation::IdpConfig,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn import_federation_link(
            realm_id: &RealmId,
            link: &FederationLinkExport,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn export_all_webhooks(realm_id: &RealmId) -> Result<Vec<Webhook>, IdentityError>;
        fn import_webhook(
            realm_id: &RealmId,
            webhook: &Webhook,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn export_realm_saml_key(
            realm_id: &RealmId,
        ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, IdentityError>;
        fn import_realm_saml_key(
            realm_id: &RealmId,
            plaintext_json: &[u8],
        ) -> Result<(), IdentityError>;
        fn import_scim_mapping(
            realm_id: &RealmId,
            mapping: &ScimMappingExport,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn import_invitation(
            realm_id: &RealmId,
            invitation: &OrganizationInvitation,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn export_retiring_signing_keys(
            realm_id: &RealmId,
        ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError>;
        fn import_retiring_signing_key(
            realm_id: &RealmId,
            key: &RetiringSigningKeyExport,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn export_realm_signing_key_pkcs8(realm_id: &RealmId) -> Result<Vec<u8>, IdentityError>;
        fn export_realm_id_token_rsa_key(
            realm_id: &RealmId,
        ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, IdentityError>;
        fn import_realm_id_token_rsa_key(
            realm_id: &RealmId,
            pkcs8: &[u8],
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn export_retiring_id_token_rsa_keys(
            realm_id: &RealmId,
        ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError>;
        fn import_retiring_id_token_rsa_key(
            realm_id: &RealmId,
            key: &RetiringSigningKeyExport,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn import_revocation(
            realm_id: &RealmId,
            revocation: &RevocationExport,
            overwrite: bool,
        ) -> Result<ImportOutcome, IdentityError>;
        fn issue_email_otp(
            realm_id: &RealmId,
            email: &str,
            otp_hmac_key_bytes: &[u8],
            email_service: &Arc<email::EmailService>,
            realm_branding: Option<&email::EmailBranding>,
            now_unix_ts: u64,
        ) -> Result<String, IdentityError>;
        fn verify_email_otp(
            realm_id: &RealmId,
            nonce: &str,
            email: &str,
            candidate_code: &str,
            otp_hmac_key_bytes: &[u8],
            now_unix_ts: u64,
        ) -> Result<(), IdentityError>;
        fn check_and_record_dpop_jti(
            realm_id: &RealmId,
            jti: &str,
            now_secs: i64,
        ) -> Result<(), IdentityError>;
        fn get_realm_dpop_nonce_secret(realm_id: &RealmId) -> Result<[u8; 32], IdentityError>;
        fn register_protected_resource(
            realm_id: &RealmId,
            request: &types::RegisterProtectedResourceRequest,
        ) -> Result<types::ProtectedResource, IdentityError>;
        fn get_protected_resource(
            realm_id: &RealmId,
            resource_id: &ResourceServerId,
        ) -> Result<Option<types::ProtectedResource>, IdentityError>;
        fn list_protected_resources(
            realm_id: &RealmId,
        ) -> Result<Vec<types::ProtectedResource>, IdentityError>;
        fn update_protected_resource(
            realm_id: &RealmId,
            resource_id: &ResourceServerId,
            request: &types::UpdateProtectedResourceRequest,
        ) -> Result<types::ProtectedResource, IdentityError>;
        fn delete_protected_resource(
            realm_id: &RealmId,
            resource_id: &ResourceServerId,
        ) -> Result<(), IdentityError>;
        fn reconcile_protected_resources(
            realm_id: &RealmId,
            declared: &[types::RegisterProtectedResourceRequest],
        ) -> Result<types::ProtectedResourceReconcileReport, IdentityError>;
        fn canonical_protected_resource(
            realm_id: &RealmId,
            resource: &str,
        ) -> Result<String, IdentityError>;
        fn rfc8693_token_exchange(
            realm_id: &RealmId,
            request: &types::Rfc8693Request,
        ) -> Result<types::Rfc8693Response, IdentityError>;
        fn check_and_record_actor_jti(
            realm_id: &RealmId,
            jti: &str,
            now_secs: i64,
            exp_secs: i64,
        ) -> Result<(), IdentityError>;
        fn list_delegation_grants(
            realm_id: &RealmId,
            user_sub: &str,
        ) -> Result<Vec<types::DelegationGrantEntry>, IdentityError>;
        fn revoke_delegation_grant(
            realm_id: &RealmId,
            delegation_id: &str,
            user_sub: &str,
        ) -> Result<(), IdentityError>;
        fn create_approval_request(
            realm_id: &RealmId,
            claims: &crate::identity::tokens::TokenClaims,
            request: &types::CreateApprovalRequestInput,
        ) -> Result<types::ApprovalRequest, IdentityError>;
        fn get_approval_request(
            realm_id: &RealmId,
            request_id: &str,
        ) -> Result<types::ApprovalRequest, IdentityError>;
        fn get_approval_request_of_agent(
            realm_id: &RealmId,
            agent_id: &crate::core::AgentId,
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
        fn list_approval_requests(
            realm_id: &RealmId,
            user_id: Option<&crate::core::UserId>,
            status_filter: Option<types::ApprovalRequestStatus>,
            cursor: Option<&str>,
            limit: usize,
        ) -> Result<types::Page<types::ApprovalRequest>, IdentityError>;
        fn authorize_approved_call(
            realm_id: &RealmId,
            claims: &crate::identity::tokens::TokenClaims,
            capability_token: &str,
            call: &types::ToolCall,
        ) -> Result<crate::core::AgentId, IdentityError>;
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
        fn revoke_aat(realm_id: &RealmId, jti: &str) -> Result<(), IdentityError>;
        fn issue_transaction_token(
            realm_id: &RealmId,
            request: &types::CreateTransactionTokenRequest,
        ) -> Result<types::TransactionTokenResponse, IdentityError>;
        fn consume_transaction_token(
            realm_id: &RealmId,
            token: &str,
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
        fn move_realm_users(
            source: &RealmId,
            destination: &RealmId,
            opts: &CrossRealmMigrateOptions,
        ) -> Result<CrossRealmMigrationReport, IdentityError>;
        fn realm_move_history() -> Result<Vec<MigrationHistoryRecord>, IdentityError>;
    }
    hashing {
        fn create_user_with_password(
            realm_id: &RealmId,
            request: &CreateUserRequest,
            password: CleartextPassword,
            status: UserStatus,
        ) -> Result<User, IdentityError>;
        fn set_password(
            realm_id: &RealmId,
            user_id: &UserId,
            password: CleartextPassword,
        ) -> Result<(), IdentityError>;
        fn verify_password(
            realm_id: &RealmId,
            user_id: &UserId,
            password: CleartextPassword,
        ) -> Result<bool, IdentityError>;
        fn verify_password_from_known_device(
            realm_id: &RealmId,
            user_id: &UserId,
            password: CleartextPassword,
            known_since: Timestamp,
        ) -> Result<bool, IdentityError>;
        fn verify_totp_enrollment(
            realm_id: &RealmId,
            user_id: &UserId,
            code: &str,
        ) -> Result<(), IdentityError>;
        fn verify_recovery_code(
            realm_id: &RealmId,
            user_id: &UserId,
            code: &str,
        ) -> Result<(), IdentityError>;
        fn check_new_password(
            realm_id: &RealmId,
            user_id: &UserId,
            password: CleartextPassword,
        ) -> Result<(), IdentityError>;
        fn confirm_totp_replacement(
            realm_id: &RealmId,
            user_id: &UserId,
            access_generation: uuid::Uuid,
            code: &str,
        ) -> Result<uuid::Uuid, IdentityError>;
        fn regenerate_recovery_codes(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Vec<String>, IdentityError>;
    }
    infallible {
        fn login_lockout_remaining(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Option<std::time::Duration>;
        fn mfa_lockout_remaining(realm_id: &RealmId, user_id: &UserId) -> std::time::Duration;
        fn ip_login_retry_after_secs(realm_id: &RealmId, ip: &str) -> u64;
        fn jwks() -> JwksDocument;
        fn oidc_discovery() -> OidcDiscoveryDocument;
        fn import_users(
            realm_id: &RealmId,
            requests: &[ImportUserRequest],
            audit_ctx: &AuditContext,
        ) -> Vec<Result<User, IdentityError>>;
        fn restore_users(
            realm_id: &RealmId,
            requests: &[ImportUserRequest],
        ) -> Vec<Result<User, IdentityError>>;
        fn active_org_context(
            realm_id: &RealmId,
            user_id: &UserId,
            org_id: Option<OrganizationId>,
        ) -> Option<OrganizationId>;
        fn is_storage_healthy() -> bool;
        fn is_write_fenced() -> bool;
        fn password_pepper_versions() -> Vec<u32>;
        fn is_disk_full() -> bool;
    }
    own_error {
        fn validate_ra_token(
            realm_id: &RealmId,
            token: &str,
            now: Timestamp,
        ) -> Result<ra_token::RaClaims, ra_token::RaTokenError>;
    }
    effect_only {
        fn verification_mail_not_sent(realm_id: &RealmId, email: &str);
        fn dummy_verify_password(password: CleartextPassword);
        fn dummy_verify_password_for_realm(realm_id: &RealmId, password: CleartextPassword);
        fn record_ip_login_attempt(realm_id: &RealmId, ip: &str);
        fn record_failed_sign_in(realm_id: &RealmId, method: &str, reason: &str);
        fn record_provider_sign_in(event: &crate::audit::CreateAuditEvent);
        fn record_second_factor_failure(realm_id: &RealmId, user_id: &UserId);
        fn clear_second_factor_failures(realm_id: &RealmId, user_id: &UserId);
    }
}

#[cfg(test)]
mod tests;
