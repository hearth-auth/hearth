use crate::audit::AuditContext;
use crate::core::{PageRequest, PagedResult, RealmId, UserId};
use crate::identity::federation::{ExternalIdentity, FederatedAddress};
use crate::identity::{
    BeforeUserWrite, BulkResult, CleartextPassword, CreateScimUserRequest, CreateUserRequest,
    DeclaredUser, DemoSeedOutcome, DemoSeedSpec, IdentityError, ScimUserChange,
    UpdateScimUserRequest, UpdateUserRequest, User, UserStatus,
};
use crate::rbac::OperatorTurn;

pub trait UserEngine: Send + Sync {
    fn create_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
    ) -> Result<User, IdentityError>;

    fn create_user_with_password(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        password: &CleartextPassword,
        status: UserStatus,
    ) -> Result<User, IdentityError>;

    fn provision_federated_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        identity: &ExternalIdentity,
        address: FederatedAddress,
    ) -> Result<User, IdentityError>;

    fn create_admin_user(&self, request: &CreateUserRequest) -> Result<User, IdentityError>;

    fn get_user(&self, realm_id: &RealmId, user_id: &UserId)
        -> Result<Option<User>, IdentityError>;

    fn get_user_by_email(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IdentityError>;

    fn get_user_by_former_email(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IdentityError>;

    fn update_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
    ) -> Result<User, IdentityError>;

    fn sign_in_methods(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<&'static str>, IdentityError>;

    fn awaits_first_proof(&self, realm_id: &RealmId, user: &User) -> Result<bool, IdentityError>;

    fn unproven_sign_in_methods(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<&'static str>, IdentityError>;

    fn create_scim_user(
        &self,
        realm_id: &RealmId,
        request: &CreateScimUserRequest,
    ) -> Result<User, IdentityError>;

    fn create_declared_user(
        &self,
        realm_id: &RealmId,
        declared: &DeclaredUser<'_>,
        before_write: &BeforeUserWrite<'_>,
    ) -> Result<User, IdentityError>;

    fn update_scim_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateScimUserRequest,
        turn: Option<&OperatorTurn>,
    ) -> Result<ScimUserChange, IdentityError>;

    fn delete_user(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError>;

    fn update_user_in_turn(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: Option<&AuditContext>,
        turn: Option<&OperatorTurn>,
    ) -> Result<User, IdentityError>;

    fn delete_user_in_turn(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        audit_ctx: Option<&AuditContext>,
        turn: Option<&OperatorTurn>,
    ) -> Result<(), IdentityError>;

    fn create_user_attributed(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError>;

    fn update_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError>;

    fn complete_profile(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        answers: &std::collections::BTreeMap<String, String>,
    ) -> Result<bool, IdentityError>;

    fn delete_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        audit_ctx: &AuditContext,
    ) -> Result<(), IdentityError>;

    fn list_users(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<User>, IdentityError>;

    fn walk_users(
        &self,
        realm_id: &RealmId,
        walk: crate::identity::search::UserWalk,
        after: Option<&UserId>,
        limit: u32,
    ) -> Result<crate::identity::search::UserWalkPage, IdentityError>;

    fn user_page_by_cursor(
        &self,
        realm_id: &RealmId,
        field: crate::identity::search::UserSortField,
        dir: crate::identity::search::SortDir,
        cursor: &crate::identity::search::UserPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::UserCursorPage, IdentityError>;

    fn list_users_at_position(
        &self,
        realm_id: &RealmId,
        position: u64,
        limit: u32,
    ) -> Result<PagedResult<User>, IdentityError>;

    fn search_users(
        &self,
        realm_id: &RealmId,
        query: &str,
        page: &PageRequest,
        sort_field: Option<crate::identity::search::UserSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<PagedResult<User>, IdentityError>;

    fn bulk_create_users(
        &self,
        realm_id: &RealmId,
        requests: &[CreateUserRequest],
    ) -> Result<Vec<BulkResult<User>>, IdentityError>;

    fn bulk_disable_users(
        &self,
        realm_id: &RealmId,
        user_ids: &[UserId],
    ) -> Result<Vec<BulkResult<()>>, IdentityError>;

    fn seed_demo_users(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        spec: &DemoSeedSpec,
    ) -> Result<DemoSeedOutcome, IdentityError>;
}
