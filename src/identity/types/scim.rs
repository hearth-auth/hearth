use super::{CreateUserRequest, UpdateUserRequest, User, UserStatus};
use crate::audit::AuditContext;
use crate::core::{Timestamp, UserId};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ExternalIdChange {
    #[default]
    Keep,
    Set(String),
    Clear,
}

#[derive(Debug, Clone)]
pub struct CreateScimUserRequest {
    pub user: CreateUserRequest,
    pub status: UserStatus,
    pub external_id: Option<String>,
    pub reuse_reserved_email: bool,
    pub audit: Option<AuditContext>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateScimUserRequest {
    pub user: UpdateUserRequest,
    pub external_id: ExternalIdChange,
    pub expected_updated_at: Option<Timestamp>,
    pub audit: Option<AuditContext>,
}

#[derive(Debug, Clone)]
pub struct ScimUserChange {
    pub before: User,
    pub after: User,
    pub external_id_changed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateScimOrganizationRequest {
    pub name: Option<String>,
    pub external_id: ExternalIdChange,
    pub expected_updated_at: Option<Timestamp>,
    pub add_members: Vec<UserId>,
    pub remove_members: Vec<UserId>,
    pub audit: Option<AuditContext>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimMembersStored {
    All,
    Part,
}
