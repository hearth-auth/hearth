use std::fmt::Write as _;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use serde::Deserialize;

use super::auth::{verify_csrf_form_field, RequireAdmin, RequireCsrf, TargetRealm};
use super::handlers_common::FriendlyForm;
use super::operator_limit::realm_open_to_operators;
use super::templates::{render, Flash};
use super::WebState;
use crate::config::{check_edited, hide_secrets, Config};
use crate::core::{ClientId, InvitationId, OrganizationId, RealmId, SessionId};
use crate::identity::claims_config::ClaimSource;
use crate::identity::oidc::{ClientTrustLevel, RegisterClientRequest, UpdateClientRequest};
use crate::identity::{
    CleartextPassword, CreateInvitationRequest, CreateOrganizationRequest, CreateUserRequest,
    IdentityError, MfaSetting, OAuthClient, OrgMfaSetting, Organization, OrganizationConfig,
    OrganizationInvitation, OrganizationMembership, OrganizationRole, OrganizationStatus, Realm,
    RealmStatus, Session, UpdateOrganizationRequest, UpdateUserRequest, User, UserStatus,
};
use crate::rbac::{
    CreateGroupRequest, CreateRoleRequest, Group, GroupId, GroupMember, Permission, Role, RoleId,
    RoleScopeKind, Scope as RbacScope, UpdateGroupRequest, UpdateRoleRequest,
};

pub use super::auth;
pub(crate) use super::handlers_common;
pub(crate) use super::templates;

pub mod abuse;
pub mod agents;
pub mod api_tokens;
pub mod approvals;
mod audit_events;
pub mod clients;
mod cursor;
mod formatting;
pub mod groups;
mod htmx;
pub mod identity_providers;
pub mod migrations;
pub mod onboarding;
pub mod orgs;
mod own_admin;
pub mod pagination;
pub mod query;
pub mod rbac;
mod rbac_scope;
pub mod realm_claims;
pub mod realms;
mod user_access;
mod user_admin;
pub mod users;
pub mod webhooks;

pub use abuse::*;
pub use agents::*;
pub use api_tokens::*;
pub use approvals::*;
use audit_events::{audit_role_event, record_change, remove_held_role, RoleNotRemoved};
pub use clients::*;
pub use cursor::PaginationParams;
use formatting::{format_kib_human, format_micros_human, format_ts, format_ts_relative};
pub use groups::*;
use htmx::is_htmx_request;
pub use identity_providers::*;
pub use migrations::*;
pub use onboarding::*;
pub use orgs::*;
use own_admin::{own_admin_refusal, remove_access, unless_own_rights};
pub use pagination::{
    AdminPageParams, PaginationView, PrevNextPager, DEFAULT_PER_PAGE, PAGE_SIZES,
};
pub use query::DedupQuery;
pub use rbac::*;
use rbac_scope::parse_rbac_scope;
pub use realm_claims::*;
pub use realms::*;
use user_access::{
    assignable_roles, build_available_orgs, build_permission_grant_rows,
    build_role_assignment_rows, build_role_inherited_groups, collect_org_permissions,
    collect_realm_permissions, permission_names_after_denies, AssignableIn,
};
pub use user_access::{
    AvailableOrg, AvailableRole, RoleInheritedGroup, UserPermissionGrantRow, UserRoleAssignmentRow,
};
use user_admin::{check_admin_ends_with_the_role, check_user_admin, set_user_admin};
pub use users::*;
pub use webhooks::*;
