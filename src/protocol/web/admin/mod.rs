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
use super::templates::{render, Flash};
use super::WebState;
use crate::config::{Config, ValidationIssue};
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
pub mod api_tokens;
pub mod approvals;
pub mod clients;
pub mod groups;
pub mod identity_providers;
pub mod migrations;
pub mod onboarding;
pub mod orgs;
pub mod pagination;
pub mod query;
pub mod rbac;
pub mod realms;
pub mod users;
pub mod webhooks;

pub use abuse::*;
pub use api_tokens::*;
pub use approvals::*;
pub use clients::*;
pub use groups::*;
pub use identity_providers::*;
pub use migrations::*;
pub use onboarding::*;
pub use orgs::*;
pub use pagination::{
    AdminPageParams, PaginationView, PrevNextPager, DEFAULT_PER_PAGE, PAGE_SIZES,
};
pub use query::DedupQuery;
pub use rbac::*;
pub use realms::*;
pub use users::*;
pub use webhooks::*;

#[derive(Debug, Deserialize)]
pub struct PaginationParams {
    pub cursor: Option<String>,
}

impl PaginationParams {
    pub fn as_page_request(&self, per_page: u32) -> crate::core::PageRequest {
        let offset: u64 = self
            .cursor
            .as_deref()
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        crate::core::PageRequest::new(offset, per_page)
    }

    pub fn next_cursor_from<T>(result: &crate::core::PagedResult<T>) -> Option<String> {
        let next = result.offset + result.items.len() as u64;
        if next < result.total {
            Some(next.to_string())
        } else {
            None
        }
    }
}

pub struct UserRoleAssignmentRow {
    pub assignment_id: String,
    pub role_id: String,
    pub role_name: String,
    pub scope_label: String,
    pub scope_raw: String,
    pub permissions: Vec<String>,
}

pub struct RoleInheritedGroup {
    pub role_name: String,
    pub scope_label: String,
    pub permissions: Vec<String>,
}

pub struct AvailableRole {
    pub id: String,
    pub name: String,
    pub description: String,
    pub scope_kind: String,
    pub permissions: Vec<String>,
}

pub struct AvailableOrg {
    pub id: String,
    pub name: String,
}

pub struct UserPermissionGrantRow {
    pub permission: String,
    pub scope_label: String,
    pub scope_raw: String,
}

fn check_user_admin(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> bool {
    match state
        .rbac
        .resolve_permissions(user_id, realm_id, None, None)
    {
        Ok(resolved) => resolved
            .permissions
            .iter()
            .any(|p| p.as_str() == "hearth.admin"),
        Err(_) => false,
    }
}
fn set_user_admin(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
    grant: bool,
) -> Result<(), crate::rbac::RbacError> {
    state.rbac.seed_realm(realm_id)?;
    let role = state
        .rbac
        .get_role_by_name(realm_id, "realm.admin")?
        .ok_or(crate::rbac::RbacError::RoleNotFound)?;
    if grant {
        state.rbac.assign_role(
            realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(user_id.clone()),
                role_id: role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )?;
    } else {
        let assignments = state.rbac.list_user_assignments(realm_id, user_id)?;
        for a in assignments {
            if a.role_id == role.id {
                state.rbac.unassign_role(realm_id, &a.id)?;
            }
        }
    }
    Ok(())
}

fn format_ts(ts: crate::core::Timestamp) -> String {
    super::format_ts(ts)
}

fn format_ts_relative(ts: crate::core::Timestamp, now: crate::core::Timestamp) -> String {
    super::format_ts_relative(ts, now)
}

fn format_micros_human(micros: i64) -> String {
    let secs = micros / 1_000_000;
    if secs <= 0 {
        return "0s".to_string();
    }
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;

    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if mins > 0 {
        parts.push(format!("{mins}m"));
    }
    if s > 0 || parts.is_empty() {
        parts.push(format!("{s}s"));
    }
    parts.join(" ")
}

fn format_kib_human(kib: u32) -> String {
    if kib >= 1024 {
        let mib = f64::from(kib) / 1024.0;
        if (mib.fract()).abs() < f64::EPSILON {
            format!("{} MiB ({kib} KiB)", kib / 1024)
        } else {
            format!("{mib:.1} MiB ({kib} KiB)")
        }
    } else {
        format!("{kib} KiB")
    }
}

fn audit_user_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    target_realm: &Realm,
    target_user_id: &crate::core::UserId,
    op: &'static str,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = match op {
        "create" => AuditAction::UserCreated,
        "update" => AuditAction::UserUpdated,
        "delete" => AuditAction::UserDeleted,
        _ => return,
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: target_realm.id().clone(),
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "user".to_string(),
        resource_id: target_user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "via": "ui" }),
        )),
    }) {
        tracing::warn!(error = %e, "user admin audit append failed");
    }
}

fn audit_role_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    target_user_id: &crate::core::UserId,
    assigned: bool,
    object_type: &str,
    object_id: &str,
    role: &str,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = if assigned {
        AuditAction::RoleAssigned
    } else {
        AuditAction::RoleRevoked
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "user".to_string(),
        resource_id: target_user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
            "via": "ui",
            "object_type": object_type,
            "object_id": object_id,
            "role": role,
        }))),
    }) {
        tracing::warn!(error = %e, "role audit append failed");
    }
}

fn is_htmx_request(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("HX-Request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "true")
}

async fn build_role_assignment_rows(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> Vec<UserRoleAssignmentRow> {
    let assignments = state
        .rbac
        .list_user_assignments(realm_id, user_id)
        .unwrap_or_default();
    let mut rows = Vec::with_capacity(assignments.len());
    for a in assignments {
        let (role_name, mut permissions) = match state.rbac.get_role(realm_id, &a.role_id) {
            Ok(Some(r)) => {
                let perms: Vec<String> = r
                    .permissions
                    .iter()
                    .map(|p| p.as_str().to_string())
                    .collect();
                (r.name, perms)
            }
            _ => (a.role_id.as_uuid().to_string(), Vec::new()),
        };
        permissions.sort_unstable();
        let (scope_label, scope_raw) = match &a.scope {
            crate::rbac::Scope::Realm => ("Realm-wide".to_string(), "realm".to_string()),
            crate::rbac::Scope::Org { org_id } => {
                let org_name = state
                    .identity
                    .get_organization(realm_id, org_id)
                    .await
                    .ok()
                    .flatten()
                    .map_or_else(|| org_id.as_uuid().to_string(), |o| o.name().to_string());
                (
                    format!("Org: {org_name}"),
                    format!("org:{}", org_id.as_uuid()),
                )
            }
        };
        rows.push(UserRoleAssignmentRow {
            assignment_id: a.id.as_uuid().to_string(),
            role_id: a.role_id.as_uuid().to_string(),
            role_name,
            scope_label,
            scope_raw,
            permissions,
        });
    }
    rows.sort_by(|a, b| {
        a.role_name
            .cmp(&b.role_name)
            .then(a.scope_label.cmp(&b.scope_label))
    });
    rows
}

fn build_role_inherited_groups(rows: &[UserRoleAssignmentRow]) -> Vec<RoleInheritedGroup> {
    rows.iter()
        .filter(|r| !r.permissions.is_empty())
        .map(|r| RoleInheritedGroup {
            role_name: r.role_name.clone(),
            scope_label: r.scope_label.clone(),
            permissions: r.permissions.clone(),
        })
        .collect()
}

async fn build_permission_grant_rows(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> Vec<UserPermissionGrantRow> {
    let grants = state
        .rbac
        .list_user_permissions(realm_id, user_id)
        .unwrap_or_default();
    let mut rows = Vec::with_capacity(grants.len());
    for g in grants {
        rows.push({
            let (scope_label, scope_raw) = match &g.scope {
                crate::rbac::Scope::Realm => ("Realm-wide".to_string(), "realm".to_string()),
                crate::rbac::Scope::Org { org_id } => {
                    let org_name = state
                        .identity
                        .get_organization(realm_id, org_id)
                        .await
                        .ok()
                        .flatten()
                        .map_or_else(|| org_id.as_uuid().to_string(), |o| o.name().to_string());
                    (
                        format!("Org: {org_name}"),
                        format!("org:{}", org_id.as_uuid()),
                    )
                }
            };
            UserPermissionGrantRow {
                permission: g.permission.into_string(),
                scope_label,
                scope_raw,
            }
        });
    }
    rows
}

fn collect_realm_permissions(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<String> {
    use std::collections::BTreeSet;
    let roles = state
        .rbac
        .list_roles(realm_id, None, 500)
        .map(|p| p.items)
        .unwrap_or_default();
    let mut set = BTreeSet::new();
    for r in roles {
        for p in r.permissions {
            set.insert(p.into_string());
        }
    }
    set.into_iter().collect()
}

fn collect_org_permissions(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<String> {
    use std::collections::BTreeSet;
    let roles = state
        .rbac
        .list_roles(realm_id, None, 500)
        .map(|p| p.items)
        .unwrap_or_default();
    let mut set = BTreeSet::new();
    for r in roles {
        if !matches!(
            r.scope_kind,
            crate::rbac::RoleScopeKind::Organization | crate::rbac::RoleScopeKind::Any
        ) {
            continue;
        }
        for p in r.permissions {
            set.insert(p.into_string());
        }
    }
    set.into_iter().collect()
}

async fn build_available_orgs(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<AvailableOrg> {
    state
        .identity
        .list_organizations(realm_id, &crate::core::PageRequest::new(0, 200))
        .await
        .map(|p| p.items)
        .unwrap_or_default()
        .into_iter()
        .map(|o| AvailableOrg {
            id: o.id().as_uuid().to_string(),
            name: o.name().to_string(),
        })
        .collect()
}

fn parse_rbac_scope(scope: &str) -> Result<crate::rbac::Scope, String> {
    if scope == "realm" {
        return Ok(crate::rbac::Scope::Realm);
    }
    if let Some(rest) = scope.strip_prefix("org:") {
        let uuid = rest
            .parse::<uuid::Uuid>()
            .map_err(|_| format!("invalid org UUID: {rest}"))?;
        return Ok(crate::rbac::Scope::Org {
            org_id: OrganizationId::new(uuid),
        });
    }
    Err(format!("unrecognised scope: {scope}"))
}
