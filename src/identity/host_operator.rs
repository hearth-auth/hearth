use thiserror::Error;

use crate::audit::{
    Actor, AuditAction, AuditContext, AuditEngine, AuditMetadata, CreateAuditEvent,
};
use crate::core::{PageRequest, RealmId, UserId, MAX_PAGE_LIMIT};
use crate::identity::{
    CreateUserRequest, IdentityEngine, IdentityError, UpdateUserRequest, UserStatus,
};
use crate::rbac::{AssignRoleRequest, RbacEngine, RbacError, Scope, Subject};

const OPERATOR_PERMISSION: &str = "hearth.admin";

pub struct HostOperator {
    pub user_id: UserId,
    pub setup_token: String,
    pub other_operators: usize,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HostOperatorError {
    #[error(
        "this store was never set up. Check that --data-dir or --config names the right store. For \
         a new server, start `hearth serve` and create the first administrator on the setup page"
    )]
    NotSetUp,
    #[error(
        "the system realm already has an account with this address, and this command never \
         changes an existing account. Use another address, or let another administrator help \
         that account in the console"
    )]
    AddressTaken,
    #[error(
        "the role realm.admin of the system realm no longer gives hearth.admin, so the new \
         account would not be an administrator. No account was created"
    )]
    RoleWithoutRights,
    #[error("{0}")]
    Identity(#[from] IdentityError),
    #[error("{0}")]
    Rbac(#[from] RbacError),
    #[error("the audit log could not be written: {0}")]
    Audit(#[from] crate::audit::AuditError),
}

#[derive(serde::Serialize)]
struct IssuedOnHost {
    issuer: &'static str,
    issued_via: &'static str,
}

#[derive(serde::Serialize)]
struct AdminRole {
    object_type: &'static str,
    object_id: &'static str,
    role: &'static str,
}

pub fn create_host_operator(
    identity: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    audit: &dyn AuditEngine,
    request: &CreateUserRequest,
) -> Result<HostOperator, HostOperatorError> {
    let who = AuditContext {
        actor: Actor::System,
        metadata: Some(AuditMetadata::of(&IssuedOnHost {
            issuer: "host CLI",
            issued_via: "hearth admin create",
        })),
    };
    crate::audit::acting_as(Some(who), || create(identity, rbac, audit, request))
}

fn create(
    identity: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    audit: &dyn AuditEngine,
    request: &CreateUserRequest,
) -> Result<HostOperator, HostOperatorError> {
    let system = crate::identity::keys::system_realm_id();
    let nobody = identity
        .list_users(&system, &PageRequest::new(0, 1))?
        .items
        .is_empty();
    if nobody && super::onboarding::is_first_run(identity)? {
        return Err(HostOperatorError::NotSetUp);
    }
    if identity
        .get_user_by_email(&system, &request.email)?
        .is_some()
    {
        return Err(HostOperatorError::AddressTaken);
    }
    let other_operators = active_operators(identity, rbac, &system)?;
    let user_id = identity.create_admin_user(request)?.id().clone();
    let made = make_operator(identity, rbac, audit, &system, &user_id);
    let setup_token = made.inspect_err(|_| {
        if let Err(e) = identity.delete_user(&system, &user_id) {
            tracing::error!(error = %e, user_id = %user_id, "the unfinished account stays");
        }
    })?;
    Ok(HostOperator {
        user_id,
        setup_token,
        other_operators,
    })
}

fn make_operator(
    identity: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    audit: &dyn AuditEngine,
    system: &RealmId,
    user_id: &UserId,
) -> Result<String, HostOperatorError> {
    let active = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..UpdateUserRequest::default()
    };
    identity.update_user(system, user_id, &active)?;
    let setup_token = identity.request_password_email(system, user_id)?.token;
    give_admin_role(rbac, system, user_id)?;
    if !is_operator(rbac, system, user_id)? {
        return Err(HostOperatorError::RoleWithoutRights);
    }
    let role = AdminRole {
        object_type: "hearth",
        object_id: "admin",
        role: "admin",
    };
    audit.append(&CreateAuditEvent {
        realm_id: system.clone(),
        actor: Actor::System.label(),
        action: AuditAction::RoleAssigned,
        resource_type: "user".to_string(),
        resource_id: user_id.as_uuid().to_string(),
        metadata: Some(AuditMetadata::of(&role)),
    })?;
    Ok(setup_token)
}

pub(super) fn give_admin_role(
    rbac: &dyn RbacEngine,
    realm: &RealmId,
    user_id: &UserId,
) -> Result<(), RbacError> {
    rbac.seed_realm(realm)?;
    let role = rbac
        .get_role_by_name(realm, "realm.admin")?
        .ok_or(RbacError::RoleNotFound)?;
    rbac.assign_role(
        realm,
        &AssignRoleRequest {
            subject: Subject::User(user_id.clone()),
            role_id: role.id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )?;
    Ok(())
}

fn is_operator(rbac: &dyn RbacEngine, realm: &RealmId, user: &UserId) -> Result<bool, RbacError> {
    let held = rbac.resolve_uncapped(user, realm, None)?;
    Ok(held
        .permissions
        .iter()
        .any(|p| p.as_str() == OPERATOR_PERMISSION))
}

fn active_operators(
    identity: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    system: &RealmId,
) -> Result<usize, HostOperatorError> {
    let mut found = 0;
    let mut offset = 0;
    loop {
        let page = identity.list_users(system, &PageRequest::new(offset, MAX_PAGE_LIMIT))?;
        for user in &page.items {
            if user.status() == UserStatus::Active && is_operator(rbac, system, user.id())? {
                found += 1;
            }
        }
        offset += page.items.len() as u64;
        if page.items.is_empty() || offset >= page.total {
            return Ok(found);
        }
    }
}
