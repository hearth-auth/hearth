use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::{IdentityError, IdentityFacade, User};
use crate::rbac::{AssignRoleRequest, RbacEngine, Scope, Subject};

pub(crate) const DEV_REALM_NAME: &str = "dev-realm";
pub(crate) const DEV_REALM_ADMIN_EMAIL: &str = "admin@dev.local";
pub(crate) const DEV_REALM_ADMIN_PASSWORD: &str = "HearthDev123!";
pub(crate) const SYSTEM_ADMIN_EMAIL: &str = "admin@hearth.test";
pub(crate) const SYSTEM_ADMIN_PASSWORD: &str = "HearthTest123!";

#[derive(Debug, Clone)]
pub(crate) struct DevAccounts {
    pub(crate) system_admin: UserId,
    pub(crate) realm_id: RealmId,
    pub(crate) realm_admin: UserId,
}

fn rbac_internal(context: &str, e: impl std::fmt::Display) -> IdentityError {
    IdentityError::Internal {
        reason: format!("dev accounts: {context}: {e}"),
    }
}

pub(crate) async fn enrol_totp(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    now: Timestamp,
) -> Result<String, IdentityError> {
    let enrolment = identity.enroll_totp(realm_id, user_id).await?;
    let now = u64::try_from(now.as_secs()).unwrap_or_default();
    let code = crate::identity::totp::code_at(&enrolment.secret_base32, now).ok_or_else(|| {
        IdentityError::Internal {
            reason: "dev accounts: TOTP secret did not decode".to_string(),
        }
    })?;
    identity
        .verify_totp_enrollment(realm_id, user_id, &code)
        .await?;
    Ok(enrolment.secret_base32.clone())
}

fn grant_realm_admin(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Result<(), IdentityError> {
    let seeded = rbac.seed_realm(realm_id);
    let role = rbac
        .get_role_by_name(realm_id, "realm.admin")
        .map_err(|e| rbac_internal("role lookup", e))?
        .ok_or_else(|| match seeded {
            Err(e) => rbac_internal("RBAC seed", e),
            Ok(()) => rbac_internal("role lookup", "realm.admin missing"),
        })?;
    rbac.assign_role(
        realm_id,
        &AssignRoleRequest {
            subject: Subject::User(user_id.clone()),
            role_id: role.id.clone(),
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .map_err(|e| rbac_internal("role assignment", e))?;
    Ok(())
}

pub(crate) async fn existing_account(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    email: &str,
) -> Result<Option<User>, IdentityError> {
    match identity.get_user_by_email(realm_id, email)? {
        Some(user) => Ok(Some(user)),
        None => identity.get_user_by_former_email(realm_id, email).await,
    }
}

pub(crate) async fn seed_system_admin(
    identity: &IdentityFacade,
    rbac: &dyn RbacEngine,
    now: Timestamp,
) -> Option<(String, String)> {
    let sys = crate::identity::keys::system_realm_id();
    match existing_account(identity, &sys, SYSTEM_ADMIN_EMAIL).await {
        Ok(Some(_)) => return None,
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(error = %e, "dev accounts: system realm user lookup failed");
            return None;
        }
    }
    let created: Result<String, IdentityError> = async {
        let admin = identity
            .create_admin_user(&crate::identity::CreateUserRequest {
                email: SYSTEM_ADMIN_EMAIL.to_string(),
                display_name: "Dev Admin".to_string(),
                ..Default::default()
            })
            .await?;
        identity
            .update_user(
                &sys,
                admin.id(),
                &crate::identity::UpdateUserRequest {
                    status: Some(crate::identity::UserStatus::Active),
                    ..Default::default()
                },
            )
            .await?;
        identity
            .set_password(
                &sys,
                admin.id(),
                crate::identity::CleartextPassword::from_string(SYSTEM_ADMIN_PASSWORD.to_string()),
            )
            .await?;
        grant_realm_admin(rbac, &sys, admin.id())?;
        enrol_totp(identity, &sys, admin.id(), now).await
    }
    .await;
    match created {
        Ok(secret) => Some((SYSTEM_ADMIN_PASSWORD.to_string(), secret)),
        Err(e) => {
            tracing::warn!(error = %e, "dev accounts: system admin setup failed");
            None
        }
    }
}

pub(crate) async fn provision_dev_realm_admin(
    identity: &IdentityFacade,
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    now: Timestamp,
) -> Result<(UserId, String), IdentityError> {
    let user = identity
        .create_user(
            realm_id,
            &crate::identity::CreateUserRequest {
                email: DEV_REALM_ADMIN_EMAIL.to_string(),
                display_name: "Dev Admin".to_string(),
                ..Default::default()
            },
        )
        .await?;
    let user_id = user.id().clone();
    identity
        .update_user(
            realm_id,
            &user_id,
            &crate::identity::UpdateUserRequest {
                status: Some(crate::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .await?;
    identity
        .set_password(
            realm_id,
            &user_id,
            crate::identity::CleartextPassword::from_string(DEV_REALM_ADMIN_PASSWORD.to_string()),
        )
        .await?;
    grant_realm_admin(rbac, realm_id, &user_id)?;
    let secret = enrol_totp(identity, realm_id, &user_id, now).await?;
    Ok((user_id, secret))
}

pub(crate) async fn create_dev_realm(
    identity: &IdentityFacade,
) -> Result<crate::identity::Realm, IdentityError> {
    identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: DEV_REALM_NAME.to_string(),
            config: Some(crate::identity::RealmConfig {
                mfa_required: Some(true).into(),
                ..Default::default()
            }),
        })
        .await
}

pub(crate) async fn ensure(
    identity: &IdentityFacade,
    rbac: &dyn RbacEngine,
    now: Timestamp,
) -> Result<DevAccounts, IdentityError> {
    let sys = crate::identity::keys::system_realm_id();
    seed_system_admin(identity, rbac, now).await;
    let system_admin = existing_account(identity, &sys, SYSTEM_ADMIN_EMAIL)
        .await?
        .ok_or_else(|| IdentityError::Internal {
            reason: "dev accounts: the system admin could not be created".to_string(),
        })?;

    let realm = match identity.get_realm_by_name(DEV_REALM_NAME).await? {
        Some(realm) => realm,
        None => create_dev_realm(identity).await?,
    };
    let realm_id = realm.id().clone();
    if realm.status() != crate::identity::RealmStatus::Active {
        identity
            .update_realm(
                &realm_id,
                &crate::identity::UpdateRealmRequest {
                    status: Some(crate::identity::RealmStatus::Active),
                    ..Default::default()
                },
            )
            .await?;
    }
    let realm_admin = match existing_account(identity, &realm_id, DEV_REALM_ADMIN_EMAIL).await? {
        Some(user) => user.id().clone(),
        None => {
            provision_dev_realm_admin(identity, rbac, &realm_id, now)
                .await?
                .0
        }
    };
    Ok(DevAccounts {
        system_admin: system_admin.id().clone(),
        realm_id,
        realm_admin,
    })
}
