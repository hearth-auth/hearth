use crate::audit::AuditContext;
use crate::core::{RealmId, UserId};
use crate::identity::{
    BulkResult, IdentityError, IdentityFacade, ScimUserChange, UpdateScimUserRequest,
    UpdateUserRequest, User, UserStatus,
};
use crate::protocol::admin_auth::{
    check_and_write, check_user_admin_ceiling, holds_admin_without, is_superuser, UserCeilingError,
};
use crate::rbac::{
    AccessRemoval, OperatorTurn, RbacEngine, RbacError, Role, RoleId, UpdateRoleRequest,
};

const ATTEMPTS: usize = 16;

pub(crate) enum NotRemoved {
    OwnRights,
    Failed(RbacError),
}

pub(crate) struct DisabledInBulk {
    pub(crate) results: Vec<BulkResult<()>>,
    pub(crate) lacks_its_event: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Operators<'a> {
    pub(crate) identity: &'a IdentityFacade,
    pub(crate) rbac: &'a dyn RbacEngine,
    pub(crate) realm_id: &'a RealmId,
    pub(crate) actor: Option<&'a UserId>,
    pub(crate) audit: Option<&'a AuditContext>,
}

fn not_disabled(e: UserCeilingError) -> &'static str {
    match e {
        UserCeilingError::Exceeded => "the target user holds admin permissions the caller lacks",
        UserCeilingError::Unresolved => {
            "could not resolve the target user's permissions; retry later"
        }
    }
}

impl Operators<'_> {
    pub(crate) fn remove(&self, removal: &AccessRemoval) -> Result<(), NotRemoved> {
        self.in_turn(removal, |turn| {
            self.rbac.remove_access(self.realm_id, removal, turn)
        })
    }

    pub(crate) fn update_role(
        &self,
        role_id: &RoleId,
        req: &UpdateRoleRequest,
    ) -> Result<Role, NotRemoved> {
        let removal = AccessRemoval::RoleUpdate(role_id.clone(), req.clone());
        self.in_turn(&removal, |turn| {
            self.rbac
                .update_role_in_turn(self.realm_id, role_id, req, turn)
        })
    }

    pub(crate) async fn update_user(
        &self,
        user_id: &UserId,
        req: &UpdateUserRequest,
    ) -> Result<User, IdentityError> {
        for _ in 0..ATTEMPTS {
            let turn = self.turn_for(user_id, req)?;
            match self
                .identity
                .update_user_in_turn(self.realm_id, user_id, req, self.audit, turn.as_ref())
                .await
            {
                Err(IdentityError::OperatorTurnTaken) => {}
                other => return other,
            }
        }
        Err(IdentityError::OperatorTurnTaken)
    }

    pub(crate) async fn update_scim_user(
        &self,
        user_id: &UserId,
        req: &UpdateScimUserRequest,
    ) -> Result<ScimUserChange, IdentityError> {
        for _ in 0..ATTEMPTS {
            let turn = self.turn_for(user_id, &req.user)?;
            match self
                .identity
                .update_scim_user(self.realm_id, user_id, req, turn.as_ref())
                .await
            {
                Err(IdentityError::OperatorTurnTaken) => {}
                other => return other,
            }
        }
        Err(IdentityError::OperatorTurnTaken)
    }

    pub(crate) async fn delete_user(&self, user_id: &UserId) -> Result<(), IdentityError> {
        for _ in 0..ATTEMPTS {
            let turn = self.turn_against(user_id)?;
            match self
                .identity
                .delete_user_in_turn(self.realm_id, user_id, self.audit, turn.as_ref())
                .await
            {
                Err(IdentityError::OperatorTurnTaken) => {}
                other => return other,
            }
        }
        Err(IdentityError::OperatorTurnTaken)
    }

    pub(crate) async fn disable_users(
        &self,
        user_ids: &[UserId],
        permissions: &[String],
    ) -> Result<DisabledInBulk, IdentityError> {
        if !self.guarded() && is_superuser(permissions) {
            let results = self.identity.bulk_disable_users(self.realm_id, user_ids);
            return Ok(DisabledInBulk {
                results: results.await?,
                lacks_its_event: false,
            });
        }
        let req = UpdateUserRequest {
            status: Some(UserStatus::Disabled),
            ..UpdateUserRequest::default()
        };
        let mut results = Vec::with_capacity(user_ids.len());
        let mut any_disabled = false;
        for (index, user_id) in user_ids.iter().enumerate() {
            let (identity, rbac, realm_id) = (self.identity, self.rbac, self.realm_id);
            let result = check_and_write(|| async {
                check_user_admin_ceiling(identity, rbac, realm_id, user_id, permissions).await?;
                Ok(self.update_user(user_id, &req).await)
            });
            let result = match result.await.and_then(|checked| checked) {
                Ok(result) => result,
                Err(e) => {
                    let result = Err(not_disabled(e).to_string());
                    results.push(BulkResult { index, result });
                    continue;
                }
            };
            if let Err(e) = &result {
                e.refuse_repeat()?;
            }
            any_disabled |= result
                .as_ref()
                .map_or_else(IdentityError::change_is_done, |_| true);
            let result = result.map(drop).map_err(|e| e.to_string());
            results.push(BulkResult { index, result });
        }
        Ok(DisabledInBulk {
            results,
            lacks_its_event: any_disabled,
        })
    }

    pub(crate) fn guarded(&self) -> bool {
        crate::identity::keys::is_system_realm(self.realm_id)
    }

    fn turn_for(
        &self,
        target: &UserId,
        req: &UpdateUserRequest,
    ) -> Result<Option<OperatorTurn>, IdentityError> {
        if req.status.is_none_or(|s| s == UserStatus::Active) {
            return Ok(None);
        }
        self.turn_against(target)
    }

    fn turn_against(&self, target: &UserId) -> Result<Option<OperatorTurn>, IdentityError> {
        if !self.guarded() {
            return Ok(None);
        }
        let unread = |e: RbacError| IdentityError::Storage(Box::new(e));
        let turn = self.rbac.operator_turn(self.realm_id).map_err(unread)?;
        let target_runs_the_server =
            holds_admin_without(self.rbac, self.realm_id, target, None).map_err(unread)?;
        if target_runs_the_server && !self.actor_stays(None) {
            return Err(IdentityError::NoLongerOperator);
        }
        Ok(Some(turn))
    }

    fn in_turn<T>(
        &self,
        removal: &AccessRemoval,
        write: impl Fn(Option<&OperatorTurn>) -> Result<T, RbacError>,
    ) -> Result<T, NotRemoved> {
        if !self.guarded() {
            return write(None).map_err(NotRemoved::Failed);
        }
        for _ in 0..ATTEMPTS {
            let turn = self.rbac.operator_turn(self.realm_id);
            let turn = turn.map_err(NotRemoved::Failed)?;
            if !self.actor_stays(Some(removal)) {
                return Err(NotRemoved::OwnRights);
            }
            match write(Some(&turn)) {
                Err(RbacError::OperatorTurnTaken) => {}
                other => return other.map_err(NotRemoved::Failed),
            }
        }
        Err(NotRemoved::Failed(RbacError::OperatorTurnTaken))
    }

    fn actor_stays(&self, removal: Option<&AccessRemoval>) -> bool {
        let Some(actor) = self.actor else {
            return false;
        };
        let account = self.identity.get_user(self.realm_id, actor);
        account.is_ok_and(|user| user.is_some_and(|u| u.status() == UserStatus::Active))
            && holds_admin_without(self.rbac, self.realm_id, actor, removal).unwrap_or(false)
    }
}
