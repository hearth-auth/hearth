use super::{deliver_password_email, Arc, Flash, RealmId, UpdateUserRequest, UserStatus, WebState};
use crate::core::UserId;
use crate::protocol::web::admin::realms::{csv_append_field, record_export};
use crate::protocol::web::auth::UiSession;
use crate::protocol::web::handlers_common::server_error;
use axum::http::header;
use axum::response::{IntoResponse, Response};

const FAILURES_SHOWN: usize = 5;

struct Outcome<'a> {
    state: &'a WebState,
    realm_id: &'a RealmId,
    failed: Vec<(&'a UserId, String)>,
}

impl<'a> Outcome<'a> {
    fn new(state: &'a WebState, realm_id: &'a RealmId) -> Self {
        Self {
            state,
            realm_id,
            failed: Vec::new(),
        }
    }

    fn fail(&mut self, user: &'a UserId, reason: impl std::fmt::Display) {
        let reason = reason.to_string();
        tracing::warn!(user_id = %user.as_uuid(), reason = %reason, "bulk user action failed");
        self.failed.push((user, reason));
    }

    fn message(self, did: &str, total: usize) -> Flash {
        let failed = self.failed.len();
        let mut message = format!("{did} {} of {total} users.", total - failed);
        if failed == 0 {
            return Flash::success(message);
        }
        for (user, reason) in self.failed.iter().take(FAILURES_SHOWN) {
            let account = self.state.identity.get_user(self.realm_id, user);
            let name = account.ok().flatten().map_or_else(
                || user.as_uuid().to_string(),
                |account| account.email().to_owned(),
            );
            message.extend([" ", &name, ": ", reason.trim_end_matches('.'), "."]);
        }
        if failed > FAILURES_SHOWN {
            let more = (failed - FAILURES_SHOWN).to_string();
            message.extend([" ", &more, " more failed."]);
        }
        Flash::error(message)
    }
}

pub(super) async fn deactivate(
    state: &Arc<WebState>,
    session: &UiSession,
    realm_id: &RealmId,
    user_ids: &[UserId],
) -> Flash {
    let req = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    };
    let identity = state.identity_as(session);
    let operators = state.operators(&identity, realm_id, session);
    let mut outcome = Outcome::new(state, realm_id);
    for uid in user_ids {
        if let Err(e) = operators.update_user(uid, &req).await {
            outcome.fail(uid, e);
        }
    }
    outcome.message("Deactivated", user_ids.len())
}

pub(super) async fn send_invites(
    state: &Arc<WebState>,
    session: &UiSession,
    realm_id: &RealmId,
    user_ids: &[UserId],
) -> Flash {
    let mut outcome = Outcome::new(state, realm_id);
    for uid in user_ids {
        if let Err(reason) = deliver_password_email(state, session, realm_id, uid).await {
            outcome.fail(uid, reason);
        }
    }
    outcome.message("Sent an email to", user_ids.len())
}

pub(super) fn assign_role(
    state: &Arc<WebState>,
    session: &UiSession,
    realm_id: &RealmId,
    user_ids: &[UserId],
    role_id: &str,
) -> Flash {
    let Ok(role_uuid) = role_id.parse::<uuid::Uuid>() else {
        return Flash::error("Choose a role.");
    };
    let role_id = crate::rbac::RoleId::new(role_uuid);
    let mut outcome = Outcome::new(state, realm_id);
    for uid in user_ids {
        if !matches!(state.identity.get_user(realm_id, uid), Ok(Some(_))) {
            outcome.fail(uid, "user not found");
            continue;
        }
        let req = crate::rbac::AssignRoleRequest {
            subject: crate::rbac::Subject::User(uid.clone()),
            role_id: role_id.clone(),
            scope: crate::rbac::Scope::Realm,
            assigned_by: Some(session.user_id.clone()),
        };
        match crate::protocol::admin_auth::assign_role(state.rbac.as_ref(), realm_id, &req) {
            Ok(_) => super::audit_role_event(
                state,
                session,
                realm_id,
                uid,
                true,
                "realm",
                &realm_id.as_uuid().to_string(),
                &role_id.as_uuid().to_string(),
            ),
            Err(e) => outcome.fail(uid, e),
        }
    }
    outcome.message("Gave the role to", user_ids.len())
}

pub(super) fn export(
    state: &WebState,
    session: &UiSession,
    realm_id: &RealmId,
    user_ids: &[UserId],
) -> Response {
    let mut csv = "email,name,status\n".to_string();
    for uid in user_ids {
        match state.identity.get_user(realm_id, uid) {
            Ok(Some(user)) => {
                csv_append_field(&mut csv, &no_formula(user.email()));
                csv.push(',');
                csv_append_field(&mut csv, &no_formula(user.display_name()));
                csv.push(',');
                csv.push_str(match user.status() {
                    UserStatus::Active => "active",
                    UserStatus::Disabled => "disabled",
                    UserStatus::PendingVerification => "pending_verification",
                });
                csv.push('\n');
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, "user export failed");
                return server_error();
            }
        }
    }
    record_export(state, session, realm_id, "users");
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"users.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

fn no_formula(value: &str) -> std::borrow::Cow<'_, str> {
    if value.starts_with(['=', '+', '-', '@']) {
        return format!("'{value}").into();
    }
    value.into()
}
