use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditAction, AuditMetadata, CreateAuditEvent};
use crate::core::UserId;
use crate::identity::migration::cross_realm::{CrossRealmMigrateOptions, USERS_PER_ROUND};
use crate::identity::migration::MigrateConflictPolicy;
use crate::identity::IdentityError;

use super::super::{identity_error_to_response, AppState};
use super::common::{parse_realm_id, scoped_realm};
use super::gate::{Admin, PathRealm, RealmAdmin};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MoveUsersBody {
    destination: String,
    #[serde(default)]
    copy: bool,
    #[serde(default)]
    without_organizations: bool,
    #[serde(default)]
    skip_existing: bool,
    after: Option<uuid::Uuid>,
    limit: Option<u32>,
}

#[derive(Debug, Serialize)]
struct MoveUsersAnswer {
    done: u64,
    left: Vec<String>,
    not_copied: Vec<String>,
    organizations: BTreeSet<String>,
    next: Option<uuid::Uuid>,
}

#[derive(Debug, Serialize)]
struct MoveUsersEvent<'a> {
    action: &'a str,
    source: uuid::Uuid,
    users: u64,
    users_left: usize,
}

fn refused(status: StatusCode, error: &str, reason: &str) -> Response {
    let body = serde_json::json!({ "error": error, "error_description": reason });
    (status, Json(body)).into_response()
}

pub(super) async fn admin_move_realm_users(
    admin: Admin<RealmAdmin, PathRealm>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<MoveUsersBody>,
) -> Response {
    if !crate::identity::keys::is_system_realm(&admin.auth.realm_id) {
        return refused(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only a system-realm admin may move or copy the users of a realm",
        );
    }
    if state.is_cluster_store {
        return refused(
            StatusCode::CONFLICT,
            "conflict",
            "a cluster does not move or copy the users of a realm. Follow \"A move in a cluster\" \
             in docs/guides/config-migration.md",
        );
    }
    let destination = match parse_realm_id(&body.destination) {
        Ok(id) => id,
        Err(answer) => return answer,
    };
    let destination = match scoped_realm(&state, &admin.auth, destination).await {
        Ok(id) => id,
        Err(answer) => return answer,
    };
    let opts = CrossRealmMigrateOptions {
        move_semantics: !body.copy,
        orgs: !body.without_organizations,
        on_conflict: if body.skip_existing {
            MigrateConflictPolicy::Skip
        } else {
            MigrateConflictPolicy::Error
        },
        after: body.after.map(UserId::new),
        limit: body.limit.unwrap_or(USERS_PER_ROUND),
    };
    let identity = admin.auth.identity(&state);
    let report = match identity
        .move_realm_users(&admin.realm_id, &destination, &opts)
        .await
    {
        Ok(report) => report,
        Err(IdentityError::RealmMoveRefused { reason }) => {
            return refused(StatusCode::CONFLICT, "conflict", &reason);
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let left = [report.failed_users, report.skipped_users].concat();
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: destination.clone(),
            actor: admin.auth.user_id.as_uuid().to_string(),
            action: AuditAction::RealmUpdated,
            resource_type: "realm".to_string(),
            resource_id: destination.as_uuid().to_string(),
            metadata: Some(AuditMetadata::of(&MoveUsersEvent {
                action: if body.copy {
                    "copy_users"
                } else {
                    "move_users"
                },
                source: *admin.realm_id.as_uuid(),
                users: report.migrated,
                users_left: left.len(),
            })),
        },
    );
    Json(MoveUsersAnswer {
        done: report.migrated,
        left,
        not_copied: report.not_copied,
        organizations: report.organizations_matched,
        next: report.next.map(|id| *id.as_uuid()),
    })
    .into_response()
}
