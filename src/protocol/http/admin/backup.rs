use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::audit::CreateAuditEvent;

use super::super::{
    check_export_capability, check_export_rate_limit, emit_export_watermark, extract_admin_auth,
    AppState,
};
use super::common::{
    authorize_export_realms, require_restore_superuser, require_system_backup_superuser,
};
use super::webhooks::require_webhook_engine;

#[derive(Debug, Deserialize)]
pub(super) struct BackupCreateParams {
    realm: Option<String>,
    #[serde(default)]
    include_audit: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct BackupRestoreParams {
    mode: Option<String>,
    realm: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

pub(super) async fn admin_backup_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<BackupCreateParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };

    if let Err(e) = check_export_capability(&auth) {
        return e.into_response();
    }
    if let Err(e) = require_system_backup_superuser(&auth) {
        return e.into_response();
    }
    let webhooks = match require_webhook_engine(&state) {
        Ok(w) => w,
        Err(e) => return e.into_response(),
    };

    if let Err(e) = check_export_rate_limit(&state, &auth.user_id) {
        return e.into_response();
    }

    let scope_identity = state.identity.clone();
    let scope_realm = auth.realm_id.clone();
    let scope_slug = params.realm.clone();
    let realms_to_export =
        match authorize_export_realms(&scope_identity, &scope_realm, scope_slug.as_deref()).await {
            Err((status, msg)) => {
                return (status, Json(serde_json::json!({"error": msg}))).into_response()
            }
            Ok(realms) => realms,
        };

    let export_id = uuid::Uuid::new_v4().to_string();
    emit_export_watermark(
        &state,
        &auth.realm_id,
        &auth.user_id,
        "backup",
        params.realm.as_deref(),
        &export_id,
    );

    let auth_realm_id = auth.realm_id.clone();
    let actor = auth.user_id.as_uuid().to_string();

    let result = state
        .backup
        .export(crate::backup::ExportJob {
            audit: Arc::clone(&state.audit),
            rbac: Arc::clone(&state.rbac),
            webhooks,
            clock: Arc::clone(&state.clock),
            realms: realms_to_export,
            include_audit: params.include_audit,
            marker_dir: state.backup_marker_dir.clone(),
        })
        .await;

    match result {
        Err(msg) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": msg})),
        )
            .into_response(),
        Ok(crate::backup::ExportedArchive { file: archive, len }) => {
            let ts = state.clock.now().as_secs();
            let filename = format!("hearth-backup-{ts}.hearth-backup");

            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth_realm_id,
                    actor,
                    action: crate::audit::AuditAction::BackupCreated,
                    resource_type: "backup".to_string(),
                    resource_id: filename.clone(),
                    metadata: params.realm.map(|s| {
                        crate::audit::AuditMetadata::of(&serde_json::json!({"realm_slug": s}))
                    }),
                },
            );

            axum::http::Response::builder()
                .status(StatusCode::OK)
                .header(axum::http::header::CONTENT_TYPE, "application/octet-stream")
                .header(axum::http::header::CONTENT_LENGTH, len)
                .header(
                    axum::http::header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{filename}\""),
                )
                .body(axum::body::Body::from_stream(
                    crate::backup::stream_archive(archive),
                ))
                .unwrap_or_else(|_| {
                    axum::http::Response::new(axum::body::Body::from(
                        b"internal error building response" as &[u8],
                    ))
                })
        }
    }
}

fn restore_refusal_status(kind: crate::backup::RestoreRefusalKind) -> StatusCode {
    use crate::backup::RestoreRefusalKind;
    match kind {
        RestoreRefusalKind::Forbidden => StatusCode::FORBIDDEN,
        RestoreRefusalKind::Conflict => StatusCode::CONFLICT,
        RestoreRefusalKind::NotFound => StatusCode::NOT_FOUND,
        RestoreRefusalKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        RestoreRefusalKind::BadRequest => StatusCode::BAD_REQUEST,
    }
}

pub(super) async fn admin_backup_restore(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<BackupRestoreParams>,
    mut multipart: axum::extract::Multipart,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };

    if let Err(e) = check_export_capability(&auth) {
        return e.into_response();
    }
    if let Err(e) = require_restore_superuser(&auth) {
        return e.into_response();
    }
    let webhooks = match require_webhook_engine(&state) {
        Ok(w) => w,
        Err(e) => return e.into_response(),
    };

    if let Err(e) = check_export_rate_limit(&state, &auth.user_id) {
        return e.into_response();
    }

    let mode_str = params.mode.as_deref().unwrap_or("skip").to_string();
    let realm_filter = params.realm.clone();
    let dry_run = params.dry_run;
    let verify_key_bytes = state.backup_verify_key_bytes;
    let allow_unsigned = state.dev_mode;

    let (tmp, mut async_tmp) = match tempfile::tempfile().and_then(|f| {
        let writer = f.try_clone()?;
        Ok((f, writer))
    }) {
        Ok((f, writer)) => (f, tokio::fs::File::from_std(writer)),
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("tempfile: {e}")})),
            )
                .into_response()
        }
    };

    let file_found = match spool_restore_upload(&mut multipart, &mut async_tmp).await {
        Ok(found) => found,
        Err(response) => return response,
    };

    if !file_found {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "missing 'file' field in multipart body"})),
        )
            .into_response();
    }

    let audit_metadata = serde_json::json!({
        "dry_run": dry_run,
        "mode": mode_str,
        "realm_filter": realm_filter,
    });

    let allowed_realm = if auth.realm_id.as_uuid().is_nil() {
        None
    } else {
        Some(auth.realm_id.clone())
    };

    let result = state
        .backup
        .restore(crate::backup::RestoreJob {
            audit: Arc::clone(&state.audit),
            rbac: Arc::clone(&state.rbac),
            webhooks,
            archive: tmp,
            mode: mode_str,
            realm_filter,
            dry_run,
            verify_key: verify_key_bytes,
            allow_unsigned,
            allowed_realm,
        })
        .await;

    record_restore_audit(&state, &auth, audit_metadata, &result);
    restore_response(result, dry_run)
}

async fn spool_restore_upload(
    multipart: &mut axum::extract::Multipart,
    async_tmp: &mut tokio::fs::File,
) -> Result<bool, axum::response::Response> {
    let mut file_found = false;
    'fields: while let Ok(Some(field)) = multipart.next_field().await {
        if field.name().unwrap_or("") != "file" {
            continue;
        }
        file_found = true;

        use tokio::io::AsyncWriteExt as _;

        let mut field = field;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    if let Err(e) = async_tmp.write_all(&chunk).await {
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({"error": format!("write tempfile: {e}")})),
                        )
                            .into_response());
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": format!("read upload: {e}")})),
                    )
                        .into_response());
                }
            }
        }

        if let Err(e) = async_tmp.flush().await {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("flush tempfile: {e}")})),
            )
                .into_response());
        }

        break 'fields;
    }

    Ok(file_found)
}

fn record_restore_audit(
    state: &AppState,
    auth: &super::super::AdminAuth,
    audit_metadata: serde_json::Value,
    result: &RestoreResult,
) {
    let outcome = match result {
        Ok(_) => Some("completed"),
        Err(crate::backup::RestoreRefusal {
            attempted: true, ..
        }) => Some("failed"),
        Err(_) => None,
    };
    if let Some(outcome) = outcome {
        let mut metadata = audit_metadata;
        metadata["outcome"] = serde_json::json!(outcome);
        crate::protocol::audit_log::record(
            state.audit.as_ref(),
            &CreateAuditEvent {
                realm_id: auth.realm_id.clone(),
                actor: auth.user_id.as_uuid().to_string(),
                action: crate::audit::AuditAction::BackupRestored,
                resource_type: "backup".to_string(),
                resource_id: "restore".to_string(),
                metadata: Some(crate::audit::AuditMetadata::of(&metadata)),
            },
        );
    }
}

type RestoreResult = Result<
    std::collections::HashMap<String, crate::backup::ImportReport>,
    crate::backup::RestoreRefusal,
>;

fn restore_response(result: RestoreResult, dry_run: bool) -> axum::response::Response {
    match result {
        Err(crate::backup::RestoreRefusal {
            kind,
            code: Some(code),
            message,
            ..
        }) => (
            restore_refusal_status(kind),
            Json(serde_json::json!({"error": code, "error_description": message})),
        )
            .into_response(),
        Err(crate::backup::RestoreRefusal {
            kind,
            code: None,
            message,
            ..
        }) => (
            restore_refusal_status(kind),
            Json(serde_json::json!({"error": message})),
        )
            .into_response(),
        Ok(reports) => restore_report_response(&reports, dry_run),
    }
}

fn restore_report_response(
    reports: &std::collections::HashMap<String, crate::backup::ImportReport>,
    dry_run: bool,
) -> axum::response::Response {
    let mut realms_restored = 0u64;
    let mut counts = serde_json::Map::new();
    let mut errors: Vec<serde_json::Value> = Vec::new();

    for (slug, report) in reports {
        if report.realms.created > 0 || report.realms.overwritten > 0 {
            realms_restored += 1;
        }
        counts.insert(
            slug.clone(),
            serde_json::json!({
                "users": {
                    "created": report.users.created,
                    "skipped": report.users.skipped,
                    "overwritten": report.users.overwritten,
                    "errored": report.users.errored,
                },
                "mfa_factors": {
                    "created": report.mfa_factors.created,
                    "skipped": report.mfa_factors.skipped,
                    "overwritten": report.mfa_factors.overwritten,
                    "errored": report.mfa_factors.errored,
                },
                "clients": {
                    "created": report.clients.created,
                    "skipped": report.clients.skipped,
                    "overwritten": report.clients.overwritten,
                    "errored": report.clients.errored,
                },
            }),
        );
        for conflict in &report.conflicts {
            errors.push(serde_json::json!({
                "realm": slug,
                "entity_type": conflict.entity_type,
                "identifier": conflict.identifier,
                "reason": conflict.reason,
            }));
        }
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "realms_restored": realms_restored,
            "counts": counts,
            "errors": errors,
            "dry_run": dry_run,
        })),
    )
        .into_response()
}
