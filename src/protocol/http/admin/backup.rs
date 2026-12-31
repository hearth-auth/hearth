use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::audit::CreateAuditEvent;

use super::super::{
    check_export_rate_limit, emit_export_watermark, identity_error_to_response, AppState,
};
use super::common::authorize_export_realms;
use super::gate::{token_made_on_the_server, Admin, AdminOrBackupToken, BackupRestorer};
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
    caller: AdminOrBackupToken,
    State(state): State<Arc<AppState>>,
    Query(params): Query<BackupCreateParams>,
) -> impl IntoResponse {
    let webhooks = match require_webhook_engine(&state) {
        Ok(w) => w,
        Err(e) => return e.into_response(),
    };

    if let Err(missing) = crate::backup::passphrase::required_passphrase_from_env() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": missing})),
        )
            .into_response();
    }

    let scope_identity = state.identity.clone();
    let scope_realm = caller.realm_id.clone();
    let scope_slug = params.realm.clone();
    let realms_to_export =
        match authorize_export_realms(&scope_identity, &scope_realm, scope_slug.as_deref()).await {
            Err((status, msg)) => {
                return (status, Json(serde_json::json!({"error": msg}))).into_response()
            }
            Ok(realms) => realms,
        };

    if let Err(e) = check_export_rate_limit(&state, &caller.quota) {
        return e.into_response();
    }

    let export_id = uuid::Uuid::new_v4().to_string();
    emit_export_watermark(
        state.audit.as_ref(),
        &caller.realm_id,
        &caller.actor,
        "backup",
        params.realm.as_deref(),
        &export_id,
    );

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
                    realm_id: caller.realm_id,
                    actor: caller.actor,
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
        RestoreRefusalKind::InsufficientStorage => StatusCode::INSUFFICIENT_STORAGE,
        RestoreRefusalKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        RestoreRefusalKind::BadRequest => StatusCode::BAD_REQUEST,
    }
}

pub(super) async fn admin_backup_restore(
    Admin { auth, .. }: Admin<BackupRestorer>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<BackupRestoreParams>,
    mut multipart: axum::extract::Multipart,
) -> impl IntoResponse {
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

    let announced = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse().ok())
        .unwrap_or(0);
    if let Err(e) = crate::backup::check_room(announced) {
        return no_room(&e);
    }

    let file_found =
        match spool_restore_upload(&mut multipart, &mut async_tmp, crate::backup::check_room).await
        {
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

    let (allowed_realm, obey_operator_limits) = if auth.realm_id.as_uuid().is_nil() {
        match token_made_on_the_server(&state, &auth) {
            Ok(on_the_server) => (None, !on_the_server),
            Err(e) => return identity_error_to_response(&e).into_response(),
        }
    } else {
        (Some(auth.realm_id.clone()), false)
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
            obey_operator_limits,
            requested_by: crate::audit::AuditContext {
                actor: crate::audit::Actor::User(auth.user_id.clone()),
                metadata: None,
            },
            requested_in: auth.realm_id.clone(),
            data_dir: state.backup_marker_dir.clone(),
        })
        .await;

    restore_response(result, dry_run)
}

fn upload_refused(e: &axum::extract::multipart::MultipartError) -> axum::response::Response {
    let status = e.status();
    let error = if status == StatusCode::PAYLOAD_TOO_LARGE {
        "the archive is larger than operational.max_restore_upload_mb; raise the limit, or \
         restore with `hearth backup restore` while the server is stopped"
            .to_string()
    } else {
        format!("read upload: {e}")
    };
    (status, Json(serde_json::json!({"error": error}))).into_response()
}

fn no_room(e: &std::io::Error) -> axum::response::Response {
    (
        StatusCode::INSUFFICIENT_STORAGE,
        Json(serde_json::json!({"error": e.to_string()})),
    )
        .into_response()
}

async fn spool_restore_upload(
    multipart: &mut axum::extract::Multipart,
    async_tmp: &mut tokio::fs::File,
    check_room: impl Fn(u64) -> std::io::Result<()>,
) -> Result<bool, axum::response::Response> {
    let mut file_found = false;
    'fields: while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| upload_refused(&e))?
    {
        if field.name().unwrap_or("") != "file" {
            continue;
        }
        file_found = true;

        use tokio::io::AsyncWriteExt as _;

        let mut field = field;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    if let Err(e) = check_room(chunk.len() as u64) {
                        return Err(no_room(&e));
                    }
                    if let Err(e) = async_tmp.write_all(&chunk).await {
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({"error": format!("write tempfile: {e}")})),
                        )
                            .into_response());
                    }
                }
                Ok(None) => break,
                Err(e) => return Err(upload_refused(&e)),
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

type RestoreResult = Result<
    std::collections::HashMap<String, crate::backup::ImportReport>,
    crate::backup::RestoreRefusal,
>;

fn restore_response(result: RestoreResult, dry_run: bool) -> axum::response::Response {
    match result {
        Err(refusal) => {
            let mut body = if refusal.reports.is_empty() {
                serde_json::json!({})
            } else {
                restore_report(&refusal.reports, dry_run)
            };
            if let Some(code) = refusal.code {
                body["error"] = serde_json::json!(code);
                body["error_description"] = serde_json::json!(refusal.message);
            } else {
                body["error"] = serde_json::json!(refusal.message);
            }
            (restore_refusal_status(refusal.kind), Json(body)).into_response()
        }
        Ok(reports) => Json(restore_report(&reports, dry_run)).into_response(),
    }
}

#[derive(serde::Serialize)]
struct NotListed<'a> {
    realm: &'a str,
    entity_type: &'a str,
    count: u64,
}

fn restore_report(
    reports: &std::collections::HashMap<String, crate::backup::ImportReport>,
    dry_run: bool,
) -> serde_json::Value {
    let mut realms_restored = 0u64;
    let mut not_restored = 0u64;
    let mut counts = serde_json::Map::new();
    let mut returned: Vec<serde_json::Value> = Vec::new();
    let mut errors: Vec<serde_json::Value> = Vec::new();
    let mut errors_not_listed = Vec::new();

    for (slug, report) in reports {
        not_restored += report.errored();
        if report.realms.created > 0 || report.realms.overwritten > 0 {
            realms_restored += 1;
        }
        counts.insert(
            slug.clone(),
            report
                .families()
                .into_iter()
                .map(|(family, counts)| (family, serde_json::json!(counts)))
                .collect(),
        );
        for record in report.returned.iter().flatten() {
            returned.push(serde_json::json!({
                "realm": slug,
                "entity_type": record.entity_type,
                "identifier": record.identifier,
            }));
        }
        for conflict in &report.conflicts {
            errors.push(serde_json::json!({
                "realm": slug,
                "entity_type": conflict.entity_type,
                "identifier": conflict.identifier,
                "reason": conflict.reason,
            }));
        }
        for (entity_type, count) in report.conflicts.not_listed() {
            errors_not_listed.push(NotListed {
                realm: slug,
                entity_type,
                count,
            });
        }
    }

    serde_json::json!({
        "realms_restored": realms_restored,
        "records_not_restored": not_restored,
        "counts": counts,
        "returned": returned,
        "errors": errors,
        "errors_not_listed": errors_not_listed,
        "dry_run": dry_run,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn an_upload_stops_with_507_when_the_volume_fills_up_meanwhile() {
        async fn upload(mut multipart: axum::extract::Multipart) -> axum::response::Response {
            let file = tempfile::tempfile().expect("tempfile");
            let mut file = tokio::fs::File::from_std(file);
            let full = |_| Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
            match spool_restore_upload(&mut multipart, &mut file, full).await {
                Ok(_) => StatusCode::OK.into_response(),
                Err(refused) => refused,
            }
        }
        let body =
            "--x\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nrecords\r\n--x--\r\n";
        let request = Request::post("/")
            .header("content-type", "multipart/form-data; boundary=x")
            .body(Body::from(body))
            .expect("request");

        let response = axum::Router::new()
            .route("/", axum::routing::post(upload))
            .oneshot(request)
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    }
}
