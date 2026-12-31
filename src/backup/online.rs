use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::audit::{AuditAction, AuditContext, AuditEngine, AuditMetadata, CreateAuditEvent};
use crate::core::{Clock, RealmId};
use crate::identity::IdentityEngine;
use crate::rbac::RbacEngine;
use crate::webhook::WebhookEngine;

use super::{
    BackupArchive, BackupError, BackupExporter, BackupImporter, BackupManifest, ExportOptions,
    ImportOptions, ImportReport, RestoreMode,
};

const STREAM_PIECE_LEN: usize = 64 * 1024;
const STREAM_QUEUE: usize = 4;

#[derive(Clone)]
pub struct OnlineBackup {
    identity: Arc<dyn IdentityEngine>,
}

impl From<Arc<dyn IdentityEngine>> for OnlineBackup {
    fn from(identity: Arc<dyn IdentityEngine>) -> Self {
        Self { identity }
    }
}

impl<E: IdentityEngine + 'static> From<Arc<E>> for OnlineBackup {
    fn from(identity: Arc<E>) -> Self {
        Self { identity }
    }
}

pub struct ExportJob {
    pub audit: Arc<dyn AuditEngine>,
    pub rbac: Arc<dyn RbacEngine>,
    pub webhooks: Arc<dyn WebhookEngine>,
    pub clock: Arc<dyn Clock>,
    pub realms: Vec<RealmId>,
    pub include_audit: bool,
    pub marker_dir: Option<PathBuf>,
}

pub struct ExportedArchive {
    pub file: std::fs::File,
    pub len: u64,
}

pub struct RestoreJob {
    pub audit: Arc<dyn AuditEngine>,
    pub rbac: Arc<dyn RbacEngine>,
    pub webhooks: Arc<dyn WebhookEngine>,
    pub archive: std::fs::File,
    pub mode: String,
    pub realm_filter: Option<String>,
    pub dry_run: bool,
    pub verify_key: Option<[u8; 32]>,
    pub allow_unsigned: bool,
    pub allowed_realm: Option<RealmId>,
    pub obey_operator_limits: bool,
    pub requested_by: AuditContext,
    pub requested_in: RealmId,
    pub data_dir: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreRefusalKind {
    BadRequest,
    Forbidden,
    NotFound,
    Conflict,
    InsufficientStorage,
    Internal,
}

#[derive(Debug)]
pub struct RestoreRefusal {
    pub kind: RestoreRefusalKind,
    pub code: Option<&'static str>,
    pub message: String,
    pub attempted: bool,
    pub reports: HashMap<String, ImportReport>,
}

impl RestoreRefusal {
    fn before_import(kind: RestoreRefusalKind, message: String) -> Self {
        Self {
            kind,
            code: None,
            message,
            attempted: false,
            reports: HashMap::new(),
        }
    }
}

impl OnlineBackup {
    pub async fn export(&self, job: ExportJob) -> Result<ExportedArchive, String> {
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || export_archive(identity, job))
            .await
            .unwrap_or_else(|e| Err(format!("backup task panicked: {e}")))
    }

    pub async fn restore(
        &self,
        job: RestoreJob,
    ) -> Result<HashMap<String, ImportReport>, RestoreRefusal> {
        let identity = Arc::clone(&self.identity);
        tokio::task::spawn_blocking(move || restore_and_record(identity, job))
            .await
            .unwrap_or_else(|e| {
                Err(RestoreRefusal::before_import(
                    RestoreRefusalKind::Internal,
                    format!("restore task panicked: {e}"),
                ))
            })
    }
}

pub fn stream_archive(
    mut file: std::fs::File,
) -> tokio_stream::wrappers::ReceiverStream<Result<Vec<u8>, std::io::Error>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(STREAM_QUEUE);
    tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        loop {
            let mut piece = vec![0u8; STREAM_PIECE_LEN];
            let item = match file.read(&mut piece) {
                Ok(0) => return,
                Ok(n) => {
                    piece.truncate(n);
                    Ok(piece)
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => Err(e),
            };
            let failed = item.is_err();
            if tx.blocking_send(item).is_err() || failed {
                return;
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

fn export_archive(
    identity: Arc<dyn IdentityEngine>,
    job: ExportJob,
) -> Result<ExportedArchive, String> {
    let mut file = tempfile::tempfile().map_err(|e| format!("tempfile: {e}"))?;

    let exporter = BackupExporter::new(identity, job.audit, job.rbac, job.webhooks)
        .snapshot()
        .map_err(|e| format!("snapshot: {e}"))?;
    let dek = BackupExporter::generate_dek().map_err(|e| format!("generate_dek: {e}"))?;
    let opts = ExportOptions {
        include_audit: job.include_audit,
        realm_filter: Some(job.realms.clone()),
    };

    let mut writer = file
        .try_clone()
        .map_err(BackupError::from)
        .and_then(|file| BackupArchive::create_in(file, true))
        .map_err(|e| format!("create archive: {e}"))?;
    let mut realm_manifests = Vec::new();
    for realm_id in &job.realms {
        let rm = exporter
            .export_realm(realm_id, &mut writer, &opts, &dek)
            .map_err(|e| format!("export_realm: {e}"))?;
        realm_manifests.push(rm);
    }

    let passphrase = super::passphrase::required_passphrase_from_env()?;
    let (wrapped_dek_b64, wrapping_params) =
        BackupExporter::wrap_dek(&dek, &passphrase).map_err(|e| format!("DEK wrap: {e}"))?;
    let mut manifest = BackupManifest::new(realm_manifests, job.clock.now());
    manifest.sections_encrypted = true;
    manifest.wrapped_dek_b64 = Some(wrapped_dek_b64);
    manifest.dek_wrapping_params = Some(wrapping_params);

    writer
        .finish(manifest)
        .map_err(|e| format!("finish archive: {e}"))?;

    let len = std::io::Seek::stream_position(&mut file)
        .and_then(|len| std::io::Seek::rewind(&mut file).map(|()| len))
        .map_err(|e| format!("archive size: {e}"))?;
    if let Some(dir) = &job.marker_dir {
        if let Err(e) =
            super::marker::record_success(dir, super::marker::BackupSource::Online, job.clock.now())
        {
            tracing::warn!(error = %e, "the backup succeeded, but its time was not recorded for /metrics");
        }
    }
    Ok(ExportedArchive { file, len })
}

#[derive(serde::Serialize)]
struct RestoreDetails {
    dry_run: bool,
    mode: String,
    realm_filter: Option<String>,
    outcome: &'static str,
}

fn restore_and_record(
    identity: Arc<dyn IdentityEngine>,
    job: RestoreJob,
) -> Result<HashMap<String, ImportReport>, RestoreRefusal> {
    let audit = Arc::clone(&job.audit);
    let realm_id = job.requested_in.clone();
    let mut details = RestoreDetails {
        dry_run: job.dry_run,
        mode: job.mode.clone(),
        realm_filter: job.realm_filter.clone(),
        outcome: "completed",
    };
    crate::audit::acting_as(Some(job.requested_by.clone()), || {
        let result = restore_archive(identity, job);
        match &result {
            Ok(reports) if reports.values().any(|report| report.errored() > 0) => {
                details.outcome = "partial";
            }
            Ok(_) => {}
            Err(refusal) if refusal.attempted => details.outcome = "failed",
            Err(_) => return result,
        }
        crate::audit::record::record(
            audit.as_ref(),
            &CreateAuditEvent {
                realm_id,
                actor: crate::audit::Actor::System.label(),
                action: AuditAction::BackupRestored,
                resource_type: "backup".to_string(),
                resource_id: "restore".to_string(),
                metadata: Some(AuditMetadata::of(&details)),
            },
        );
        result
    })
}

fn restore_archive(
    identity: Arc<dyn IdentityEngine>,
    job: RestoreJob,
) -> Result<HashMap<String, ImportReport>, RestoreRefusal> {
    let refused = RestoreRefusal::before_import;
    let mode = match job.mode.as_str() {
        "overwrite" => RestoreMode::Overwrite,
        "merge" => RestoreMode::Merge,
        "skip" | "" => RestoreMode::Skip,
        other => {
            return Err(refused(
                RestoreRefusalKind::BadRequest,
                format!("unknown mode '{other}'; expected skip | overwrite | merge"),
            ))
        }
    };

    let reader = BackupArchive::from_file(job.archive)
        .map_err(|e| refused(RestoreRefusalKind::BadRequest, format!("open archive: {e}")))?;

    match super::check_restore_signature(&reader, job.verify_key.as_ref(), job.allow_unsigned) {
        Ok(super::SignatureCheck::Verified) => {}
        Ok(_) => tracing::warn!(
            "dev mode: restoring a backup archive WITHOUT signature verification \
             (security.backup.verify_key is not configured)"
        ),
        Err(e) => {
            return Err(RestoreRefusal {
                kind: RestoreRefusalKind::BadRequest,
                code: signature_error_code(&e),
                message: e.to_string(),
                attempted: false,
                reports: HashMap::new(),
            })
        }
    }

    reader.verify_checksums().map_err(|e| {
        refused(
            RestoreRefusalKind::BadRequest,
            format!("archive failed integrity verification, nothing was restored: {e}"),
        )
    })?;

    let importer = BackupImporter::new(identity, job.rbac, job.audit, job.webhooks);
    let dek_passphrase: Option<secrecy::SecretString> = if reader.manifest.sections_encrypted {
        let passphrase = super::passphrase::required_passphrase_from_env()
            .map_err(|msg| refused(RestoreRefusalKind::BadRequest, msg))?;
        Some(passphrase)
    } else {
        None
    };
    let opts = ImportOptions {
        mode,
        dry_run: job.dry_run,
        realm_target: None,
        dek_passphrase,
        allow_missing_signing_key: false,
        accept_broken_audit_chain: false,
        allowed_realm: job.allowed_realm,
        obey_operator_limits: job.obey_operator_limits,
        replace_live_system_signing_key: false,
    };

    let slugs: Vec<String> = if let Some(slug) = &job.realm_filter {
        if reader.realms().iter().any(|r| &r.slug == slug) {
            vec![slug.clone()]
        } else {
            return Err(refused(
                RestoreRefusalKind::NotFound,
                format!("realm '{slug}' not found in archive"),
            ));
        }
    } else {
        reader.realms().iter().map(|r| r.slug.clone()).collect()
    };

    let failed = |e: &BackupError, message, reports| RestoreRefusal {
        kind: error_kind(e),
        code: matches!(e, BackupError::RealmLimitsOperators { .. })
            .then_some("realm_limits_operators"),
        message,
        attempted: !matches!(
            e,
            BackupError::RealmNotPermitted { .. } | BackupError::RealmLimitsOperators { .. }
        ),
        reports,
    };
    let checked = BackupImporter::check_archive(&slugs, &reader, &opts)
        .and_then(|checked| importer.check_target(&checked, &opts).map(|()| checked))
        .map_err(|e| failed(&e, e.to_string(), HashMap::new()))?;
    if let Some(data_dir) = &job.data_dir {
        checked
            .check_room(data_dir)
            .map_err(|e| refused(RestoreRefusalKind::InsufficientStorage, e.to_string()))?;
    }

    let mut reports: HashMap<String, ImportReport> = HashMap::new();
    for slug in &slugs {
        match importer.import_checked(slug, &reader, &checked, &opts) {
            Ok(report) => reports.insert(slug.clone(), report),
            Err(e) => return Err(failed(&e, format!("import_realm '{slug}': {e}"), reports)),
        };
    }

    if let Err(e) = ImportReport::refuse_already_restored(reports.values()) {
        return Err(failed(&e, e.to_string(), reports));
    }
    Ok(reports)
}

fn error_kind(e: &BackupError) -> RestoreRefusalKind {
    match e {
        BackupError::RealmNotPermitted { .. } | BackupError::RealmLimitsOperators { .. } => {
            RestoreRefusalKind::Forbidden
        }
        BackupError::RealmExists { .. }
        | BackupError::AlreadyRestored { .. }
        | BackupError::RealmNameTaken { .. }
        | BackupError::RealmBeingDeleted { .. }
        | BackupError::RestoreRunning { .. }
        | BackupError::UnfinishedRestoreOfAnotherArchive { .. }
        | BackupError::RestoreLost { .. } => RestoreRefusalKind::Conflict,
        _ => RestoreRefusalKind::BadRequest,
    }
}

fn signature_error_code(e: &BackupError) -> Option<&'static str> {
    match e {
        BackupError::VerifyKeyNotConfigured => Some("backup_verify_key_not_configured"),
        BackupError::SignatureMissing => Some("missing_manifest_signature"),
        BackupError::SignatureInvalid(_) => Some("invalid_manifest_signature"),
        _ => None,
    }
}
