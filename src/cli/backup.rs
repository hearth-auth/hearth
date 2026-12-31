use std::sync::Arc;

use tracing::warn;

use hearth::config::Config;
use hearth::core::{Clock, SystemClock};
use hearth::identity::{CredentialConfig, IdentityConfig, PepperConfig};
use hearth::storage::{EmbeddedStorageEngine, Fs as _, RealFs, StorageEngine};

use crate::cli::engines::build_all_engines;
use crate::cli::engines::build_all_engines_with;
use crate::cli::engines::cli_storage_config;
use crate::cli::engines::cli_webhook_engine;
use crate::cli::engines::refuse_cluster_node_store;
use crate::cli::keys::{read_only_kek, resolve_cli_kek};
use crate::cli::offline_store::scratch_without_store;
use crate::cli::restore_marker;
use crate::cli::store::open_store;

pub(crate) fn run_backup_create(
    output: Option<&std::path::Path>,
    realm_filter: Option<&str>,
    include_audit: bool,
    encrypt: bool,
    sign_key: Option<&std::path::Path>,
    data_dir: &std::path::Path,
    config_path: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::backup::{BackupArchive, BackupExporter, BackupManifest, ExportOptions};

    let signer = sign_key.map(load_backup_signing_key).transpose()?;
    use hearth::core::RealmId;
    let clock = SystemClock;

    if !data_dir.exists() {
        return Err(format!(
            "data directory '{}' does not exist. `backup create` reads an existing store; \
             check the path.",
            data_dir.display()
        )
        .into());
    }
    let storage_config = cli_storage_config(data_dir);
    let storage = Arc::new(open_store(storage_config)?);
    let kek = resolve_cli_kek(config_path)?;
    let (identity, audit, rbac) = build_all_engines(
        &(Arc::clone(&storage) as Arc<dyn StorageEngine>),
        kek.clone(),
    )?;

    let out_path = if let Some(p) = output {
        p.to_path_buf()
    } else {
        let ts = clock.now().as_secs();
        std::path::PathBuf::from(format!("hearth-backup-{ts}.hearth-backup"))
    };

    let filter_id: Option<RealmId> = realm_filter
        .map(|s| find_realm_id(identity.as_ref(), s))
        .transpose()
        .map_err(|e: String| e)?;

    let exporter = BackupExporter::new(
        Arc::clone(&identity),
        Arc::clone(&audit),
        Arc::clone(&rbac),
        cli_webhook_engine(&storage, kek.as_ref()),
    )
    .snapshot()?;
    let dek = BackupExporter::generate_dek()?;
    let opts = ExportOptions {
        include_audit,
        realm_filter: filter_id.as_ref().map(|id| vec![id.clone()]),
    };

    let passphrase = backup_passphrase(encrypt)?;
    let output = ArchiveOutput::beside(&out_path)?;

    let build = || -> Result<(), Box<dyn std::error::Error>> {
        let mut writer = BackupArchive::create(&output.written)?;
        let mut realm_manifests = Vec::new();

        let realms_to_export: Vec<RealmId> = if let Some(id) = filter_id {
            vec![id]
        } else {
            all_realm_ids(identity.as_ref())?
        };

        if realms_to_export.is_empty() {
            return Err(nothing_to_export(realm_filter, data_dir));
        }

        for realm_id in &realms_to_export {
            let realm_manifest = exporter.export_realm(realm_id, &mut writer, &opts, &dek)?;
            tracing::info!(
                "  exported '{}': {} users, {} clients",
                realm_manifest.slug,
                realm_manifest.record_counts.users,
                realm_manifest.record_counts.clients,
            );
            realm_manifests.push(realm_manifest);
        }

        let (wrapped_dek_b64, wrapping_params) =
            BackupExporter::wrap_dek(&dek, &passphrase).map_err(|e| format!("DEK wrap: {e}"))?;
        let mut manifest = BackupManifest::new(realm_manifests, clock.now());
        manifest.sections_encrypted = true;
        manifest.wrapped_dek_b64 = Some(wrapped_dek_b64);
        manifest.dek_wrapping_params = Some(wrapping_params);
        match &signer {
            Some(key) => writer.finish_signed(manifest, key)?,
            None => writer.finish(manifest)?,
        }
        Ok(())
    };

    if let Err(e) = build() {
        output.discard();
        return Err(e);
    }
    output.keep()?;
    report_backup_written(data_dir, &out_path, signer.as_ref(), clock.now());
    Ok(())
}

struct ArchiveOutput {
    written: std::path::PathBuf,
    target: Option<std::path::PathBuf>,
}

impl ArchiveOutput {
    fn beside(out_path: &std::path::Path) -> std::io::Result<Self> {
        if std::fs::metadata(out_path).is_ok_and(|meta| !meta.is_file()) {
            return Ok(Self {
                written: out_path.to_path_buf(),
                target: None,
            });
        }
        let mut name = out_path.file_name().unwrap_or_default().to_os_string();
        name.push(".partial");
        let written = out_path.with_file_name(name);
        match std::fs::remove_file(&written) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        Ok(Self {
            written,
            target: Some(out_path.to_path_buf()),
        })
    }

    fn discard(&self) {
        if self.target.is_some() {
            let _ = std::fs::remove_file(&self.written);
        }
    }

    fn keep(&self) -> std::io::Result<()> {
        let Some(target) = &self.target else {
            return Ok(());
        };
        std::fs::File::open(&self.written)?.sync_all()?;
        std::fs::rename(&self.written, target)?;
        let dir = match target.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => std::path::Path::new("."),
        };
        match std::fs::File::open(dir)?.sync_all() {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            synced => synced,
        }
    }
}

fn report_backup_written(
    data_dir: &std::path::Path,
    out_path: &std::path::Path,
    signer: Option<&hearth::backup::BackupSigningKey>,
    now: hearth::core::Timestamp,
) {
    if let Err(e) = hearth::backup::marker::record_success(
        data_dir,
        hearth::backup::marker::BackupSource::Offline,
        now,
    ) {
        warn!(error = %e, "the backup succeeded, but its time was not recorded for /metrics");
    }

    tracing::info!("Backup written to: {}", out_path.display());
    if let Some(key) = signer {
        tracing::info!(
            "Manifest signed; restore verifies it with verify_key {}",
            key.verify_key_b64()
        );
    } else {
        tracing::warn!(
            "This archive is UNSIGNED. Outside dev mode a restore refuses it until it is signed \
             (`hearth backup sign --input {} --key-file <key.pem>`) — or pass `--sign-key` to \
             `backup create`. See docs/guides/backup.md § 'Signed archives'.",
            out_path.display()
        );
    }
    warn_unexported_families("This archive does NOT contain");
}

fn nothing_to_export(
    realm_filter: Option<&str>,
    data_dir: &std::path::Path,
) -> Box<dyn std::error::Error> {
    match realm_filter {
        Some(name) => format!(
            "no realm named '{name}' in '{}' — nothing to export",
            data_dir.display()
        ),
        None => format!(
            "no realms found in '{}' — nothing to export. Check --data-dir points at the \
         store you meant.",
            data_dir.display()
        ),
    }
    .into()
}

fn find_realm_id(
    identity: &dyn hearth::identity::IdentityEngine,
    name: &str,
) -> Result<hearth::core::RealmId, String> {
    if let Ok(uuid) = uuid::Uuid::parse_str(name) {
        return Ok(hearth::core::RealmId::new(uuid));
    }
    let batch = hearth::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = identity
            .list_realms(&hearth::core::PageRequest::new(offset, batch))
            .map_err(|e| format!("list_realms: {e}"))?;
        let n = page.items.len() as u64;
        for realm in &page.items {
            if realm.name() == name {
                return Ok(realm.id().clone());
            }
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }
    Err(format!("realm '{name}' not found"))
}

fn all_realm_ids(
    identity: &dyn hearth::identity::IdentityEngine,
) -> Result<Vec<hearth::core::RealmId>, Box<dyn std::error::Error>> {
    use hearth::core::RealmId;
    let mut ids = Vec::new();
    let batch = hearth::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = identity
            .list_realms(&hearth::core::PageRequest::new(offset, batch))
            .map_err(|e| format!("list_realms: {e}"))?;
        let n = page.items.len() as u64;
        for realm in &page.items {
            ids.push(realm.id().clone());
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }

    let system_id = RealmId::new(uuid::Uuid::nil());
    if !ids.is_empty()
        && !ids.contains(&system_id)
        && identity
            .get_realm(&system_id)
            .map_err(|e| format!("get_realm(system): {e}"))?
            .is_some()
    {
        ids.push(system_id);
    }

    Ok(ids)
}

fn backup_passphrase(encrypt: bool) -> Result<secrecy::SecretString, Box<dyn std::error::Error>> {
    if let Some(passphrase) = hearth::backup::passphrase::passphrase_from_env()? {
        Ok(passphrase)
    } else if encrypt {
        let p = rpassword::prompt_password("Enter backup passphrase: ")?;
        let c = rpassword::prompt_password("Confirm passphrase: ")?;
        if p != c {
            return Err("passphrases do not match".into());
        }
        if p.is_empty() {
            return Err("passphrase must not be empty".into());
        }
        Ok(secrecy::SecretString::from(p))
    } else {
        Err(format!(
            "backup encryption is mandatory: set {} or use --encrypt (HEARTH_MASTER_KEY is \
             not the backup passphrase)",
            hearth::backup::passphrase::BACKUP_PASSPHRASE_ENV
        )
        .into())
    }
}

fn warn_unexported_families(lead: &str) {
    tracing::warn!("{lead} the following, which a restore will NOT bring back:");
    for family in hearth::backup::UNEXPORTED_FAMILIES {
        tracing::warn!("  - {}: {}", family.family, family.consequence);
    }
    tracing::warn!(
        "  See docs/guides/backup.md § 'What a backup does not carry'. Plan recovery of \
         these families separately; do not treat a restore as a complete recovery."
    );
}

#[derive(Clone, Copy)]
pub(crate) struct RestoreFlags {
    pub(crate) dry_run: bool,
    pub(crate) skip_verify: bool,
    pub(crate) allow_missing_signing_key: bool,
    pub(crate) accept_broken_audit_chain: bool,
    pub(crate) allow_unsigned: bool,
    pub(crate) replace_system_signing_key: bool,
}

fn load_backup_signing_key(
    path: &std::path::Path,
) -> Result<hearth::backup::BackupSigningKey, Box<dyn std::error::Error>> {
    let pem = zeroize::Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read signing key '{}': {e}", path.display()))?,
    );
    hearth::backup::BackupSigningKey::from_pem(&pem)
        .map_err(|e| format!("'{}': {e}", path.display()).into())
}

fn resolve_restore_verify_key(
    flag: Option<&str>,
    config_path: Option<&std::path::Path>,
) -> Result<Option<[u8; 32]>, Box<dyn std::error::Error>> {
    if let Some(encoded) = flag {
        let yaml = hearth::config::BackupSecurityYaml {
            verify_key: Some(encoded.to_string()),
            ..Default::default()
        };
        return Ok(yaml
            .verify_key_bytes()
            .map_err(|reason| format!("--verify-key: {reason}"))?);
    }
    let Some(path) = config_path else {
        return Ok(None);
    };
    let config = Config::from_file_unchecked(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    Ok(config
        .security
        .backup
        .verify_key_bytes()
        .map_err(|reason| format!("security.backup.verify_key: {reason}"))?)
}

fn restore_kek(
    storage: &Arc<EmbeddedStorageEngine>,
    config_path: Option<&std::path::Path>,
    dry_run: bool,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    if dry_run {
        read_only_kek(storage.as_ref(), config_path)
    } else {
        resolve_cli_kek(config_path)
    }
}

fn restore_engines(
    storage: &Arc<EmbeddedStorageEngine>,
    config_path: Option<&std::path::Path>,
    key_encryption_key: Option<hearth::identity::key_encryption::StorageKek>,
    dry_run: bool,
) -> Result<crate::cli::engines::AllEngines, Box<dyn std::error::Error>> {
    build_all_engines_with(
        &(Arc::clone(storage) as Arc<dyn StorageEngine>),
        IdentityConfig {
            key_encryption_key,
            leave_clear_records: dry_run,
            credential: CredentialConfig {
                pepper: restore_pepper(config_path)?,
                ..CredentialConfig::default()
            },
            ..IdentityConfig::default()
        },
    )
}

fn restore_pepper(
    config_path: Option<&std::path::Path>,
) -> Result<Option<PepperConfig>, Box<dyn std::error::Error>> {
    let Some(path) = config_path else {
        return Ok(None);
    };
    let config = Config::from_file_unchecked(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    Ok(config.security.resolve_pepper()?)
}

fn restore_mode(
    mode_str: &str,
    replace_system_signing_key: bool,
) -> Result<hearth::backup::RestoreMode, Box<dyn std::error::Error>> {
    use hearth::backup::RestoreMode;
    let mode = match mode_str {
        "skip" => RestoreMode::Skip,
        "overwrite" => RestoreMode::Overwrite,
        "merge" => RestoreMode::Merge,
        other => {
            return Err(format!(
                "unknown restore mode '{other}': expected skip, overwrite or merge"
            )
            .into());
        }
    };
    if replace_system_signing_key && mode != RestoreMode::Overwrite {
        return Err(
            "--replace-system-signing-key replaces a live system signing key and applies only \
             with --mode overwrite"
                .into(),
        );
    }
    Ok(mode)
}

fn check_members(
    reader: &hearth::backup::ArchiveReader,
    input: &std::path::Path,
    skip_verify: bool,
) -> Result<(), hearth::backup::BackupError> {
    if skip_verify {
        tracing::warn!(
            "--skip-verify: restoring '{}' WITHOUT checking its checksums. A corrupt or \
             edited archive will be applied without warning.",
            input.display()
        );
    } else {
        let verified = reader.verify_checksums()?;
        tracing::info!("integrity OK — {verified} files verified before restore");
    }
    Ok(())
}

pub(crate) fn run_backup_restore(
    input: &std::path::Path,
    realm_slug: Option<&str>,
    mode_str: &str,
    flags: RestoreFlags,
    verify_key_flag: Option<&str>,
    data_dir: &std::path::Path,
    config_path: Option<&std::path::Path>,
) -> Result<bool, Box<dyn std::error::Error>> {
    use hearth::backup::{
        check_restore_signature, BackupArchive, BackupImporter, ImportOptions, ImportReport,
        RealmOutcome, SignatureCheck,
    };

    refuse_cluster_node_store(data_dir, "hearth backup restore", flags.dry_run)?;
    let RestoreFlags {
        dry_run,
        skip_verify,
        allow_missing_signing_key,
        accept_broken_audit_chain,
        allow_unsigned,
        replace_system_signing_key,
    } = flags;
    let verify_key = resolve_restore_verify_key(verify_key_flag, config_path)?;

    let mode = restore_mode(mode_str, replace_system_signing_key)?;

    if skip_verify && verify_key.is_some() {
        return Err(
            "refusing --skip-verify: a backup verify key is configured, and the \
             archive signature covers only manifest.json — its members are \
             authenticated only by the checksums --skip-verify would skip. Restore \
             without --skip-verify; a signed restore always verifies every member."
                .into(),
        );
    }

    let reader = BackupArchive::open_private_copy(input)?;

    if check_restore_signature(&reader, verify_key.as_ref(), allow_unsigned)?
        == SignatureCheck::Verified
    {
        tracing::info!("archive signature verified against the backup verify key");
    } else {
        tracing::warn!(
            "--allow-unsigned: restoring '{}' WITHOUT signature verification — no verify key \
         is configured, so the archive's origin has not been authenticated.",
            input.display()
        );
    }

    check_members(&reader, input, skip_verify)?;

    let opts = ImportOptions {
        mode,
        dry_run,
        realm_target: None,
        dek_passphrase: restore_dek_passphrase(reader.manifest.sections_encrypted)?,
        allow_missing_signing_key,
        accept_broken_audit_chain,
        allowed_realm: None,
        obey_operator_limits: false,
        replace_live_system_signing_key: replace_system_signing_key,
    };

    let slugs: Vec<String> = if let Some(slug) = realm_slug {
        vec![slug.to_string()]
    } else {
        reader.realms().iter().map(|r| r.slug.clone()).collect()
    };

    let checked = BackupImporter::check_archive(&slugs, &reader, &opts)?;
    checked.check_room(data_dir)?;

    let scratch = scratch_without_store(data_dir, dry_run)?;
    let data_dir = scratch.as_ref().map_or(data_dir, |dir| dir.path());
    if !dry_run && !data_dir.join("hearth.wal").exists() {
        RealFs.create_dir_all(data_dir)?;
        restore_marker::begin(data_dir, &slugs)?;
    }
    let storage = Arc::new(open_store(cli_storage_config(data_dir))?);
    let compaction = hearth::storage::CompactionWorker::start(Arc::clone(&storage))?;
    let kek = restore_kek(&storage, config_path, dry_run)?;
    let webhooks = cli_webhook_engine(&storage, kek.as_ref());
    let (identity, audit, rbac) = restore_engines(&storage, config_path, kek, dry_run)?;

    let page = hearth::core::PageRequest::new(0, 1);
    let holds_no_realm = identity.list_realms(&page)?.total == 0;

    let importer = BackupImporter::new(identity, rbac, audit, webhooks);
    importer.check_target(&checked, &opts)?;
    if !dry_run && !restore_marker::is_there(data_dir) && holds_no_realm {
        restore_marker::begin(data_dir, &slugs)?;
    }

    if dry_run {
        announce_dry_run(holds_no_realm);
    }

    let (reports, had_errors) = import_all(&importer, &slugs, &reader, &checked, &opts)?;
    if !dry_run {
        restore_marker::end(data_dir, &slugs)?;
    }
    stop_compaction(compaction);
    let system_report = reports
        .iter()
        .find(|report| report.outcome == RealmOutcome::SystemRealm);
    report_system_realm_restore(system_report, dry_run);
    ImportReport::refuse_already_restored(&reports)?;
    warn_unexported_families("This restore did NOT bring back");
    warn_restored_state(&reader.manifest);
    #[cfg(unix)]
    if let Some(warning) = restored_owner_warning(data_dir)? {
        tracing::warn!("{warning}");
    }
    Ok(had_errors)
}

fn import_all(
    importer: &hearth::backup::BackupImporter,
    slugs: &[String],
    reader: &hearth::backup::ArchiveReader,
    checked: &hearth::backup::CheckedArchive,
    opts: &hearth::backup::ImportOptions,
) -> Result<(Vec<hearth::backup::ImportReport>, bool), Box<dyn std::error::Error>> {
    let mut had_errors = false;
    let mut reports = Vec::new();
    for slug in slugs {
        let report = importer.import_checked(slug, reader, checked, opts)?;
        print_import_report(slug, &report)?;
        if report.errored() > 0 {
            had_errors = true;
        }
        reports.push(report);
    }
    Ok((reports, had_errors))
}

fn announce_dry_run(holds_no_realm: bool) {
    tracing::info!("(dry-run: no data will be written)");
    if !holds_no_realm {
        tracing::warn!(
            "dry run: the counts are those of the archive. Records that the data directory \
             already holds were not compared; the real run keeps them and counts them as \
             skipped"
        );
    }
}

fn warn_restored_state(manifest: &hearth::backup::BackupManifest) {
    tracing::warn!(
        "What a restore brings back is as it was on {}. Passwords and client secrets that were \
         replaced since then can be valid again, and users, applications and agents that were \
         deleted or disabled since then can be active again. Check them, and replace what must \
         not be valid.",
        archive_time(manifest)
    );
}

fn archive_time(manifest: &hearth::backup::BackupManifest) -> String {
    let micros = manifest.created_at.as_micros();
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1000)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| format!("{micros}µs (unix)"))
}

fn stop_compaction(compaction: hearth::storage::CompactionWorker) {
    match compaction.stop() {
        Ok(merged) => tracing::info!(merged, "SST compaction during the restore"),
        Err(e) => tracing::warn!(error = %e, "SST compaction during the restore failed"),
    }
}

#[cfg(unix)]
fn restored_owner_warning(data_dir: &std::path::Path) -> std::io::Result<Option<String>> {
    use std::os::unix::fs::MetadataExt;

    let data_dir = data_dir.canonicalize()?;
    let Some(parent) = data_dir.parent() else {
        return Ok(None);
    };
    let directory = std::fs::metadata(&data_dir)?.uid();
    let above = std::fs::metadata(parent)?.uid();
    let mut owners = vec![directory];
    for entry in std::fs::read_dir(&data_dir)? {
        owners.push(entry?.metadata()?.uid());
    }
    Ok(owner_warning(&data_dir, &owners, above))
}

#[cfg(unix)]
fn owner_warning(data_dir: &std::path::Path, owners: &[u32], above: u32) -> Option<String> {
    let service = owners
        .iter()
        .take(1)
        .chain([&above])
        .copied()
        .find(|owner| *owner != 0)?;
    let owner = owners.iter().find(|owner| **owner != service)?;
    Some(format!(
        "files in '{0}' belong to user id {owner}, but the directory or the one above it belongs \
         to user id {service}. If Hearth runs as that user, it cannot open them: run \
         `chown -R {service} '{0}'` before you start it.",
        data_dir.display(),
    ))
}

fn restore_dek_passphrase(
    encrypted: bool,
) -> Result<Option<secrecy::SecretString>, Box<dyn std::error::Error>> {
    if !encrypted {
        return Ok(None);
    }
    if let Some(pp) = hearth::backup::passphrase::passphrase_from_env()? {
        return Ok(Some(pp));
    }
    let pp = rpassword::prompt_password("Enter backup passphrase: ")?;
    Ok(Some(secrecy::SecretString::from(pp)))
}

fn report_system_realm_restore(report: Option<&hearth::backup::ImportReport>, dry_run: bool) {
    let Some(report) = report else {
        tracing::warn!(
            "This restore does not contain the system realm, so it brought back no \
             operator-console account. If the target has none, restore the system realm from a \
             full `hearth backup create` archive (or a `POST /admin/backup` made by a \
             system-realm caller). See docs/guides/disaster-recovery.md."
        );
        return;
    };
    let (verb, prefix) = if dry_run {
        ("would be", "(dry run — nothing written) ")
    } else {
        ("", "")
    };
    let users = &report.users;
    let restored = users.created + users.overwritten;
    let key = system_key_outcome(&report.realms, dry_run);
    if restored == 0 {
        tracing::warn!(
            "{prefix}System realm: this restore did NOT restore operator-console access — no \
             operator account from the archive {verb}{}restored ({} already present in the target \
             and kept with their current credentials, {} refused). {key}. See \
             docs/guides/disaster-recovery.md.",
            if dry_run { " " } else { "" },
            users.skipped,
            users.errored,
        );
        return;
    }
    let noun = if restored == 1 { "account" } else { "accounts" };
    tracing::info!(
        "{prefix}System realm: {restored} operator-console {noun} {verb}{}restored; they sign in \
         at /ui/admin/login with their original passwords and second factors (sessions are not \
         restored, so each signs in again). {key}.",
        if dry_run { " " } else { "" },
    );
    if users.skipped > 0 || users.errored > 0 {
        tracing::warn!(
            "{prefix}System realm: {} operator account(s) in the archive already existed and were \
             kept unchanged, and {} were refused and did NOT come back.",
            users.skipped,
            users.errored,
        );
    }
    if report.assignments.errored > 0 {
        tracing::warn!(
            "{prefix}System realm: {} role assignment(s) were refused — an operator restored \
             without its realm.admin grant cannot use the console.",
            report.assignments.errored
        );
    }
}

fn system_key_outcome(realms: &hearth::backup::EntityCounts, dry_run: bool) -> &'static str {
    match (realms.created, realms.overwritten, realms.errored, dry_run) {
        (0, 0, 0, false) => {
            "The target's system signing key was kept (tokens it signed stay valid; tokens signed \
             by the archived key do not verify)"
        }
        (0, 0, 0, true) => "The target's system signing key would be kept",
        (_, _, e, _) if e > 0 => "The archived system signing key was NOT installed",
        (c, _, _, false) if c > 0 => "The archived system signing key was installed",
        (c, _, _, true) if c > 0 => "The archived system signing key would be installed",
        (_, _, _, false) => "The archived system signing key replaced the live one",
        (_, _, _, true) => "The archived system signing key would replace the live one",
    }
}

pub(crate) fn run_backup_verify(input: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::backup::BackupArchive;

    let reader = BackupArchive::open(input)?;
    let verified = reader.verify_checksums()?;
    if reader.manifest.checksums.is_empty() {
        return Err(format!(
            "'{}' contains no files: there is nothing to verify and nothing to restore. \
             The export that produced it had no realms.",
            input.display()
        )
        .into());
    }
    tracing::info!("OK — all checksums match ({verified} files verified)");
    warn_about_broken_audit_chains(&reader);
    Ok(())
}

fn warn_about_broken_audit_chains(reader: &hearth::backup::ArchiveReader) {
    if !reader
        .realms()
        .iter()
        .any(|realm| realm.audit_chain_included)
    {
        return;
    }
    let checked = hearth::backup::passphrase::passphrase_from_env().and_then(|passphrase| {
        let passphrase =
            passphrase.ok_or_else(|| "HEARTH_BACKUP_PASSPHRASE is not set".to_string())?;
        hearth::backup::BackupImporter::audit_chain_breaks(reader, Some(passphrase))
            .map_err(|e| e.to_string())
    });
    match checked {
        Ok(broken) if broken.is_empty() => tracing::info!("OK — the audit chains are intact"),
        Ok(broken) => {
            for (realm, breaks) in broken {
                tracing::warn!(
                    "the audit log of realm '{realm}' does not match its own hashes: its chain \
                     breaks {} time(s), at {breaks}. A restore refuses this archive unless it runs \
                     with --accept-broken-audit-chain",
                    breaks.count()
                );
            }
        }
        Err(e) => tracing::warn!("the audit chains in this archive were not checked: {e}"),
    }
}

pub(crate) fn run_backup_sign(
    input: &std::path::Path,
    key_file: &std::path::Path,
    output: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = load_backup_signing_key(key_file)?;
    let output = output.unwrap_or(input);
    hearth::backup::sign_archive(input, output, &key)?;
    tracing::info!(
        "Signed archive written to: {} (verify_key {})",
        output.display(),
        key.verify_key_b64()
    );
    Ok(())
}

fn write_new_private_file(
    path: &std::path::Path,
    contents: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write as _;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("cannot create '{}': {e}", path.display()))?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn run_backup_token(
    name: &str,
    output: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write as _;

    let (token, sha256) = hearth::backup::new_backup_token();
    hearth::config::BackupSecurityYaml::token_hash(name, &sha256)
        .map_err(|e| format!("--name: {e}"))?;
    write_new_private_file(output, token.as_bytes())?;
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "Backup token written to: {}\n\nAdd its SHA-256 to hearth.yaml on every node, then run \
         `hearth config reload` on every node:\n\nsecurity:\n  backup:\n    tokens:\n      \
         {name}: \"{sha256}\"\n\nThe token can only make backups, through `POST /admin/backup`. It \
         has no end date. To revoke it, remove that line on every node and reload every node. A \
         node takes the token until its reload answers that hearth.yaml is applied.",
        output.display()
    )?;
    Ok(())
}

pub(crate) fn run_backup_keygen(
    output: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let (key, pem) = hearth::backup::BackupSigningKey::generate()?;
    write_new_private_file(output, pem.as_bytes())?;
    tracing::info!("Private signing key written to: {}", output.display());
    tracing::info!("verify_key: {}", key.verify_key_b64());
    tracing::info!(
        "Set `security.backup.verify_key` to the verify_key above on every instance that \
         restores, and sign archives with `hearth backup create --sign-key {}` or \
         `hearth backup sign --key-file {}`.",
        output.display(),
        output.display()
    );
    Ok(())
}

pub(crate) fn run_backup_inspect(
    input: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::backup::BackupArchive;

    let reader = BackupArchive::open(input)?;
    let m = &reader.manifest;
    let dek_status = match (&m.wrapped_dek_b64, &m.dek_wrapping_params) {
        (Some(_), Some(_)) => "present (passphrase-protected)",
        (Some(_), None) => "present (no wrapping params — malformed)",
        _ => "absent",
    };
    tracing::info!("Archive:           {}", input.display());
    tracing::info!("  format version : {}", m.format_version);
    tracing::info!("  hearth version : {}", m.hearth_version);
    tracing::info!("  created at     : {}", archive_time(m));
    tracing::info!("  signing key DEK: {dek_status}");
    tracing::info!(
        "  signature      : {}",
        if m.detached_signature_b64.is_some() {
            "present (checked against the verify key on restore)"
        } else {
            "absent — unsigned; a production restore refuses it"
        }
    );
    tracing::info!("  checksummed files: {}", m.checksums.len());
    tracing::info!("  realms ({}):", m.realms.len());
    for r in &m.realms {
        let rc = &r.record_counts;
        tracing::info!("    {slug:<24}  id={id}", slug = r.slug, id = r.realm_id);
        tracing::info!(
            "      users={u}  credentials={c}  mfa_factors={m}  clients={cl}  roles={ro}  groups={g}  orgs={o}  audit={a}",
            u = rc.users,
            c = rc.credentials,
            m = rc.mfa_factors,
            cl = rc.clients,
            ro = rc.roles,
            g = rc.groups,
            o = rc.organizations,
            a = rc.audit_events,
        );
    }
    Ok(())
}

fn print_import_report(slug: &str, report: &hearth::backup::ImportReport) -> std::io::Result<()> {
    use std::io::Write as _;

    let buckets: [(&str, &hearth::backup::EntityCounts); 25] = [
        ("realms", &report.realms),
        ("users", &report.users),
        ("mfa", &report.mfa_factors),
        ("clients", &report.clients),
        ("roles", &report.roles),
        ("permissions", &report.permissions),
        ("groups", &report.groups),
        ("group members", &report.group_memberships),
        ("assignments", &report.assignments),
        ("user grants", &report.user_permissions),
        ("org roles", &report.organization_roles),
        ("scopes", &report.scopes),
        ("orgs", &report.organizations),
        ("org members", &report.organization_memberships),
        ("consents", &report.consents),
        ("agents", &report.agents),
        ("idps", &report.identity_providers),
        ("federation links", &report.federation_links),
        ("webhooks", &report.webhook_subscriptions),
        ("old webhooks", &report.webhooks),
        ("scim mappings", &report.scim_mappings),
        ("invitations", &report.invitations),
        ("revocations", &report.revocations),
        ("retiring keys", &report.retiring_signing_keys),
        ("audit", &report.audit_events),
    ];
    tracing::info!("Realm '{slug}':");
    for (name, counts) in buckets {
        tracing::info!(
            "  {name:<12} — created: {}, skipped: {}, overwritten: {}, errored: {}",
            counts.created,
            counts.skipped,
            counts.overwritten,
            counts.errored
        );
    }
    tracing::info!(
        returned = report.returned.as_ref().map_or(0, Vec::len),
        conflicts = report.conflicts.len(),
        "Realm '{slug}': the lists are in the output of the command"
    );
    let mut stdout = std::io::stdout().lock();
    if let Some(returned) = report.returned.as_ref().filter(|list| !list.is_empty()) {
        writeln!(
            stdout,
            "Realm '{slug}': users and rights that the live realm did not have ({}). They were \
             deleted since the backup or never there, and these users can sign in again:",
            returned.len()
        )?;
        for record in returned {
            writeln!(stdout, "  [{}] {:?}", record.entity_type, record.identifier)?;
        }
    }
    if !report.conflicts.is_empty() {
        writeln!(
            stdout,
            "Realm '{slug}': conflicts ({}):",
            report.conflicts.len()
        )?;
        for c in &report.conflicts {
            writeln!(
                stdout,
                "  [{}] {:?} — {}",
                c.entity_type, c.identifier, c.reason
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
