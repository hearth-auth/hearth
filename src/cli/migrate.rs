use std::sync::Arc;

use hearth::core::RealmId;
use hearth::identity::migration::{
    Auth0Bundle, Auth0Importer, KeycloakImporter, KeycloakRealmExport, MigrationError,
};
use hearth::identity::{IdentityEngine, MigrationReport};
use hearth::rbac::RbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

use crate::cli::engines::{build_all_engines, cli_storage_config, refuse_cluster_node_store};
use crate::cli::keys::resolve_cli_kek;

pub(crate) fn run_migrate_keycloak(
    file: &std::path::Path,
    data_dir: Option<&std::path::Path>,
    config: Option<&std::path::Path>,
    realm: Option<&str>,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(dir) = data_dir {
        refuse_cluster_node_store(dir, "hearth migrate keycloak", dry_run)?;
    }
    let export: KeycloakRealmExport = KeycloakImporter::parse(&std::fs::read(file)?)?;
    run_import(data_dir, config, realm, dry_run, |identity, rbac, realm| {
        KeycloakImporter::new(identity, rbac).import_realm(&export, realm)
    })
}

pub(crate) fn run_migrate_auth0(
    file: &std::path::Path,
    data_dir: Option<&std::path::Path>,
    config: Option<&std::path::Path>,
    realm: Option<&str>,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(dir) = data_dir {
        refuse_cluster_node_store(dir, "hearth migrate auth0", dry_run)?;
    }
    let bundle: Auth0Bundle = Auth0Importer::parse(&std::fs::read(file)?)?;
    run_import(data_dir, config, realm, dry_run, |identity, rbac, realm| {
        Auth0Importer::new(identity, rbac).import_bundle(&bundle, realm)
    })
}

fn run_import(
    data_dir: Option<&std::path::Path>,
    config: Option<&std::path::Path>,
    realm: Option<&str>,
    dry_run: bool,
    import: impl FnOnce(
        Arc<dyn IdentityEngine>,
        Arc<dyn RbacEngine>,
        Option<RealmId>,
    ) -> Result<MigrationReport, MigrationError>,
) -> Result<(), Box<dyn std::error::Error>> {
    let requested_realm = realm
        .map(uuid::Uuid::parse_str)
        .transpose()
        .map_err(|e| format!("invalid --realm UUID: {e}"))?
        .map(RealmId::new);

    let scratch = dry_run.then(tempfile::tempdir).transpose()?;
    let storage_config = if let Some(scratch) = &scratch {
        StorageConfig::dev(scratch.path().to_path_buf())
    } else {
        let data_dir = data_dir.ok_or(
            "--data-dir is required for a real migration (use --dry-run to validate without \
             writing)",
        )?;
        std::fs::create_dir_all(data_dir)?;
        cli_storage_config(data_dir)
    };
    let storage: Arc<dyn StorageEngine> = Arc::new(EmbeddedStorageEngine::open(storage_config)?);
    let kek = if dry_run {
        None
    } else {
        resolve_cli_kek(config)?
    };
    let (identity, _, rbac) = build_all_engines(&storage, kek)?;

    let report = import(identity, rbac, requested_realm)?;
    print_migration_report(&report, dry_run);
    if dry_run {
        tracing::info!(
            "dry run: nothing was written; users and applications that are already in your data \
             directory were not compared"
        );
    }
    if report.failures > 0 {
        return Err(format!(
            "{} item(s) of the export failed; the warnings above name them",
            report.failures
        )
        .into());
    }
    Ok(())
}

pub(crate) fn run_migrate_rotate_pepper(
    data_dir: &std::path::Path,
    summary_only: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    use hearth::identity::StoredCredential;

    use hearth::storage::StorageEngine as _;

    let storage_config = cli_storage_config(data_dir);
    let storage = EmbeddedStorageEngine::open(storage_config)?;

    let sys_realm = hearth::core::RealmId::new(uuid::Uuid::nil());
    let realm_prefix = b"realm:";
    let realm_end = b"realm;";
    let realm_entries = storage.scan(&sys_realm, realm_prefix, realm_end)?;

    let mut total_credentials: u64 = 0;
    let mut needs_rotation: u64 = 0;
    let mut realms_with_pending: Vec<String> = Vec::new();

    for entry in &realm_entries {
        let realm_key = &entry.key;
        let suffix = realm_key
            .strip_prefix(realm_prefix)
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("<invalid>")
            .to_string();

        let Ok(realm_uuid) = uuid::Uuid::parse_str(&suffix) else {
            continue;
        };
        let realm_id = hearth::core::RealmId::new(realm_uuid);

        let cred_prefix = hearth::identity::credential_scan_prefix_for_migration();
        let mut cred_end = cred_prefix.clone();
        if let Some(last) = cred_end.last_mut() {
            *last += 1;
        }

        let cred_entries = storage.scan(&realm_id, &cred_prefix, &cred_end)?;
        let mut realm_total: u64 = 0;
        let mut realm_pending: u64 = 0;

        for cred_entry in &cred_entries {
            let cred_bytes = &cred_entry.value;
            let cred: StoredCredential = match hearth::codec::decode(cred_bytes) {
                Ok(c) => c,
                Err(_) => continue,
            };
            realm_total += 1;
            total_credentials += 1;

            if cred.pepper_version.is_none() {
                realm_pending += 1;
                needs_rotation += 1;
            }
        }

        if realm_pending > 0 {
            realms_with_pending.push(format!("{suffix}: {realm_pending}/{realm_total}"));
        }

        if !summary_only && realm_total > 0 {
            tracing::info!(
                "realm {suffix}: {realm_total} credential(s), {realm_pending} without pepper"
            );
        }
    }

    tracing::info!(
        "\nTotal: {total_credentials} credential(s), {needs_rotation} without pepper version"
    );

    if needs_rotation > 0 {
        tracing::info!("\nPending rotation (credentials without pepper_version):");
        for entry in &realms_with_pending {
            tracing::info!("  {entry}");
        }
        tracing::info!(
            "\nNext step: ensure `security.password.pepper` is set in hearth.yaml, then\n\
             restart the server. Credentials are re-hashed lazily on the next login."
        );
    } else {
        tracing::info!("\nAll credentials carry a pepper_version. Rotation complete.");
    }

    Ok(needs_rotation == 0)
}

fn print_migration_report(report: &MigrationReport, dry_run: bool) {
    tracing::info!("Migration summary:");
    if let Some(tid) = &report.realm_id {
        tracing::info!("  realm:                {tid}");
    } else {
        tracing::info!("  realm:                <none>");
    }
    tracing::info!("  users imported:        {}", report.users_imported);
    tracing::info!(
        "  users w/ skipped cred: {}",
        report.users_with_skipped_credentials
    );
    tracing::info!("  clients imported:      {}", report.clients_imported);
    tracing::info!(
        "  role assignments:      {}",
        report.role_assignments_written
    );
    if !report.applications.is_empty() {
        tracing::info!("Client IDs, to change in the configuration of each application:");
        for app in &report.applications {
            let new_id = if dry_run {
                "gets a new one in the import".to_string()
            } else {
                format!("is now {}", app.client_id)
            };
            tracing::info!("  {}: '{}' {new_id}", app.name, app.source_client_id);
        }
    }
    if !report.warnings.is_empty() {
        tracing::info!("Warnings:");
        for w in &report.warnings {
            tracing::info!("  - {w}");
        }
    }
}
