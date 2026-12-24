use std::sync::Arc;

use hearth::core::RealmId;
use hearth::identity::migration::{
    Auth0Bundle, Auth0Importer, KeycloakImporter, KeycloakRealmExport, MigrationError,
};
use hearth::identity::{IdentityEngine, MigrationReport};
use hearth::rbac::RbacEngine;
use hearth::storage::{StorageConfig, StorageEngine};

use crate::cli::engines::{build_all_engines, cli_storage_config, refuse_cluster_node_store};
use crate::cli::keys::resolve_cli_kek;
use crate::cli::store::open_store;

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
    let storage: Arc<dyn StorageEngine> = Arc::new(open_store(storage_config)?);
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

type PepperTally = std::collections::BTreeMap<Option<u32>, u64>;

pub(crate) fn run_migrate_rotate_pepper(
    data_dir: &std::path::Path,
    config: &std::path::Path,
    summary_only: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let pepper = hearth::config::Config::from_file_unchecked(config)
        .map_err(|e| format!("failed to read {}: {e}", config.display()))?
        .security
        .resolve_pepper()?
        .ok_or_else(|| {
            format!(
                "{} has no security.password.pepper, so there is no active version to compare with",
                config.display()
            )
        })?;
    let active = pepper.active_version;
    let storage = open_store(cli_storage_config(data_dir))?;

    let mut all = PepperTally::new();
    for realm in storage.list_realms()? {
        let tally = pepper_tally(&storage, &realm)?;
        if !summary_only && !tally.is_empty() {
            tracing::info!("realm {}: {}", realm.as_uuid(), in_words(&tally, active));
        }
        for (version, count) in tally {
            *all.entry(version).or_default() += count;
        }
    }
    tracing::info!("Total: {}", in_words(&all, active));

    let mut needs_previous = false;
    for (version, count) in &all {
        match version {
            None => tracing::info!(
                "{count} password(s) have no pepper. These users can sign in, and each password \
                 gets the active pepper then"
            ),
            Some(v) if *v == active => {}
            Some(v) if Some(*v) == pepper.previous_version => {
                needs_previous = true;
                tracing::warn!(
                    "{count} password(s) use the previous pepper {v}. Keep previous_version and \
                     previous_key_hex: without them these users cannot sign in. Each password \
                     gets the active pepper at the user's next sign-in"
                );
            }
            Some(v) => tracing::warn!(
                "{count} password(s) use pepper {v}, which is not in the configuration. These \
                 users cannot sign in: put pepper {v} into previous_version and \
                 previous_key_hex, or let them reset their passwords"
            ),
        }
    }
    if pepper.previous_version.is_some() && !needs_previous {
        tracing::info!(
            "No password uses the previous pepper: previous_version and previous_key_hex can be \
             removed"
        );
    }
    Ok(all.keys().all(|version| *version == Some(active)))
}

fn pepper_tally(
    storage: &dyn StorageEngine,
    realm: &RealmId,
) -> Result<PepperTally, Box<dyn std::error::Error>> {
    let prefix = hearth::identity::credential_scan_prefix_for_migration();
    let mut end = prefix.clone();
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    let mut tally = PepperTally::new();
    for row in storage.scan(realm, &prefix, &end)? {
        let stored: hearth::identity::StoredCredential = hearth::codec::decode(&row.value)
            .map_err(|e| {
                format!(
                    "the password record {} of realm {} cannot be read: {e}",
                    String::from_utf8_lossy(&row.key),
                    realm.as_uuid()
                )
            })?;
        *tally.entry(stored.pepper_version).or_default() += 1;
    }
    Ok(tally)
}

fn in_words(tally: &PepperTally, active: u32) -> String {
    let with = |version| tally.get(&version).copied().unwrap_or(0);
    let mut parts = vec![format!(
        "{} with the active pepper {active}",
        with(Some(active))
    )];
    for (version, count) in tally {
        if let Some(version) = version.filter(|v| *v != active) {
            parts.push(format!("{count} with pepper {version}"));
        }
    }
    parts.push(format!("{} without a pepper", with(None)));
    format!(
        "{} password(s): {}",
        tally.values().sum::<u64>(),
        parts.join(", ")
    )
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
