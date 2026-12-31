use std::sync::Arc;

use hearth::core::RealmId;
use hearth::identity::migration::{
    Auth0Bundle, Auth0Importer, KeycloakImporter, KeycloakRealmExport, MigrationError,
};
use hearth::identity::onboarding::{setup_token, SETUP_TOKEN_FILENAME};
use hearth::identity::{
    credential_history_prefix, credential_prefix, CredentialConfig, IdentityConfig, IdentityEngine,
    MigrationReport, PepperConfig, StoredCredential,
};
use hearth::rbac::RbacEngine;
use hearth::storage::{StorageConfig, StorageEngine};

use crate::cli::engines::{build_all_engines_with, cli_storage_config, refuse_cluster_node_store};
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
    run_import(
        &export.realm,
        data_dir,
        config,
        realm,
        dry_run,
        |identity, rbac, realm| KeycloakImporter::new(identity, rbac).import_realm(&export, realm),
    )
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
    run_import(
        &bundle.tenant.name,
        data_dir,
        config,
        realm,
        dry_run,
        |identity, rbac, realm| Auth0Importer::new(identity, rbac).import_bundle(&bundle, realm),
    )
}

fn credential_config_of(
    path: &std::path::Path,
    realm_name: &str,
) -> Result<CredentialConfig, Box<dyn std::error::Error>> {
    let config = hearth::config::Config::from_file_unchecked(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let costs = ["password_memory_cost", "password_time_cost"];
    let mut issues = config.validate_all().into_iter();
    if let Some(issue) = issues.find(|issue| costs.iter().any(|cost| issue.field.ends_with(cost))) {
        return Err(format!("{}: {}: {}", path.display(), issue.field, issue.reason).into());
    }
    let mut credential = config.base_credential_config(None);
    if let Some(realm) = config.realms.as_ref().and_then(|all| all.get(realm_name)) {
        credential.memory_cost_kib = realm
            .password_memory_cost
            .unwrap_or(credential.memory_cost_kib);
        credential.time_cost = realm.password_time_cost.unwrap_or(credential.time_cost);
    }
    argon2::Params::new(
        credential.memory_cost_kib,
        credential.time_cost,
        credential.parallelism,
        None,
    )
    .map_err(|e| {
        format!(
            "{}: password_memory_cost or password_time_cost of the realm '{realm_name}': {e}",
            path.display()
        )
    })?;
    Ok(credential)
}

fn run_import(
    realm_name: &str,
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
    let credential = config.map_or_else(
        || Ok(CredentialConfig::default()),
        |path| credential_config_of(path, realm_name),
    )?;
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
        cli_storage_config(data_dir)
    };
    let storage: Arc<dyn StorageEngine> = Arc::new(open_store(storage_config)?);
    let kek = if dry_run {
        None
    } else {
        resolve_cli_kek(config)?
    };
    let (identity, _, rbac) = build_all_engines_with(
        &storage,
        IdentityConfig {
            key_encryption_key: kek,
            credential,
            ..IdentityConfig::default()
        },
    )?;

    let setup_enabled = match config {
        Some(path) => {
            hearth::config::Config::from_file_unchecked(path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?
                .onboarding
                .enabled
        }
        None => true,
    };
    let setup = match data_dir.filter(|_| setup_enabled && !dry_run) {
        Some(data_dir) => setup_token(identity.as_ref(), rbac.as_ref(), data_dir, false)?
            .map(|_| data_dir.join(SETUP_TOKEN_FILENAME)),
        None => None,
    };
    let report = import(Arc::clone(&identity), rbac, requested_realm)?;
    print_migration_report(&report, dry_run);
    if let Some(realm) = report
        .realm_id
        .as_ref()
        .map(|id| identity.get_realm(id))
        .transpose()?
        .flatten()
    {
        tracing::info!(
            "hearth.yaml must name this realm, as `realms.{}`: a start or a reload archives a \
             realm that the file does not name",
            realm.name()
        );
    }
    if let Some(file) = setup {
        tracing::info!(
            "this server has no administrator yet: start it and open /ui/setup?token=<token>; the \
             token is in {}",
            file.display()
        );
    }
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

    let mut now = PepperTally::new();
    let mut earlier = PepperTally::new();
    for realm in storage.list_realms()? {
        let here = pepper_tally(&storage, &realm, &credential_prefix(), |row| {
            Ok(vec![hearth::codec::decode(row)?])
        })?;
        let earlier_here = pepper_tally(&storage, &realm, &credential_history_prefix(), |row| {
            hearth::codec::decode(row)
        })?;
        if !(summary_only || here.is_empty() && earlier_here.is_empty()) {
            tracing::info!("realm {}: {}", realm.as_uuid(), in_words(&here, active));
            tracing::info!("  earlier passwords: {}", in_words(&earlier_here, active));
        }
        for (all, here) in [(&mut now, here), (&mut earlier, earlier_here)] {
            for (version, count) in here {
                *all.entry(version).or_default() += count;
            }
        }
    }
    tracing::info!("Total: {}", in_words(&now, active));
    tracing::info!("Total of earlier passwords: {}", in_words(&earlier, active));
    explain_pepper_tallies(&now, &earlier, &pepper);
    let still_checked = pepper.previous_version.map(Some);
    Ok(now.keys().all(|version| *version == Some(active))
        && still_checked.is_none_or(|previous| !earlier.contains_key(&previous)))
}

fn explain_pepper_tallies(now: &PepperTally, earlier: &PepperTally, pepper: &PepperConfig) {
    for (version, count) in now {
        match version {
            None => tracing::info!(
                "{count} password(s) have no pepper. These users can sign in, and each password \
                 gets the active pepper then"
            ),
            Some(v) if *v == pepper.active_version => {}
            Some(v) if Some(*v) == pepper.previous_version => tracing::warn!(
                "{count} password(s) use the previous pepper {v}. Keep previous_version and \
                 previous_key_hex: without them these users cannot sign in. Each password \
                 gets the active pepper at the user's next sign-in"
            ),
            Some(v) => tracing::warn!(
                "{count} password(s) use pepper {v}, which is not in the configuration. These \
                 users cannot sign in: put pepper {v} into previous_version and \
                 previous_key_hex, or let them reset their passwords"
            ),
        }
    }
    let Some(previous) = pepper.previous_version else {
        return;
    };
    let kept = earlier.get(&Some(previous)).copied().unwrap_or(0);
    if kept > 0 {
        tracing::warn!(
            "{kept} earlier password(s), kept to refuse their reuse, use the previous pepper \
             {previous}. A sign-in does not change them; each one goes when its user has set \
             enough new passwords. Without previous_version and previous_key_hex these users can \
             still sign in, but each can take one of them again"
        );
    }
    if kept == 0 && !now.contains_key(&Some(previous)) {
        tracing::info!(
            "No password uses the previous pepper: previous_version and previous_key_hex can be \
             removed"
        );
    }
}

fn pepper_tally(
    storage: &dyn StorageEngine,
    realm: &RealmId,
    prefix: &[u8],
    read: impl Fn(&[u8]) -> Result<Vec<StoredCredential>, String>,
) -> Result<PepperTally, Box<dyn std::error::Error>> {
    let mut end = prefix.to_vec();
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    let mut tally = PepperTally::new();
    for row in storage.scan(realm, prefix, &end)? {
        let stored = read(&row.value).map_err(|e| {
            format!(
                "the password record {} of realm {} cannot be read: {e}",
                String::from_utf8_lossy(&row.key),
                realm.as_uuid()
            )
        })?;
        for credential in stored {
            *tally.entry(credential.pepper_version).or_default() += 1;
        }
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
