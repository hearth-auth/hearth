use clap::{CommandFactory, Parser};

mod cli;
mod cluster_cli;
use cli::admin_token::run_admin_token;
use cli::alloc::cap_malloc_arenas;
use cli::args::{
    AdminAction, AppAction, BackupAction, Cli, ClusterAction, Commands, ConfigAction,
    MigrateSource, RealmAction,
};
use cli::backup::{
    run_backup_create, run_backup_inspect, run_backup_keygen, run_backup_restore, run_backup_sign,
    run_backup_verify, RestoreFlags,
};
use cli::config_cmd::{run_config_example, run_config_reload, run_config_validate};
use cli::migrate::{run_migrate_auth0, run_migrate_keycloak, run_migrate_rotate_pepper};
use cli::rbac::run_rbac_command;
use cli::serve::run_serve;
use tracing::error;

fn main() {
    cap_malloc_arenas();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to start the Tokio runtime")
        .block_on(async_main());
}

#[allow(clippy::too_many_lines)]
async fn async_main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve {
            dev,
            config: config_path,
            port,
            bind,
            verbose,
        } => {
            if let Err(e) = run_serve(dev, config_path, port, bind, verbose).await {
                match e.downcast::<hearth::storage::StorageError>() {
                    Ok(storage_err) => {
                        if let hearth::storage::StorageError::HostKeyMismatch {
                            ref affected_realms,
                        } = *storage_err
                        {
                            let realms = affected_realms.join(", ");
                            report_startup_fatal(&format!(
                                "FATAL: Realm KEKs could not be decrypted with the current \
                                 HEARTH_MASTER_KEY.\nIf you recently rotated the master key, \
                                 set HEARTH_PREVIOUS_MASTER_KEY to the previous value. If the \
                                 previous key is unavailable, restore from backup.\n\
                                 Affected realms: {realms}"
                            ));
                            std::process::exit(2);
                        }
                        report_startup_fatal(&format!("error: {storage_err}"));
                    }
                    Err(other) => {
                        report_startup_fatal(&format!("error: {other}"));
                    }
                }
                std::process::exit(1);
            }
        }
        Commands::Realm { action } => match action {
            RealmAction::Create => run_realm_create(),
        },
        Commands::App { action } => match action {
            AppAction::Create {
                server,
                realm_id,
                name,
                redirect_uri,
                token,
            } => {
                if let Err(e) = run_app_create(&server, &realm_id, &name, &redirect_uri, &token) {
                    error!("{e}");
                    std::process::exit(1);
                }
            }
        },
        Commands::Migrate { source } => {
            let _tracing_guard = init_cli_tracing();
            match source {
                MigrateSource::Keycloak {
                    file,
                    data_dir,
                    realm,
                    dry_run,
                } => {
                    if let Err(e) =
                        run_migrate_keycloak(&file, data_dir.as_deref(), realm.as_deref(), dry_run)
                    {
                        error!("{e}");
                        std::process::exit(1);
                    }
                }
                MigrateSource::Auth0 {
                    file,
                    data_dir,
                    realm,
                    dry_run,
                } => {
                    if let Err(e) =
                        run_migrate_auth0(&file, data_dir.as_deref(), realm.as_deref(), dry_run)
                    {
                        error!("{e}");
                        std::process::exit(1);
                    }
                }
                MigrateSource::RotatePepper {
                    data_dir,
                    summary_only,
                } => match run_migrate_rotate_pepper(&data_dir, summary_only) {
                    Ok(true) => {}
                    Ok(false) => {
                        std::process::exit(1);
                    }
                    Err(e) => {
                        error!("{e}");
                        std::process::exit(2);
                    }
                },
            }
        }
        Commands::Config { action } => match action {
            ConfigAction::Reload { url, pid_file } => {
                if let Err(e) = run_config_reload(url.as_deref(), pid_file.as_deref()) {
                    tracing::error!("error: {e}");
                    std::process::exit(1);
                }
            }
            ConfigAction::Validate { file } => {
                if run_config_validate(&file).is_err() {
                    std::process::exit(1);
                }
            }
            ConfigAction::Example { output } => {
                if let Err(e) = run_config_example(output.as_ref()) {
                    tracing::error!("error: {e}");
                    std::process::exit(1);
                }
            }
        },
        Commands::Backup { action } => {
            let _tracing_guard = init_cli_tracing();
            let code = match action {
                BackupAction::Create {
                    output,
                    realm,
                    include_audit,
                    encrypt,
                    sign_key,
                    data_dir,
                    config,
                } => {
                    match run_backup_create(
                        output.as_deref(),
                        realm.as_deref(),
                        include_audit,
                        encrypt,
                        sign_key.as_deref(),
                        &data_dir,
                        config.as_deref(),
                    ) {
                        Ok(()) => 0,
                        Err(e) => {
                            tracing::error!("error: {e}");
                            2
                        }
                    }
                }
                BackupAction::Restore {
                    input,
                    realm,
                    mode,
                    dry_run,
                    skip_verify,
                    allow_missing_signing_key,
                    replace_system_signing_key,
                    verify_key,
                    allow_unsigned,
                    data_dir,
                    config,
                } => {
                    match run_backup_restore(
                        &input,
                        realm.as_deref(),
                        &mode,
                        RestoreFlags {
                            dry_run,
                            skip_verify,
                            allow_missing_signing_key,
                            allow_unsigned,
                            replace_system_signing_key,
                        },
                        verify_key.as_deref(),
                        &data_dir,
                        config.as_deref(),
                    ) {
                        Ok(had_errors) => i32::from(had_errors),
                        Err(e) => {
                            tracing::error!("error: {e}");
                            2
                        }
                    }
                }
                BackupAction::Verify { input } => match run_backup_verify(&input) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("integrity failure: {e}");
                        3
                    }
                },
                BackupAction::Sign {
                    input,
                    key_file,
                    output,
                } => match run_backup_sign(&input, &key_file, output.as_deref()) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("error: {e}");
                        2
                    }
                },
                BackupAction::Keygen { output } => match run_backup_keygen(&output) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("error: {e}");
                        2
                    }
                },
                BackupAction::Inspect { input } => match run_backup_inspect(&input) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("error: {e}");
                        2
                    }
                },
            };
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Admin { action } => {
            init_cli_stderr_tracing();
            let code = match action {
                AdminAction::Token {
                    user,
                    ttl,
                    data_dir,
                    config,
                    sole_cluster_node,
                } => match run_admin_token(
                    &user,
                    &ttl,
                    data_dir.as_deref(),
                    config.as_deref(),
                    sole_cluster_node,
                ) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("error: {e}");
                        2
                    }
                },
            };
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Cluster {
            action: ClusterAction::Members { action },
        } => {
            let code = tokio::task::spawn_blocking(move || cluster_cli::run(action))
                .await
                .unwrap_or(2);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "hearth", &mut std::io::stdout());
        }
        Commands::Rbac { action } => {
            let _tracing_guard = init_cli_tracing();
            run_rbac_command(action);
        }
    }
}

fn run_realm_create() {
    let realm_id = uuid::Uuid::new_v4();
    let output = serde_json::json!({ "realm_id": realm_id.to_string() });
    println!("{output}");
}

fn run_app_create(
    server: &str,
    realm_id: &str,
    name: &str,
    redirect_uri: &str,
    token: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let url = format!("{server}/clients");
    let body = serde_json::json!({
        "client_name": name,
        "redirect_uris": [redirect_uri],
    });

    let response: serde_json::Value = ureq::post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("X-Realm-ID", realm_id)
        .header("Content-Type", "application/json")
        .send_json(&body)?
        .body_mut()
        .read_json()?;

    println!("{response}");
    Ok(())
}

fn init_cli_tracing() -> Option<hearth::telemetry::TracingGuard> {
    if tracing::dispatcher::has_been_set() {
        return None;
    }
    let observability = hearth::config::ObservabilityConfig {
        dev_mode: true,
        ..hearth::config::ObservabilityConfig::default()
    };
    Some(hearth::telemetry::init(&observability))
}

fn init_cli_stderr_tracing() {
    if tracing::dispatcher::has_been_set() {
        return;
    }
    let subscriber = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
}

fn report_startup_fatal(msg: &str) {
    if tracing::dispatcher::has_been_set() {
        tracing::error!("{msg}");
    } else {
        eprintln!("{msg}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_cli_tracing_installs_a_dispatcher_and_is_idempotent() {
        let first = init_cli_tracing();
        assert!(
            tracing::dispatcher::has_been_set(),
            "migrate/CLI output is discarded unless a subscriber is installed"
        );

        let second = init_cli_tracing();
        assert!(
            second.is_none(),
            "init_cli_tracing must no-op when a dispatcher is already set"
        );
        drop(first);
    }
}
