use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tracing::{error, info, warn};

use hearth::backup::BackupTokens;
use hearth::config::reconcile::{
    failed_parts, reconcile_realms, AppReconcileAction, Applied, ConfigStatus, ReloadAnswer,
};
use hearth::config::{Config, RestartSettings, ValidationIssue};
use hearth::identity::IdentityEngine;
use hearth::rbac::RbacEngine;

use crate::cli::serve::{not_applied, ClusterFile};

#[cfg(unix)]
const RELOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
#[cfg(unix)]
const RELOAD_POLL: std::time::Duration = std::time::Duration::from_millis(50);

pub(crate) fn effective_config_path(config_path: Option<&std::path::Path>) -> Option<PathBuf> {
    if let Some(path) = config_path {
        return Some(path.to_path_buf());
    }
    let default_path = std::path::Path::new("hearth.yaml");
    default_path.exists().then(|| default_path.to_path_buf())
}

pub(crate) fn load_config(
    dev: bool,
    config_path: Option<&std::path::Path>,
) -> Result<Config, Box<dyn std::error::Error>> {
    let mut config = if let Some(path) = config_path {
        if dev {
            Config::from_file_as_dev(path)?
        } else {
            Config::from_file(path)?
        }
    } else {
        let default_path = std::path::Path::new("hearth.yaml");
        if default_path.exists() {
            if dev {
                Config::from_file_as_dev(default_path)?
            } else {
                Config::from_file(default_path)?
            }
        } else if dev {
            return Ok(Config::dev());
        } else {
            let config = Config::default();
            config.validate()?;
            config
        }
    };

    if dev && config.observability.log_level.as_str() == "info" {
        config.observability.log_level = "debug".to_string();
    }

    Ok(config)
}

pub(crate) fn is_cluster_node(config: &Config) -> bool {
    let data_dir = std::path::Path::new(&config.storage.data_dir);
    config.cluster.is_some() || data_dir.join("raft.db").exists()
}

pub(crate) struct Reloader {
    pub(crate) engine: Arc<dyn IdentityEngine>,
    pub(crate) rbac: Arc<dyn RbacEngine>,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) dev: bool,
    pub(crate) running: RestartSettings,
    pub(crate) cluster: Option<ClusterFile>,
    pub(crate) status: Arc<ConfigStatus>,
    pub(crate) backup_tokens: Arc<BackupTokens>,
    pub(crate) answer_file: PathBuf,
}

impl Reloader {
    pub(crate) fn run(&self) {
        let started_us = ReloadAnswer::now_us();
        let result = self.reload();
        match &result {
            Ok(message) => info!("{message}"),
            Err(message) => error!("{message}"),
        }
        let answer = ReloadAnswer {
            started_us,
            applied: result.is_ok(),
            message: result.unwrap_or_else(|e| e),
        };
        if let Err(e) = answer.write(&self.answer_file) {
            warn!(error = %e, "`hearth config reload` gets no answer");
        }
        self.status.answer(answer);
    }

    fn reload(&self) -> Result<String, String> {
        let config = self.checked()?;
        let mut result = if let Some(file) = &self.cluster {
            file.reload(|| self.apply())
        } else {
            let applied = self.apply_config(&config);
            self.status
                .set(applied.as_ref().err().map_or(&[], Vec::as_slice));
            applied
                .map(|()| "hearth.yaml is applied".to_string())
                .map_err(|parts| not_applied(&parts))
        };
        let settings = self.config_path.as_deref().map_or_else(Vec::new, |path| {
            RestartSettings::read(path).changed_since(&self.running)
        });
        if !settings.is_empty() {
            let (Ok(message) | Err(message)) = &mut result;
            let _ = write!(
                message,
                ". These changed settings of hearth.yaml are NOT in force; restart Hearth to \
                 apply them: {}",
                settings.join(", ")
            );
        }
        result
    }

    pub(crate) fn follow_cluster(&self) {
        if let Some(file) = &self.cluster {
            file.follow(|| self.apply(), || self.adopt());
        }
    }

    fn apply(&self) -> Applied {
        self.apply_config(&self.checked().map_err(|e| vec![e])?)
    }

    fn checked(&self) -> Result<Config, String> {
        let config = load_config(self.dev, self.config_path.as_deref())
            .map_err(|e| format!("hearth.yaml was not loaded; the earlier settings stay: {e}"))?;
        self.backup_tokens
            .replace(config.security.backup.token_hashes());
        Ok(config)
    }

    fn adopt(&self) -> bool {
        self.checked().inspect_err(|e| error!("{e}")).is_ok()
    }

    fn apply_config(&self, config: &Config) -> Applied {
        let report = reconcile_realms(self.engine.as_ref(), self.rbac.as_ref(), config)
            .map_err(failed_parts)?;
        let apps = |wanted: fn(&AppReconcileAction) -> bool| {
            let apps = report.applications.iter();
            apps.filter(|app| wanted(&app.action)).count()
        };
        info!(
            realms_created = report.created.len(),
            realms_updated = report.updated.len(),
            realms_archived = report.archived.len(),
            realms_unarchived = report.unarchived.len(),
            realms_still_suspended = report.still_suspended.len(),
            apps_created = apps(|a| *a == AppReconcileAction::Created),
            apps_updated = apps(|a| *a == AppReconcileAction::Updated),
            apps_archived = apps(|a| *a == AppReconcileAction::Archived),
            apps_refused = apps(|a| matches!(a, AppReconcileAction::Refused { .. })),
            "configuration reconciliation complete"
        );
        crate::cli::serve::reconcile::warn_about_unmet_mfa(self.engine.as_ref());
        for warning in hearth::config::provider_warnings(config) {
            tracing::warn!("{warning}");
        }
        if report.left_out.is_empty() {
            Ok(())
        } else {
            Err(report.left_out)
        }
    }
}

#[cfg(unix)]
pub(crate) fn run_config_reload(
    file: &std::path::Path,
    dev: bool,
    pid_file: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = match config_validation_report(file, dev) {
        Ok(config) => config,
        Err(report) => {
            let _ = write!(std::io::stderr(), "{report}");
            return Err(format!(
                "{} did not pass the check, so no signal was sent",
                file.display()
            )
            .into());
        }
    };
    let pid_path = match pid_file {
        Some(path) => path.to_path_buf(),
        None => crate::cli::serve::server_data_dir(&config).join("hearth.pid"),
    };
    let pid_str = std::fs::read_to_string(&pid_path).map_err(|e| {
        format!(
            "cannot read the PID file '{}': {e}. Name the server's configuration with \
             --config, or its PID file with --pid-file",
            pid_path.display()
        )
    })?;
    let pid = pid_str
        .trim()
        .parse()
        .ok()
        .filter(|pid| *pid > 0)
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| format!("'{}' holds no process number", pid_path.display()))?;
    if !server_holds_data_dir(&pid_path)? {
        return Err(format!(
            "no server is running: '{}' is left over from one that did not stop cleanly",
            pid_path.display()
        )
        .into());
    }
    let asked_us = ReloadAnswer::now_us();
    rustix::process::kill_process(pid, rustix::process::Signal::HUP)
        .map_err(|e| format!("could not send SIGHUP to process {pid}: {e}"))?;
    writeln!(
        std::io::stdout().lock(),
        "Asked Hearth (process {pid}) to reload."
    )?;
    let answer = reload_answer(&pid_path, asked_us)?;
    if !answer.applied {
        return Err(answer.message.into());
    }
    writeln!(std::io::stdout().lock(), "{}", answer.message)?;
    Ok(())
}

#[cfg(unix)]
fn reload_answer(pid_path: &std::path::Path, asked_us: i64) -> Result<ReloadAnswer, String> {
    let path = pid_path.with_file_name(ReloadAnswer::FILE);
    let deadline = std::time::Instant::now() + RELOAD_WAIT;
    while std::time::Instant::now() < deadline {
        let answer = ReloadAnswer::read(&path);
        if let Some(answer) = answer.filter(|a| a.started_us >= asked_us) {
            return Ok(answer);
        }
        if !server_holds_data_dir(pid_path)? {
            return Err("the server stopped before it answered: its log says why".to_string());
        }
        std::thread::sleep(RELOAD_POLL);
    }
    Err(format!(
        "no answer from the server within {} seconds: its log says whether hearth.yaml was applied",
        RELOAD_WAIT.as_secs()
    ))
}

#[cfg(not(unix))]
pub(crate) fn run_config_reload(
    _file: &std::path::Path,
    _dev: bool,
    _pid_file: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    Err("`hearth config reload` works on Unix only. Restart the server instead".into())
}

#[cfg(unix)]
fn server_holds_data_dir(pid_path: &std::path::Path) -> Result<bool, String> {
    let lock = std::fs::File::open(pid_path.with_file_name("LOCK")).map_err(|e| {
        format!(
            "no `LOCK` of a running server beside '{}' ({e}), so no signal was sent. Name the \
             `hearth.pid` in the server's data directory",
            pid_path.display()
        )
    })?;
    Ok(fs2::FileExt::try_lock_exclusive(&lock).is_err())
}

pub(crate) fn config_validation_report(
    file: &std::path::Path,
    force_dev: bool,
) -> Result<Config, String> {
    if !force_dev {
        match std::fs::read_to_string(file) {
            Ok(raw) if hearth::config::validate::yaml_declares_dev_mode(&raw) => {
                return Err(
                    "✗ Configuration invalid — 1 error(s):\n\n  dev_mode: cannot be set in a \
                     config file; use `hearth serve --dev` instead\n"
                        .to_string(),
                );
            }
            _ => {}
        }
    }
    let mut config = match Config::from_file_unchecked(file) {
        Ok(c) => c,
        Err(e) => return Err(format!("✗ Configuration invalid\n\n  parse error: {e}\n")),
    };
    if force_dev {
        config.dev_mode = true;
    }

    let mut issues = config.validate_all();

    config_validate_tls_files(&config, &mut issues);
    if let Some(dir) = config.email.templates_dir.as_ref() {
        if let Err(e) = hearth::identity::email::load_custom_templates(std::path::Path::new(dir)) {
            issues.push(ValidationIssue {
                field: "email.templates_dir".to_string(),
                reason: e.to_string(),
            });
        }
    }

    if issues.is_empty() {
        return Ok(config);
    }

    let mut report = format!("✗ Configuration invalid — {} error(s):\n\n", issues.len());
    for issue in &issues {
        let _ = writeln!(report, "  {}: {}", issue.field, issue.reason);
        if let Some(hint) = config_validate_hint(&issue.field, &issue.reason) {
            let _ = writeln!(report, "    → {hint}");
        }
    }
    Err(report)
}

pub(crate) fn run_config_validate(
    file: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    match config_validation_report(file, false) {
        Ok(config) => {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "✓ Configuration valid")?;
            writeln!(stdout)?;
            config_validate_print_summary(&mut stdout, &config)?;
            Ok(())
        }
        Err(report) => {
            let _ = write!(std::io::stderr(), "{report}");
            Err("configuration validation failed".into())
        }
    }
}

fn config_validate_host_key_warning(config: &Config) -> Option<String> {
    if config.dev_mode || config.storage.data_dir.is_empty() {
        return None;
    }
    if std::env::var_os("HEARTH_MASTER_KEY").is_some() {
        return None;
    }
    let host_key = std::path::Path::new(&config.storage.data_dir).join("hearth.host_key");
    let ignored_file = if host_key.exists() {
        format!(
            " '{}' exists but is ignored: production never reads a host key file.",
            host_key.display()
        )
    } else {
        String::new()
    };
    Some(format!(
        "HEARTH_MASTER_KEY is unset. Production takes the storage host key only from \
         HEARTH_MASTER_KEY, so `hearth serve` will fail to start on a host in this state \
         even though this configuration is valid. Set HEARTH_MASTER_KEY before starting, or \
         run this check where it is set.{ignored_file}"
    ))
}

fn config_validate_cluster_master_key_warning(config: &Config) -> Option<String> {
    let cluster = config.cluster.as_ref()?;
    if cluster.peers.is_empty() {
        return None;
    }
    let node_count = cluster.peers.len() + 1;
    if std::env::var_os("HEARTH_MASTER_KEY").is_some() {
        return Some(format!(
            "HEARTH_MASTER_KEY is set, and this is a {node_count}-node cluster configuration. \
             The master key and the KEK wrap data that REPLICATES, so the value must be \
             byte-identical on every node — this check can only see the local one."
        ));
    }
    Some(format!(
        "HEARTH_MASTER_KEY is unset and this is a {node_count}-node cluster configuration. \
         Every node needs it, and needs the same one: the master key and the KEK wrap data \
         that replicates, so a node with a different key cannot decrypt rows its peers \
         wrote. Set one value for HEARTH_MASTER_KEY and export the SAME value on every \
         node before starting any of them."
    ))
}

fn config_validate_tls_files(config: &Config, issues: &mut Vec<ValidationIssue>) {
    let mut missing = |field: &str, path: &Path| {
        if !path.exists() {
            issues.push(ValidationIssue {
                field: field.to_string(),
                reason: format!("file not found at path '{}'", path.display()),
            });
        }
    };
    if let Some(cluster) = &config.cluster {
        for (field, path) in cluster.tls_files() {
            missing(field, path);
        }
    }
    let server = &config.server;
    let mut all_found = true;
    for (field, path) in [
        ("server.tls_cert_path", &server.tls_cert_path),
        ("server.tls_key_path", &server.tls_key_path),
        ("server.tls_client_ca_path", &server.tls_client_ca_path),
    ] {
        if let Some(path) = path {
            missing(field, path);
            all_found &= path.exists();
        }
    }
    let (Some(cert), Some(key)) = (&server.tls_cert_path, &server.tls_key_path) else {
        return;
    };
    if all_found {
        if let Err(e) = crate::cli::tls::build_tls_acceptor(config, cert, key) {
            issues.push(ValidationIssue {
                field: "server.tls_cert_path".to_string(),
                reason: format!("{e} ('{}' and '{}')", cert.display(), key.display()),
            });
        }
    }
}

fn config_validate_print_summary(
    out: &mut impl std::io::Write,
    config: &Config,
) -> std::io::Result<()> {
    let issuer = config
        .oidc
        .issuer
        .as_deref()
        .or(config.token.issuer.as_deref())
        .unwrap_or("not configured (defaults to https://hearth.local)");

    let tls_mode = match (&config.server.tls_cert_path, &config.server.tls_key_path) {
        (Some(cert), Some(_)) => format!("enabled (cert: {})", cert.display()),
        _ => "disabled (plain HTTP)".to_string(),
    };

    let email_transport = format!("{:?}", config.email.transport).to_ascii_lowercase();

    writeln!(out, "  issuer:           {issuer}")?;
    writeln!(out, "  storage:          {}", config.storage.data_dir)?;
    writeln!(out, "  email transport:  {email_transport}")?;
    writeln!(out, "  TLS:              {tls_mode}")?;

    if let Some(warning) = config_validate_host_key_warning(config) {
        writeln!(out)?;
        writeln!(out, "  ! storage host key: {warning}")?;
    }

    if let Some(warning) = config_validate_cluster_master_key_warning(config) {
        writeln!(out)?;
        writeln!(out, "  ! cluster master key: {warning}")?;
    }

    if let Some(warning) = config
        .cluster
        .as_ref()
        .and_then(hearth::config::cluster_join_existing_warning)
    {
        writeln!(out)?;
        writeln!(out, "  ! cluster.join_existing: {warning}")?;
    }

    for warning in hearth::config::registration_warnings(config) {
        writeln!(out)?;
        writeln!(out, "  ! registration: {warning}")?;
    }
    for warning in hearth::config::provider_warnings(config) {
        writeln!(out)?;
        writeln!(out, "  ! {warning}")?;
    }
    Ok(())
}

fn config_validate_hint(field: &str, reason: &str) -> Option<String> {
    if field == "storage.data_dir" && reason.contains("empty") {
        return Some(
            "set storage.data_dir to a writable directory, e.g. storage:\n      data_dir: ./data"
                .to_string(),
        );
    }
    if field == "email.smtp" && reason.contains("required") {
        return Some(
            "add an email.smtp block with at least host and port, e.g.:\n      smtp:\n        host: smtp.example.com\n        port: 587"
                .to_string(),
        );
    }
    if field == "email.from" {
        return Some(
            "set email.from to a valid RFC 5322 address, e.g. \"Hearth <noreply@example.com>\""
                .to_string(),
        );
    }
    if (field.contains("tls_cert_path") || field.contains("tls_key_path"))
        && reason.contains("required")
    {
        return Some(
            "both server.tls_cert_path and server.tls_key_path must be set together".to_string(),
        );
    }
    if field.starts_with("realms.") && reason.contains("reserved") {
        return Some(
            "give the realm another name. For a realm that exists: if the name is in \
             security.reserved_slugs, set that list without it; else declare a realm with \
             another name and move the users with `hearth realm move-users`"
                .to_string(),
        );
    }
    if reason.contains("file not found") {
        return Some(
            "check that the path exists and is readable by the Hearth process".to_string(),
        );
    }
    if field == "oidc.issuer" {
        return Some(
            "set oidc.issuer to the public URL of this server, e.g. https://auth.example.com"
                .to_string(),
        );
    }
    None
}

pub(crate) fn run_config_example(
    output: Option<&PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    const EXAMPLE_YAML: &str = include_str!("../../hearth.example.yaml");

    if let Some(path) = output {
        std::fs::File::create_new(path)
            .and_then(|mut file| file.write_all(EXAMPLE_YAML.as_bytes()))
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        writeln!(
            std::io::stdout().lock(),
            "wrote example configuration to {}",
            path.display()
        )?;
    } else {
        write!(std::io::stdout().lock(), "{EXAMPLE_YAML}")?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use hearth::config::Config;

    #[test]
    fn config_reload_checks_the_file_before_it_looks_for_the_server() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("hearth.yaml");
        let no_pid = dir.path().join("hearth.pid");
        for (yaml, dev, expected) in [
            ("realms: { 'two words': {} }\n", true, "no signal was sent"),
            ("server: { prot: 1 }\n", true, "no signal was sent"),
            ("dev_mode: true\n", false, "no signal was sent"),
            ("server: { port: 9000 }\n", true, "cannot read the PID file"),
        ] {
            std::fs::write(&file, yaml).expect("write");
            let error = run_config_reload(&file, dev, Some(&no_pid))
                .expect_err("there is no server")
                .to_string();
            assert!(error.contains(expected), "{yaml}: {error}");
        }
    }

    #[test]
    fn config_validate_reports_a_missing_storage_host_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::remove_var("HEARTH_MASTER_KEY");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.storage.data_dir = dir.path().display().to_string();

        let warning = config_validate_host_key_warning(&config)
            .expect("a config serve will refuse must be reported");
        assert!(
            warning.contains("HEARTH_MASTER_KEY"),
            "the report must name the variable that fixes it; got: {warning}"
        );
    }

    #[test]
    fn config_validate_accepts_a_master_key_in_the_environment() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::set_var("HEARTH_MASTER_KEY", "cd".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.storage.data_dir = dir.path().display().to_string();

        let warning = config_validate_host_key_warning(&config);
        std::env::remove_var("HEARTH_MASTER_KEY");

        assert!(
            warning.is_none(),
            "HEARTH_MASTER_KEY must satisfy it: {warning:?}"
        );
    }

    #[test]
    fn config_validate_reports_a_missing_master_key_even_with_a_host_key_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::remove_var("HEARTH_MASTER_KEY");
        std::fs::write(dir.path().join("hearth.host_key"), [0u8; 72]).expect("write host key");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.storage.data_dir = dir.path().display().to_string();

        let warning = config_validate_host_key_warning(&config)
            .expect("a host key file must not satisfy the production check");

        assert!(
            warning.contains("HEARTH_MASTER_KEY") && warning.contains("ignored"),
            "the report must name the variable and say the file is ignored; got: {warning}"
        );
    }

    pub(crate) fn cluster_config_with_peers(n_peers: usize) -> hearth::config::ClusterConfig {
        hearth::config::ClusterConfig {
            node_id: 1,
            peer_address: "10.0.0.1:8421".to_string(),
            peers: (0..n_peers)
                .map(|i| hearth::config::PeerConfig {
                    id: (i + 2) as u64,
                    address: format!("10.0.0.{}:8421", i + 2),
                })
                .collect(),
            tls_cert_path: std::path::PathBuf::from("/etc/hearth/node.crt"),
            tls_key_path: std::path::PathBuf::from("/etc/hearth/node.key"),
            tls_ca_cert_path: std::path::PathBuf::from("/etc/hearth/ca.crt"),
            read_lag_threshold_ms: None,
            write_timeout_ms: None,
            experimental_opt_in: true,
            join_existing: false,
        }
    }

    #[test]
    fn config_validate_reports_a_missing_cluster_master_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::remove_var("HEARTH_MASTER_KEY");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.storage.data_dir = dir.path().display().to_string();
        config.cluster = Some(cluster_config_with_peers(2));

        let warning = config_validate_cluster_master_key_warning(&config)
            .expect("a multi-node config without a shared master key must be reported");
        assert!(
            warning.contains("HEARTH_MASTER_KEY") && warning.contains("SAME value on every"),
            "the report must name the variable and the identical-across-nodes rule; got: \
             {warning}"
        );
    }

    #[test]
    fn config_validate_still_notes_the_identical_key_rule_when_it_is_set() {
        std::env::set_var("HEARTH_MASTER_KEY", "ab".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.cluster = Some(cluster_config_with_peers(2));

        let warning = config_validate_cluster_master_key_warning(&config);
        std::env::remove_var("HEARTH_MASTER_KEY");

        let warning = warning.expect("a multi-node config must still carry the shared-key note");
        assert!(
            warning.contains("byte-identical on every node"),
            "got: {warning}"
        );
    }

    #[test]
    fn config_validate_does_not_mention_a_cluster_master_key_without_peers() {
        std::env::remove_var("HEARTH_MASTER_KEY");
        let mut config = Config::dev();
        config.dev_mode = false;

        assert!(
            config_validate_cluster_master_key_warning(&config).is_none(),
            "a config with no cluster section must not be told about cluster keys"
        );

        config.cluster = Some(cluster_config_with_peers(0));
        assert!(
            config_validate_cluster_master_key_warning(&config).is_none(),
            "a cluster section with no peers replicates to nobody"
        );
    }

    #[test]
    fn config_validate_names_each_peer_tls_file_that_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let present = dir.path().join("node.crt");
        std::fs::write(&present, "certificate").expect("write the certificate");
        let mut cluster = cluster_config_with_peers(2);
        cluster.tls_cert_path = present;
        let mut config = Config::dev();
        config.cluster = Some(cluster);

        let mut issues = Vec::new();
        config_validate_tls_files(&config, &mut issues);

        let found: Vec<(&str, &str)> = issues
            .iter()
            .map(|i| (i.field.as_str(), i.reason.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                (
                    "cluster.tls_key_path",
                    "file not found at path '/etc/hearth/node.key'"
                ),
                (
                    "cluster.tls_ca_cert_path",
                    "file not found at path '/etc/hearth/ca.crt'"
                ),
            ]
        );
    }

    #[test]
    fn config_validate_does_not_demand_a_host_key_in_dev_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::remove_var("HEARTH_MASTER_KEY");
        let mut config = Config::dev();
        config.storage.data_dir = dir.path().display().to_string();

        let warning = config_validate_host_key_warning(&config);

        assert!(
            warning.is_none(),
            "dev mode generates its own host key: {warning:?}"
        );
    }
}
