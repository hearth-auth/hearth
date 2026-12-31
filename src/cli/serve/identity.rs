use std::sync::Arc;

use tracing::{info, warn};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::cluster::AuditChainWriter;
use hearth::config::{Config, GlobalRateLimitYaml};
use hearth::identity::{
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, IdentityError, RateLimitConfig,
    StartUpWindow,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::StorageEngine;
use hearth::webhook::dispatcher::AuditEventReceiver;
use hearth::webhook::NotifyingAuditEngine;

use super::storage::NodeStorage;
use crate::cli::engines::oidc_config_from;
use crate::cli::engines::token_config_from;
use crate::cli::keys::resolve_previous_kek;
use crate::cli::keys::resolve_storage_kek;

pub(super) struct Engines<'a> {
    pub(super) identity: Arc<dyn IdentityEngine>,
    pub(super) rbac: Arc<dyn RbacEngine>,
    pub(super) audit: Arc<dyn AuditEngine>,
    pub(super) kek: Option<[u8; 32]>,
    pub(super) cleanup_enabled: bool,
    pub(super) cleanup_interval_secs: u64,
    pub(super) window: StartUpWindow<'a>,
}

pub(super) async fn load_identity<'a>(
    config: &Config,
    node: &NodeStorage,
    joined: &'a dyn Fn() -> bool,
    add_command: Option<&'a str>,
) -> Result<(Engines<'a>, AuditEventReceiver), Box<dyn std::error::Error>> {
    let mut window = match (config.cluster.as_ref(), add_command) {
        (Some(_), Some(add_command)) => StartUpWindow::join(add_command, joined),
        (Some(_), None) => StartUpWindow::cold_start(std::time::Duration::from_secs(120)),
        (None, _) => StartUpWindow::local(),
    };
    let identity_config = identity_config(config, node, &mut window).await?;

    let cleanup_enabled = identity_config.cleanup.enabled;
    let cleanup_interval_secs = identity_config.cleanup.interval_secs;
    let kek: Option<[u8; 32]> = identity_config
        .key_encryption_key
        .as_ref()
        .map(|k| *k.as_bytes());

    let raw_rbac_engine = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&node.storage) as Arc<dyn StorageEngine>,
        Arc::clone(&node.clock),
    ));
    let rbac_engine: Arc<dyn RbacEngine> = Arc::clone(&raw_rbac_engine) as Arc<dyn RbacEngine>;

    let (webhook_tx, webhook_rx) = hearth::webhook::dispatcher::audit_event_channel();
    let audit_chain = Arc::new(
        EmbeddedAuditEngine::new(
            Arc::clone(&node.storage) as Arc<dyn StorageEngine>,
            Arc::clone(&node.clock),
        )
        .with_kek(kek)
        .with_system_retention_days(config.security.system_realm_audit_retention_days)
        .with_known_realms_only(),
    );
    node.cluster
        .set_audit_chain_writer(&(Arc::clone(&audit_chain) as Arc<dyn AuditChainWriter>));
    let audit_engine: Arc<dyn AuditEngine> =
        Arc::new(NotifyingAuditEngine::new(audit_chain, webhook_tx));

    let mut identity_started = std::time::Instant::now();
    let raw_identity_engine = Arc::new(
        window
            .run(&node.storage, || {
                identity_started = std::time::Instant::now();
                EmbeddedIdentityEngine::with_rbac(
                    Arc::clone(&node.storage) as Arc<dyn StorageEngine>,
                    Arc::clone(&node.clock),
                    identity_config.clone(),
                    Arc::clone(&rbac_engine),
                    Arc::clone(&audit_engine),
                )
            })
            .await?,
    );
    let agents_enabled = identity_config.agents_enabled;
    drop(identity_config);
    info!(
        elapsed_ms = identity_started.elapsed().as_millis(),
        "identity engine loaded"
    );
    node.cluster.set_replicated_write_observer(
        &(Arc::clone(&raw_identity_engine) as Arc<dyn hearth::cluster::ReplicatedWriteObserver>),
    );

    if !agents_enabled {
        warn_about_switched_off_agents(raw_identity_engine.as_ref());
    }

    let engines = Engines {
        identity: raw_identity_engine,
        rbac: rbac_engine,
        audit: audit_engine,
        kek,
        cleanup_enabled,
        cleanup_interval_secs,
        window,
    };
    Ok((engines, webhook_rx))
}

fn warn_about_switched_off_agents(identity: &dyn IdentityEngine) {
    match count_agents(identity) {
        Ok(0) => {}
        Ok(agents) => warn!(
            agents,
            "agent_auth.capabilities.identity is off: no agent can sign in; \
             tokens already issued to agents run until they expire"
        ),
        Err(e) => warn!(error = %e, "could not count the agents that cannot sign in"),
    }
}

fn count_agents(identity: &dyn IdentityEngine) -> Result<usize, IdentityError> {
    let batch = hearth::core::MAX_PAGE_LIMIT;
    let mut offset = 0;
    let mut agents = 0;
    loop {
        let realms = identity.list_realms(&hearth::core::PageRequest::new(offset, batch))?;
        for realm in &realms.items {
            let mut cursor = None;
            loop {
                let page = identity.list_agents(
                    realm.id(),
                    &hearth::identity::ListAgentsQuery::default(),
                    cursor.as_deref(),
                    200,
                )?;
                agents += page.items.len();
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
        }
        offset += realms.items.len() as u64;
        if realms.items.is_empty() || offset >= realms.total {
            return Ok(agents);
        }
    }
}

async fn identity_config(
    config: &Config,
    node: &NodeStorage,
    window: &mut StartUpWindow<'_>,
) -> Result<IdentityConfig, Box<dyn std::error::Error>> {
    let oidc_config = oidc_config_from(config);
    let token_config = token_config_from(config);
    let rate_limit_config = rate_limit_config(config.security.rate_limiting.as_ref());

    let reserved_slugs: Vec<String> = config
        .security
        .reserved_slugs
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let slug_cooldown_secs = u64::from(config.security.slug_cooldown_days) * 86_400;

    let storage_kek: Option<hearth::identity::key_encryption::StorageKek> =
        resolve_storage_kek(config.security.key_encryption_key.as_deref())?;
    node.cluster.set_signing_key_probe(Arc::new(
        hearth::identity::signing_key_probe::GlobalSigningKeyProbe::new(storage_kek.clone()),
    ));

    let previous_kek = resolve_previous_kek(storage_kek.as_ref())?;
    if previous_kek.is_some() && config.cluster.is_some() {
        return Err(format!(
            "{} is set, but a KEK rotation is supported on a single node only",
            hearth::identity::kek_rotation::PREVIOUS_KEK_ENV
        )
        .into());
    }
    if let Some(kek) = storage_kek.as_ref() {
        let mut check_started = std::time::Instant::now();
        window
            .run(&node.storage, || {
                check_started = std::time::Instant::now();
                hearth::identity::kek_rotation::rotate_key_encryption_key(
                    &node.storage,
                    kek,
                    previous_kek.as_ref(),
                )
            })
            .await?;
        info!(
            elapsed_ms = check_started.elapsed().as_millis(),
            "stored keys checked against HEARTH_KEK"
        );
    }

    let pepper = config.security.resolve_pepper()?;
    if let Some(pepper) = pepper.as_ref() {
        info!(
            active_version = pepper.active_version,
            rotating = pepper.previous_version.is_some(),
            "argon2 pepper enabled from security.password.pepper"
        );
    }

    install_admission_gates(config);
    install_login_provider_policy(config)?;

    let base_credential = config.base_credential_config(pepper);
    info!(
        memory_cost_kib = base_credential.memory_cost_kib,
        time_cost = base_credential.time_cost,
        "argon2id base parameters resolved from auth.password_*"
    );
    let identity_config = IdentityConfig {
        credential: base_credential,
        oidc: oidc_config,
        token: token_config,
        rate_limit: rate_limit_config,
        reserved_slugs,
        slug_cooldown_secs,
        max_act_chain_depth: config.security.max_act_chain_depth,
        agents_enabled: config
            .agent_auth
            .capabilities
            .switches(config.dev_mode)
            .identity,
        agent_requests_per_minute: config.agent_auth.requests_per_minute,
        key_encryption_key: storage_kek,
        cluster_node_id: config.cluster.as_ref().map(|cluster| cluster.node_id),
        ..IdentityConfig::default()
    };

    let cred = &identity_config.credential;
    if cred.meets_owasp_floor() {
        info!(
            argon2_memory_kib = cred.memory_cost_kib,
            argon2_time_cost = cred.time_cost,
            argon2_parallelism = cred.parallelism,
            "Argon2id password hashing parameters"
        );
    } else {
        warn!(
            argon2_memory_kib = cred.memory_cost_kib,
            argon2_time_cost = cred.time_cost,
            owasp_min_memory_kib_t2 = hearth::identity::OWASP_ARGON2_MIN_MEMORY_KIB_T2,
            owasp_min_memory_kib_t1 = hearth::identity::OWASP_ARGON2_MIN_MEMORY_KIB_T1,
            "Argon2id parameters are below the OWASP Password Storage Cheat Sheet floor; \
             a stolen credential store is materially cheaper to crack offline"
        );
    }

    size_password_memory(&identity_config.credential);
    Ok(identity_config)
}

fn install_login_provider_policy(config: &Config) -> Result<(), hearth::config::ConfigError> {
    let named = &config.security.login_providers;
    named.policy()?.install();
    if !named.allowed_networks.is_empty() || named.ca_file.is_some() {
        info!(
            allowed_networks = ?named.allowed_networks,
            ca_file = ?named.ca_file,
            "calls to login providers may reach the networks named under security.login_providers"
        );
    }
    Ok(())
}

fn install_admission_gates(config: &Config) {
    let kdf_gate_cfg = config.security.resolve_kdf_gate();
    hearth::identity::init_gate(kdf_gate_cfg);
    info!(
        max_in_flight = kdf_gate_cfg.max_in_flight,
        max_queue_wait_ms =
            u64::try_from(kdf_gate_cfg.max_queue_wait.as_millis()).unwrap_or(u64::MAX),
        trusted_max_queue_wait_ms =
            u64::try_from(kdf_gate_cfg.trusted_max_queue_wait.as_millis()).unwrap_or(u64::MAX),
        nice = kdf_gate_cfg.nice,
        "kdf admission gate installed from security.password.kdf"
    );
    if kdf_gate_cfg.nice > 0 && !cfg!(target_os = "linux") {
        warn!("security.password.kdf.nice has no effect on this platform");
    }

    let user_create_gate_cfg = config.operational.user_create.resolve();
    hearth::identity::init_user_create_gate(user_create_gate_cfg);
    info!(
        max_in_flight = user_create_gate_cfg.max_in_flight,
        max_queue_wait_ms = config.operational.user_create.max_queue_wait_ms,
        "user-create admission gate installed from operational.user_create"
    );

    let kdf_admin_gate_cfg = config.security.resolve_admin_kdf_gate();
    hearth::identity::init_admin_gate(kdf_admin_gate_cfg);
    info!(
        admin_max_in_flight = kdf_admin_gate_cfg.max_in_flight,
        "kdf admin-reserved admission gate installed from security.password.kdf"
    );
}

fn size_password_memory(credential: &hearth::identity::CredentialConfig) {
    let places = hearth::identity::gate().permits() + hearth::identity::admin_gate().permits();
    match hearth::identity::configure_argon2_memory_pool(credential, places) {
        Ok(size) => info!(
            buffers = size.buffers,
            buffer_kib = size.buffer_bytes / 1024,
            max_mib = size.buffers * size.buffer_bytes / (1024 * 1024),
            "argon2id memory pool sized from the kdf gates"
        ),
        Err(e) => warn!(
            error = %e,
            "argon2id memory pool keeps its default size"
        ),
    }
}

fn rate_limit_config(rate_limiting: Option<&GlobalRateLimitYaml>) -> RateLimitConfig {
    let defaults = RateLimitConfig::default();
    let rl = rate_limiting;
    RateLimitConfig {
        max_failed_attempts: rl
            .and_then(|r| r.login_per_account.as_ref())
            .and_then(|a| a.max_failures)
            .unwrap_or(defaults.max_failed_attempts),
        lockout_duration_micros: rl
            .and_then(|r| r.login_per_account.as_ref())
            .and_then(|a| a.lockout_seconds)
            .map_or(defaults.lockout_duration_micros, |s| {
                i64::try_from(s)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000_000)
            }),
        ip_max_attempts: rl
            .and_then(|r| r.login_per_ip.as_ref())
            .and_then(|i| i.max_attempts)
            .unwrap_or(defaults.ip_max_attempts),
        ip_window_micros: rl
            .and_then(|r| r.login_per_ip.as_ref())
            .and_then(|i| i.window_seconds)
            .map_or(defaults.ip_window_micros, |s| {
                i64::try_from(s)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000_000)
            }),
        registrations_per_hour: rl
            .and_then(|r| r.registration_per_hour)
            .unwrap_or(defaults.registrations_per_hour),
    }
}

#[cfg(test)]
mod tests {
    use hearth::config::{AccountRateLimitYaml, GlobalRateLimitYaml, IpRateLimitYaml};
    use hearth::identity::RateLimitConfig;

    use super::*;

    #[test]
    fn an_unset_rate_limiting_section_keeps_the_identity_defaults() {
        let defaults = RateLimitConfig::default();
        for section in [None, Some(&GlobalRateLimitYaml::default())] {
            let config = rate_limit_config(section);
            assert_eq!(config.max_failed_attempts, defaults.max_failed_attempts);
            assert_eq!(
                config.lockout_duration_micros,
                defaults.lockout_duration_micros
            );
            assert_eq!(config.ip_max_attempts, defaults.ip_max_attempts);
            assert_eq!(config.ip_window_micros, defaults.ip_window_micros);
            assert_eq!(config.registrations_per_hour, 10);
        }
    }

    #[test]
    fn the_login_limits_come_from_hearth_yaml_in_microseconds() {
        let section = GlobalRateLimitYaml {
            login_per_account: Some(AccountRateLimitYaml {
                max_failures: Some(3),
                lockout_seconds: Some(90),
            }),
            login_per_ip: Some(IpRateLimitYaml {
                max_attempts: Some(40),
                window_seconds: Some(15),
            }),
            registration_per_hour: Some(25),
            ..GlobalRateLimitYaml::default()
        };
        let config = rate_limit_config(Some(&section));
        assert_eq!(config.max_failed_attempts, 3);
        assert_eq!(config.lockout_duration_micros, 90_000_000);
        assert_eq!(config.ip_max_attempts, 40);
        assert_eq!(config.ip_window_micros, 15_000_000);
        assert_eq!(config.registrations_per_hour, 25);
    }

    #[test]
    fn a_login_limit_too_long_for_microseconds_saturates() {
        let section = GlobalRateLimitYaml {
            login_per_account: Some(AccountRateLimitYaml {
                max_failures: None,
                lockout_seconds: Some(u64::MAX),
            }),
            login_per_ip: Some(IpRateLimitYaml {
                max_attempts: None,
                window_seconds: Some(10_000_000_000_000),
            }),
            ..GlobalRateLimitYaml::default()
        };
        let config = rate_limit_config(Some(&section));
        assert_eq!(config.lockout_duration_micros, i64::MAX);
        assert_eq!(config.ip_window_micros, i64::MAX);
    }
}
