use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::config::{Config, StorageSection};
use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, OidcConfig, TokenConfig,
};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

pub(crate) fn cli_storage_config(data_dir: &std::path::Path) -> StorageConfig {
    let defaults = StorageSection::default();
    let hot_tier_capacity = defaults.hot_tier_capacity.unwrap_or_else(|| {
        hearth::storage::auto_size::auto_size_hot_tier_capacity(defaults.hot_tier_max_memory)
    });
    let mut config = StorageConfig::production(
        data_dir.to_path_buf(),
        defaults.wal_max_size_bytes,
        defaults.memtable_flush_bytes,
        hot_tier_capacity,
    );
    config.block_cache_bytes = defaults.block_cache_bytes;
    config.set_hot_tier_per_realm_metrics(defaults.hot_tier_per_realm_metrics);
    config
}

pub(crate) fn refuse_cluster_node_store(
    data_dir: &std::path::Path,
    command: &str,
    dry_run: bool,
) -> Result<(), String> {
    if dry_run || !data_dir.join("raft.db").exists() {
        return Ok(());
    }
    Err(format!(
        "'{}' is a cluster node's data directory (it holds raft.db). `{command}` writes straight \
         into the store, outside Raft: the change would exist on this node only and nothing \
         would report the difference. Nothing was written. Change a running cluster through its \
         HTTP API, or run the command on one new data directory and copy that directory to every \
         node before the cluster first starts",
        data_dir.display()
    ))
}

pub(crate) fn oidc_config_from(config: &Config) -> OidcConfig {
    let mut oc = OidcConfig::default();
    if let Some(issuer) = &config.oidc.issuer {
        oc.issuer.clone_from(issuer);
    } else if config.dev_mode {
        oc.issuer = format!("http://127.0.0.1:{}", config.server.port);
    }
    if let Some(ttl) = &config.oidc.authorization_code_ttl {
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            oc.authorization_code_ttl_secs = micros / 1_000_000;
        }
    }
    oc
}

pub(crate) fn token_config_from(config: &Config) -> TokenConfig {
    let mut tc = TokenConfig::default();
    if let Some(issuer) = &config.token.issuer {
        tc.issuer.clone_from(issuer);
    } else if let Some(issuer) = &config.oidc.issuer {
        tc.issuer.clone_from(issuer);
    }
    if let Some(audience) = &config.token.audience {
        tc.audience.clone_from(audience);
    }
    if let Some(ttl) = &config.token.access_token_ttl {
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            tc.access_token_ttl_secs = micros / 1_000_000;
        }
    }
    if let Some(ttl) = &config.token.refresh_token_ttl {
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            tc.refresh_token_ttl_secs = micros / 1_000_000;
        }
    }
    if let Some(ttl) = &config.token.signing_key_rotation_grace_period {
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            tc.signing_key_rotation_grace_period_secs =
                u64::try_from(micros).unwrap_or(0) / 1_000_000;
        }
    }
    if let Some(max) = config.token.claims_cache_max {
        tc.claims_cache_max = max.max(1);
    }
    tc
}

type AdminEngines = (
    Arc<dyn hearth::identity::IdentityEngine>,
    Arc<dyn hearth::rbac::RbacEngine>,
);

pub(crate) type AllEngines = (
    Arc<dyn hearth::identity::IdentityEngine>,
    Arc<dyn hearth::audit::AuditEngine>,
    Arc<dyn hearth::rbac::RbacEngine>,
);

pub(crate) fn cli_webhook_engine(
    storage: &Arc<EmbeddedStorageEngine>,
) -> Arc<dyn hearth::webhook::WebhookEngine> {
    Arc::new(hearth::webhook::EmbeddedWebhookEngine::new(
        Arc::clone(storage) as Arc<dyn StorageEngine>,
        Arc::new(SystemClock) as Arc<dyn Clock>,
    ))
}

pub(crate) fn build_all_engines(
    storage: &Arc<dyn StorageEngine>,
    key_encryption_key: Option<hearth::identity::key_encryption::StorageKek>,
) -> Result<AllEngines, Box<dyn std::error::Error>> {
    build_all_engines_with(
        storage,
        IdentityConfig {
            key_encryption_key,
            ..IdentityConfig::default()
        },
    )
}

pub(crate) fn build_all_engines_with(
    storage: &Arc<dyn StorageEngine>,
    identity_config: IdentityConfig,
) -> Result<AllEngines, Box<dyn std::error::Error>> {
    let key_encryption_key = identity_config.key_encryption_key.as_ref();
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let raw_rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(storage),
        Arc::clone(&clock),
    ));
    let rbac = Arc::clone(&raw_rbac) as Arc<dyn hearth::rbac::RbacEngine>;
    let audit_kek = key_encryption_key.map(|k| *k.as_bytes());
    let audit = Arc::new(
        EmbeddedAuditEngine::new(Arc::clone(storage), Arc::clone(&clock)).with_kek(audit_kek),
    ) as Arc<dyn hearth::audit::AuditEngine>;
    let raw_identity = Arc::new(EmbeddedIdentityEngine::with_rbac(
        Arc::clone(storage),
        clock,
        identity_config,
        Arc::clone(&rbac),
        Arc::clone(&audit),
    )?);
    let identity = raw_identity as Arc<dyn hearth::identity::IdentityEngine>;
    Ok((identity, Arc::clone(&audit), rbac))
}

pub(crate) fn build_engines(
    storage: &Arc<dyn StorageEngine>,
    dev_mode: bool,
) -> Result<AdminEngines, Box<dyn std::error::Error>> {
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let identity_config = if dev_mode {
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        }
    } else {
        IdentityConfig::default()
    };
    let raw_rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(storage),
        Arc::clone(&clock),
    ));
    let rbac = Arc::clone(&raw_rbac) as Arc<dyn hearth::rbac::RbacEngine>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(storage),
        Arc::clone(&clock),
    )) as Arc<dyn hearth::audit::AuditEngine>;
    let raw_identity = Arc::new(EmbeddedIdentityEngine::with_rbac(
        Arc::clone(storage),
        clock,
        identity_config,
        Arc::clone(&rbac),
        Arc::clone(&audit),
    )?);
    let identity = raw_identity as Arc<dyn hearth::identity::IdentityEngine>;
    Ok((identity, rbac))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_audience_is_hearth_when_an_issuer_is_set() {
        let mut config = Config::default();
        config.oidc.issuer = Some("https://auth.example.com".to_owned());
        let tc = token_config_from(&config);
        assert_eq!(tc.audience, "hearth");
        assert_eq!(tc.issuer, "https://auth.example.com");
    }

    #[test]
    fn a_configured_audience_is_used() {
        let mut config = Config::default();
        config.oidc.issuer = Some("https://auth.example.com".to_owned());
        config.token.audience = Some("https://api.example.com".to_owned());
        assert_eq!(
            token_config_from(&config).audience,
            "https://api.example.com"
        );
    }

    #[test]
    fn build_all_engines_gives_the_audit_engine_the_kek() {
        use hearth::audit::{AuditAction, AuditEngine, CreateAuditEvent, EmbeddedAuditEngine};
        use hearth::core::{Clock, RealmId, SystemClock};
        use hearth::identity::key_encryption::StorageKek;
        use hearth::storage::{EmbeddedStorageEngine, StorageEngine};

        let dir = tempfile::tempdir().expect("tempdir");
        let kek_bytes = [7u8; 32];
        let realm = RealmId::new(uuid::Uuid::from_u128(0x2305));

        std::env::set_var("HEARTH_MASTER_KEY", "c3".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(cli_storage_config(dir.path())).expect("open store"),
        );

        {
            let seeder = EmbeddedAuditEngine::new(
                Arc::clone(&storage) as Arc<dyn StorageEngine>,
                Arc::new(SystemClock) as Arc<dyn Clock>,
            )
            .with_kek(Some(kek_bytes));
            seeder
                .append(&CreateAuditEvent {
                    realm_id: realm.clone(),
                    actor: "user_seed".to_string(),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: "user_seed".to_string(),
                    metadata: None,
                })
                .expect("seed one audit event under the KEK");
        }

        let (_identity, audit, _rbac) = build_all_engines(
            &(Arc::clone(&storage) as Arc<dyn StorageEngine>),
            Some(StorageKek::new(kek_bytes)),
        )
        .expect("build engines");

        let material = audit
            .export_chain_material(&realm)
            .expect("the audit engine must be able to unwrap its own chain key");
        assert!(
            material.is_some(),
            "the seeded realm has an audit chain; export must return it"
        );
    }

    #[test]
    fn cli_storage_config_is_a_production_config() {
        use hearth::storage::wal::SyncMode;

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = cli_storage_config(dir.path());

        assert_eq!(
            cfg.wal_config.sync_mode,
            SyncMode::EveryWrite,
            "a CLI subcommand must not acknowledge a write no fsync covered"
        );
        assert!(
            !cfg.dev_mode,
            "a CLI subcommand must not open a production data directory in dev mode"
        );
        assert_eq!(
            cfg.data_dir,
            dir.path(),
            "the config must open the directory it was given"
        );

        let defaults = StorageSection::default();
        assert_eq!(cfg.wal_config.max_size, defaults.wal_max_size_bytes);
        assert_eq!(cfg.block_cache_bytes, defaults.block_cache_bytes);
    }
}
