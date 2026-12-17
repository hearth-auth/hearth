use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hearth::config::Config;
use hearth::identity::{IdentityConfig, OidcConfig, TokenConfig};
use hearth::storage::{EmbeddedStorageEngine, StorageEngine};

use crate::cli::engines::build_all_engines_with;
use crate::cli::engines::cli_storage_config;
use crate::cli::engines::oidc_config_from;
use crate::cli::engines::token_config_from;
use crate::cli::keys::resolve_storage_kek;

fn admin_token_identity(
    data_dir: &std::path::Path,
    config: Option<&Config>,
) -> Result<Arc<dyn hearth::identity::IdentityEngine>, Box<dyn std::error::Error>> {
    let kek = if std::env::var_os("HEARTH_KEK").is_some() {
        resolve_storage_kek(None)?
    } else {
        resolve_storage_kek(config.and_then(|c| c.security.key_encryption_key.as_deref()))?
    };
    let storage = match EmbeddedStorageEngine::open(cli_storage_config(data_dir)) {
        Ok(storage) => Arc::new(storage),
        Err(hearth::storage::StorageError::AlreadyLocked { data_dir }) => {
            return Err(format!(
                "data directory '{}' is locked by another process. `hearth admin token` opens \
                 the store itself: stop `hearth serve` on this node, run it, then start the \
                 server again and use the token",
                data_dir.display()
            )
            .into());
        }
        Err(e) => return Err(e.into()),
    };
    let (oidc, token) = config.map_or_else(
        || (OidcConfig::default(), TokenConfig::default()),
        |c| (oidc_config_from(c), token_config_from(c)),
    );
    let (identity, _audit, _rbac) = build_all_engines_with(
        &(Arc::clone(&storage) as Arc<dyn StorageEngine>),
        IdentityConfig {
            oidc,
            token,
            key_encryption_key: kek,
            ..IdentityConfig::default()
        },
    )?;
    Ok(identity)
}

pub(crate) fn run_admin_token(
    user: &str,
    ttl: &str,
    data_dir: Option<&std::path::Path>,
    config_path: Option<&std::path::Path>,
    sole_cluster_node: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::identity::{OperatorTokenIssuer, OPERATOR_TOKEN_MAX_TTL, OPERATOR_TOKEN_MIN_TTL};
    use std::io::Write as _;

    let ttl_micros =
        hearth::config::parse_duration_to_micros(ttl).map_err(|e| format!("--ttl: {e}"))?;
    let ttl = u64::try_from(ttl_micros)
        .map(Duration::from_micros)
        .map_err(|_| "--ttl must be positive")?;
    if !(OPERATOR_TOKEN_MIN_TTL..=OPERATOR_TOKEN_MAX_TTL).contains(&ttl) {
        return Err(format!(
            "--ttl must be between {}m and {}m: this token is for one maintenance step, \
             not a standing credential",
            OPERATOR_TOKEN_MIN_TTL.as_secs() / 60,
            OPERATOR_TOKEN_MAX_TTL.as_secs() / 60
        )
        .into());
    }

    let config = config_path
        .map(|path| {
            Config::from_file_unchecked(path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))
        })
        .transpose()?;
    let data_dir = data_dir.map_or_else(
        || {
            config.as_ref().map_or_else(
                || PathBuf::from("data"),
                |c| PathBuf::from(&c.storage.data_dir),
            )
        },
        std::path::Path::to_path_buf,
    );
    if !data_dir.is_dir() {
        return Err(format!(
            "data directory '{}' does not exist; pass --data-dir or a --config whose \
             storage.data_dir names the node's store",
            data_dir.display()
        )
        .into());
    }
    if data_dir.join("raft.db").exists() && !sole_cluster_node {
        return Err(format!(
            "'{}' is a cluster node's data directory (it holds raft.db). `hearth admin token` \
             writes a session and an audit record straight into the store, outside Raft: they \
             would exist on this node only and fork the replicated audit chain. Pass \
             --sole-cluster-node only when this node next starts as the cluster's only member \
             and every other node rejoins empty from its snapshot",
            data_dir.display()
        )
        .into());
    }

    let identity = admin_token_identity(&data_dir, config.as_ref())?;

    let system_realm = hearth::core::RealmId::new(uuid::Uuid::nil());
    let operator = identity
        .get_user_by_email(&system_realm, user)?
        .ok_or_else(|| format!("no account '{user}' in the system realm"))?;
    let token = identity
        .issue_operator_token(operator.id(), ttl, &OperatorTokenIssuer::HostCli)
        .map_err(|e| match e {
            hearth::identity::IdentityError::Unauthorized => format!(
                "'{user}' may not administer the system realm: the account is disabled or its \
                 token would not carry hearth.admin (grant it the realm.admin role)"
            ),
            other => other.to_string(),
        })?;

    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{}", token.access_token())?;
    stdout.flush()?;
    tracing::info!(
        expires_at_micros = token.expires_at().as_micros(),
        session_id = %token.session_id().as_uuid(),
        "system-realm token for '{user}' written to stdout; use it with \
         `X-Realm-ID: 00000000-0000-0000-0000-000000000000` once the server is running again"
    );
    Ok(())
}
