use std::time::Duration;

use crate::cli::offline_store::OfflineStore;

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

    let store = OfflineStore::open(
        "hearth admin token",
        data_dir,
        config_path,
        sole_cluster_node,
    )?;
    let config = &store.config;
    if config_path.is_none() && config.oidc.issuer.is_none() && config.token.issuer.is_none() {
        return Err(
            "the store does not say which issuer the server uses, so the server would refuse the \
             token: name the server's hearth.yaml with --config"
                .into(),
        );
    }
    let identity = store.identity;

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
