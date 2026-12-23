use std::path::PathBuf;
use std::sync::Arc;

use tracing::{error, warn};

use hearth::config::{Config, EmailTransport};
use hearth::identity::email::mailcatcher::{generate_password, MailcatcherState};
use hearth::identity::email::{EmailService, SharedEmailSender};

use super::identity::Engines;
use super::storage::{resolve_dev_data_dir, NodeStorage};
use crate::cli::email::build_email_sender;
use crate::cli::email::build_email_service;
use crate::cli::email::maybe_upgrade_email_transport;

pub(super) struct Onboarding {
    pub(super) mailcatcher_state: Option<Arc<MailcatcherState>>,
    pub(super) email_service: Arc<EmailService>,
    pub(super) data_dir: PathBuf,
    pub(super) setup_token: Option<String>,
}

pub(super) fn prepare_onboarding(
    config: &mut Config,
    node: &NodeStorage,
    engines: &Engines<'_>,
) -> Result<Onboarding, Box<dyn std::error::Error>> {
    let base_url = config.public_base_url();
    if config.onboarding.base_url.is_none() && config.oidc.issuer.is_none() {
        warn!(
            fallback_url = %base_url,
            "onboarding.base_url is not configured; setup URL will use the bind address \
             as a fallback — set onboarding.base_url to the public-facing URL for correct \
             external links"
        );
    }

    if config.email.transport == EmailTransport::Mailcatcher && !config.dev_mode {
        return Err(
            "email.transport = mailcatcher is only allowed in dev mode (start with --dev)".into(),
        );
    }

    if config.metrics.enabled && config.metrics.bearer_token.is_none() && !config.dev_mode {
        warn!(
            "metrics endpoint is enabled without a bearer_token; /metrics is accessible \
             to any caller that can reach the server. Set metrics.bearer_token in \
             hearth.yaml or restrict access at the network layer (firewall / private subnet)."
        );
    }

    if !config.dev_mode {
        let sys_realm_id = hearth::core::RealmId::new(uuid::Uuid::nil());
        if let Ok(Some(sys_realm)) = engines.identity.get_realm(&sys_realm_id) {
            if sys_realm.config().password_policy.is_none() {
                warn!(
                    "no password_policy configured for the system realm; \
                     the built-in 12-character floor (NIST SP 800-63B) is enforced at runtime but \
                     an explicit policy (auth.password_policy.min_length) is \
                     recommended for production hardening"
                );
            }
        }
    }

    if maybe_upgrade_email_transport(config) {
        warn!(
            "dev mode: overriding smtp transport → mailcatcher (no Docker required); \
             set email.transport = mailcatcher explicitly to silence this warning"
        );
    }

    let mailcatcher_state: Option<Arc<MailcatcherState>> =
        if config.email.transport == EmailTransport::Mailcatcher {
            let password = std::env::var("HEARTH_MAILCATCHER_PASSWORD")
                .unwrap_or_else(|_| generate_password());
            let state = Arc::new(MailcatcherState::new(password));
            Some(state)
        } else {
            None
        };

    let email_sender: SharedEmailSender =
        build_email_sender(config, mailcatcher_state.as_ref(), Arc::clone(&node.clock))?;
    let email_service = Arc::new(build_email_service(email_sender, config)?);

    let data_dir = server_data_dir(config);
    let setup_token: Option<String> = if config.onboarding.enabled {
        match hearth::identity::onboarding::ensure_setup_token(
            engines.identity.as_ref(),
            engines.rbac.as_ref(),
            &data_dir,
            Some(&base_url),
            Some(email_service.as_ref()),
            config.onboarding.notification_email.as_deref(),
            config.dev_mode,
        ) {
            Ok(token) => token,
            Err(e) => {
                error!(error = %e, "failed to ensure setup token; onboarding will be unavailable");
                None
            }
        }
    } else {
        None
    };

    Ok(Onboarding {
        mailcatcher_state,
        email_service,
        data_dir,
        setup_token,
    })
}

pub(crate) fn server_data_dir(config: &Config) -> PathBuf {
    let env_override = std::env::var("HEARTH_DEV_DATA_DIR").ok();
    setup_data_dir(
        config.dev_mode,
        env_override.as_deref(),
        &config.storage.data_dir,
    )
}

fn setup_data_dir(dev_mode: bool, env_override: Option<&str>, config_data_dir: &str) -> PathBuf {
    if dev_mode {
        resolve_dev_data_dir(env_override, config_data_dir)
            .unwrap_or_else(|| std::env::temp_dir().join("hearth-dev-onboarding"))
    } else {
        PathBuf::from(config_data_dir)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use hearth::config::StorageSection;

    use super::*;

    #[test]
    fn production_writes_the_setup_token_next_to_its_data() {
        assert_eq!(
            setup_data_dir(false, Some("/srv/env"), "/var/lib/hearth"),
            PathBuf::from("/var/lib/hearth")
        );
    }

    #[test]
    fn dev_mode_writes_the_setup_token_where_its_data_lives() {
        assert_eq!(
            setup_data_dir(true, Some("/srv/env"), "./data/config"),
            PathBuf::from("/srv/env")
        );
        assert_eq!(
            setup_data_dir(true, None, "./data/config"),
            PathBuf::from("./data/config")
        );
        assert_eq!(
            setup_data_dir(true, None, StorageSection::DEFAULT_DATA_DIR),
            std::env::temp_dir().join("hearth-dev-onboarding")
        );
    }
}
