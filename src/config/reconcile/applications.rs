use std::collections::HashMap;

use tracing::{info, warn};

use crate::config::ApplicationYamlConfig;
use crate::core::{ClientId, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::oidc::{ApplicationStatus, UpdateClientRequest};
use crate::identity::{
    AccessTokenAuthorization, ClientTrustLevel, DeclaredClient, IdentityEngine,
    ImportClientRequest, OAuthClient,
};
use crate::storage::existing_or_created;

use super::{deterministic_client_id, AppReconcileAction, AppReconcileEntry, ReconcileReport};

pub(super) struct DesiredApp<'a> {
    app_key: &'a str,
    app_cfg: &'a ApplicationYamlConfig,
    client_id: ClientId,
    grant_types: Option<Vec<String>>,
    redirect_uris: Vec<String>,
    cfg_logo: Option<String>,
    cfg_post_logout: Vec<String>,
    token_exchange_clients: Vec<ClientId>,
    cfg_id_token_alg: String,
    cfg_jwks: Option<String>,
    cfg_dpop: bool,
    cfg_require_pkce: bool,
    cfg_mode: AccessTokenAuthorization,
    trust_level: ClientTrustLevel,
    secret: Option<String>,
}

impl<'a> DesiredApp<'a> {
    pub(super) fn new(
        realm_name: &str,
        app_key: &'a str,
        app_cfg: &'a ApplicationYamlConfig,
    ) -> Self {
        let client_id = deterministic_client_id(realm_name, app_key);
        let grant_types = app_cfg.grant_types.clone();
        let redirect_uris = app_cfg.redirect_uris.clone().unwrap_or_default();

        let cfg_logo = app_cfg.client_logo_url.clone();
        let cfg_post_logout = app_cfg
            .post_logout_redirect_uris
            .clone()
            .unwrap_or_default();
        let token_exchange_clients = app_cfg
            .token_exchange_clients
            .iter()
            .flatten()
            .map(|entry| {
                entry
                    .parse()
                    .unwrap_or_else(|_| deterministic_client_id(realm_name, entry))
            })
            .collect();
        let cfg_id_token_alg = app_cfg
            .id_token_signed_response_alg
            .clone()
            .unwrap_or_else(|| {
                crate::identity::IdTokenSigningAlg::EdDsa
                    .as_str()
                    .to_string()
            });
        let cfg_jwks = app_cfg.jwks_json();
        let cfg_dpop = app_cfg.dpop_bound_access_tokens.unwrap_or(false);
        let cfg_require_pkce = app_cfg.require_pkce.unwrap_or(true);
        let cfg_mode = app_cfg.access_token_authorization.unwrap_or_default();
        let trust_level = app_cfg.trust_level.unwrap_or({
            if app_cfg.require_consent == Some(false) {
                ClientTrustLevel::FirstParty
            } else {
                ClientTrustLevel::ThirdParty
            }
        });
        let secret = (app_cfg.confidential == Some(true))
            .then(|| {
                app_cfg
                    .client_secret
                    .as_ref()
                    .map(|s| s.expose().to_string())
            })
            .flatten();
        Self {
            app_key,
            app_cfg,
            client_id,
            grant_types,
            redirect_uris,
            cfg_logo,
            cfg_post_logout,
            token_exchange_clients,
            cfg_id_token_alg,
            cfg_jwks,
            cfg_dpop,
            cfg_require_pkce,
            cfg_mode,
            trust_level,
            secret,
        }
    }

    pub(super) fn import_request(self) -> ImportClientRequest {
        let DesiredApp {
            app_key,
            app_cfg,
            client_id,
            grant_types,
            redirect_uris,
            cfg_logo,
            cfg_post_logout,
            token_exchange_clients,
            cfg_id_token_alg,
            cfg_jwks,
            cfg_dpop,
            cfg_require_pkce,
            cfg_mode,
            trust_level,
            secret,
        } = self;
        ImportClientRequest {
            id: Some(client_id.clone()),
            client_name: app_cfg.name.clone(),
            redirect_uris,
            client_secret: secret,
            grant_types: grant_types.unwrap_or_default(),
            slug: Some(app_cfg.slug.clone().unwrap_or_else(|| app_key.to_string())),
            trust_level,
            declared_scopes: app_cfg.declared_scopes.clone().unwrap_or_default(),
            consent_spans_orgs: app_cfg.consent_spans_orgs.unwrap_or(false),
            id_token_signed_response_alg: Some(cfg_id_token_alg.clone()),
            client_logo_url: cfg_logo.clone(),
            dpop_bound_access_tokens: cfg_dpop,
            access_token_authorization: cfg_mode,
            jwks: cfg_jwks.clone(),
            post_logout_redirect_uris: cfg_post_logout.clone(),
            token_exchange_clients,
            require_pkce: Some(cfg_require_pkce),
            backchannel_logout_uri: app_cfg.backchannel_logout_uri.clone(),
            frontchannel_logout_uri: app_cfg.frontchannel_logout_uri.clone(),
            mfa_required: app_cfg.mfa_required,
            cors_origins: app_cfg.cors_origins.clone().unwrap_or_default(),
            yaml_managed: true,
            ..Default::default()
        }
    }

    pub(super) fn declared_client(self) -> DeclaredClient {
        let app_cfg = self.app_cfg;
        let settings = UpdateClientRequest {
            client_name: Some(app_cfg.name.clone()),
            redirect_uris: Some(self.redirect_uris),
            grant_types: self.grant_types,
            require_consent: None,
            client_logo_url: Some(self.cfg_logo),
            dpop_bound_access_tokens: Some(self.cfg_dpop),
            require_pkce: Some(self.cfg_require_pkce),
            access_token_authorization: Some(self.cfg_mode),
            jwks: Some(self.cfg_jwks),
            post_logout_redirect_uris: Some(self.cfg_post_logout),
            token_exchange_clients: Some(self.token_exchange_clients),
            id_token_signed_response_alg: Some(self.cfg_id_token_alg),
            slug: Some(
                app_cfg
                    .slug
                    .clone()
                    .unwrap_or_else(|| self.app_key.to_string()),
            ),
            trust_level: Some(self.trust_level),
            declared_scopes: Some(app_cfg.declared_scopes.clone().unwrap_or_default()),
            consent_spans_orgs: Some(app_cfg.consent_spans_orgs.unwrap_or(false)),
            backchannel_logout_uri: Some(app_cfg.backchannel_logout_uri.clone()),
            frontchannel_logout_uri: Some(app_cfg.frontchannel_logout_uri.clone()),
            mfa_required: Some(app_cfg.mfa_required),
            cors_origins: Some(app_cfg.cors_origins.clone().unwrap_or_default()),
            status: Some(ApplicationStatus::Active),
            assertion_public_key: None,
        };
        DeclaredClient {
            settings,
            client_secret: self.secret,
        }
    }
}

pub(super) fn apply_application(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    (app_key, app_cfg): (&str, &ApplicationYamlConfig),
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    let desired = || DesiredApp::new(realm_name, app_key, app_cfg);
    let client_id = deterministic_client_id(realm_name, app_key);
    let (client, created) = existing_or_created(
        || engine.get_client(realm_id, &client_id),
        || create_application(engine, realm_id, realm_name, desired(), report),
    )?;
    if created {
        return Ok(());
    }
    engine.mark_client_declared(realm_id, &client_id)?;
    update_existing_application(engine, realm_id, realm_name, desired(), &client, report)
}

fn update_existing_application(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    desired: DesiredApp<'_>,
    existing: &OAuthClient,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    if refuses_publicizing_change(realm_name, &desired, existing, report) {
        return Ok(());
    }
    let app_key = desired.app_key;
    let client_id = desired.client_id.clone();
    let updated =
        engine.update_client_from_config(realm_id, &client_id, &desired.declared_client())?;
    let changed = updated.changed_keys(existing);
    if changed.is_empty() {
        return Ok(());
    }
    for key in changed {
        info!(
            realm = realm_name,
            app = app_key,
            key,
            "a setting of the application now follows hearth.yaml"
        );
    }
    if existing.status() == ApplicationStatus::Archived {
        info!(
            realm = realm_name,
            app = app_key,
            "restored archived application from YAML"
        );
        report.applications.push(AppReconcileEntry {
            realm: realm_name.to_string(),
            app_key: app_key.to_string(),
            action: AppReconcileAction::Restored,
        });
    } else {
        info!(
            realm = realm_name,
            app = app_key,
            "updated application from YAML"
        );
        report.applications.push(AppReconcileEntry {
            realm: realm_name.to_string(),
            app_key: app_key.to_string(),
            action: AppReconcileAction::Updated,
        });
    }
    Ok(())
}

fn refuses_publicizing_change(
    realm_name: &str,
    desired: &DesiredApp<'_>,
    existing: &OAuthClient,
    report: &mut ReconcileReport,
) -> bool {
    let app_key = desired.app_key;
    let public_after = existing.assertion_public_key().is_none()
        && existing.jwks_uri().is_none()
        && desired.cfg_jwks.is_none()
        && desired.secret.is_none();
    if !existing.is_public() && public_after && desired.app_cfg.confidential != Some(false) {
        let reason = "the change would remove the client's last credential \
                      and make it a public client; declare its secret or jwks \
                      again, or write confidential: false"
            .to_string();
        warn!(
            realm = realm_name,
            app = app_key,
            "refusing hearth.yaml change to application: {reason}"
        );
        report.left_out.push(format!(
            "realm '{realm_name}': applications.{app_key}: {reason}"
        ));
        report.applications.push(AppReconcileEntry {
            realm: realm_name.to_string(),
            app_key: app_key.to_string(),
            action: AppReconcileAction::Refused { reason },
        });
        return true;
    }
    false
}

fn create_application(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    desired: DesiredApp<'_>,
    report: &mut ReconcileReport,
) -> Result<OAuthClient, IdentityError> {
    let app_key = desired.app_key;
    let client = engine.import_client(realm_id, &desired.import_request())?;
    info!(
        realm = realm_name,
        app = app_key,
        "created application from YAML"
    );
    report.applications.push(AppReconcileEntry {
        realm: realm_name.to_string(),
        app_key: app_key.to_string(),
        action: AppReconcileAction::Created,
    });
    Ok(client)
}

pub(super) fn archive_removed_applications(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    apps: &HashMap<String, ApplicationYamlConfig>,
    removed: &[ClientId],
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    let yaml_client_ids: std::collections::HashSet<ClientId> = apps
        .keys()
        .map(|k| deterministic_client_id(realm_name, k))
        .collect();

    {
        let batch = crate::core::MAX_PAGE_LIMIT;
        let mut offset = 0u64;
        loop {
            let page =
                engine.list_clients(realm_id, &crate::core::PageRequest::new(offset, batch))?;
            let n = page.items.len() as u64;
            for client in &page.items {
                let cid = client.client_id().clone();
                if yaml_client_ids.contains(&cid)
                    || !(client.is_yaml_managed() || removed.contains(&cid))
                    || client.status() == ApplicationStatus::Archived
                {
                    continue;
                }
                engine.update_client_from_config(
                    realm_id,
                    &cid,
                    &DeclaredClient {
                        settings: UpdateClientRequest {
                            status: Some(ApplicationStatus::Archived),
                            ..Default::default()
                        },
                        client_secret: None,
                    },
                )?;
                info!(
                    realm = realm_name,
                    client_id = %cid.as_uuid(),
                    name = client.client_name(),
                    "archived application removed from YAML"
                );
                report.applications.push(AppReconcileEntry {
                    realm: realm_name.to_string(),
                    app_key: client.client_name().to_string(),
                    action: AppReconcileAction::Archived,
                });
            }
            if n == 0 || offset + n >= page.total {
                break;
            }
            offset += n;
        }
    }
    Ok(())
}
