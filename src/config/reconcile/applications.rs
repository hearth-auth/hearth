use std::collections::HashMap;

use tracing::{info, warn};

use crate::config::ApplicationYamlConfig;
use crate::core::{ClientId, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::oidc::{ApplicationStatus, UpdateClientRequest};
use crate::identity::{AccessTokenAuthorization, IdentityEngine, ImportClientRequest, OAuthClient};

use super::{
    deterministic_client_id, is_deterministic_id, AppReconcileAction, AppReconcileEntry,
    ReconcileReport,
};

pub(super) struct DesiredApp<'a> {
    app_key: &'a str,
    app_cfg: &'a ApplicationYamlConfig,
    client_id: ClientId,
    grant_types: Vec<String>,
    redirect_uris: Vec<String>,
    cfg_require_consent: bool,
    cfg_logo: Option<String>,
    cfg_post_logout: Vec<String>,
    cfg_id_token_alg: String,
    cfg_jwks: Option<String>,
    cfg_dpop: bool,
    cfg_require_pkce: bool,
    cfg_mode: AccessTokenAuthorization,
}

impl<'a> DesiredApp<'a> {
    pub(super) fn new(
        realm_name: &str,
        app_key: &'a str,
        app_cfg: &'a ApplicationYamlConfig,
    ) -> Self {
        let client_id = deterministic_client_id(realm_name, app_key);
        let grant_types = app_cfg
            .grant_types
            .clone()
            .unwrap_or_else(crate::identity::oidc::default_grant_types);
        let redirect_uris = app_cfg.redirect_uris.clone().unwrap_or_default();

        let cfg_require_consent = app_cfg.require_consent.unwrap_or(true);
        let cfg_logo = app_cfg.client_logo_url.clone();
        let cfg_post_logout = app_cfg
            .post_logout_redirect_uris
            .clone()
            .unwrap_or_default();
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
        Self {
            app_key,
            app_cfg,
            client_id,
            grant_types,
            redirect_uris,
            cfg_require_consent,
            cfg_logo,
            cfg_post_logout,
            cfg_id_token_alg,
            cfg_jwks,
            cfg_dpop,
            cfg_require_pkce,
            cfg_mode,
        }
    }

    pub(super) fn import_request(self) -> ImportClientRequest {
        let DesiredApp {
            app_key,
            app_cfg,
            client_id,
            grant_types,
            redirect_uris,
            cfg_require_consent,
            cfg_logo,
            cfg_post_logout,
            cfg_id_token_alg,
            cfg_jwks,
            cfg_dpop,
            cfg_require_pkce,
            cfg_mode,
        } = self;
        let secret = if app_cfg.confidential.unwrap_or(false) {
            app_cfg.client_secret.clone()
        } else {
            None
        };

        let needs_consent_override = !cfg_require_consent
            || cfg_logo.is_some()
            || cfg_dpop
            || cfg_jwks.is_some()
            || !cfg_post_logout.is_empty();
        ImportClientRequest {
            id: Some(client_id.clone()),
            client_name: app_cfg.name.clone(),
            redirect_uris,
            client_secret: secret,
            grant_types,
            slug: Some(app_cfg.slug.clone().unwrap_or_else(|| app_key.to_string())),
            trust_level: app_cfg
                .trust_level
                .unwrap_or(crate::identity::ClientTrustLevel::FirstParty),
            declared_scopes: app_cfg.declared_scopes.clone().unwrap_or_default(),
            consent_spans_orgs: app_cfg.consent_spans_orgs.unwrap_or(false),
            id_token_signed_response_alg: Some(cfg_id_token_alg.clone()),
            require_consent: (needs_consent_override && app_cfg.trust_level.is_none())
                .then_some(cfg_require_consent),
            client_logo_url: cfg_logo.clone(),
            dpop_bound_access_tokens: cfg_dpop,
            access_token_authorization: cfg_mode,
            jwks: cfg_jwks.clone(),
            post_logout_redirect_uris: cfg_post_logout.clone(),
            require_pkce: Some(cfg_require_pkce),
            ..Default::default()
        }
    }

    pub(super) fn client_id(&self) -> &ClientId {
        &self.client_id
    }
}

struct AppChanges {
    was_archived: bool,
    name_changed: bool,
    uris_changed: bool,
    grants_changed: bool,
    consent_changed: bool,
    logo_changed: bool,
    dpop_changed: bool,
    pkce_changed: bool,
    mode_changed: bool,
    jwks_changed: bool,
    post_logout_changed: bool,
    id_token_alg_changed: bool,
}

impl AppChanges {
    fn of(existing: &OAuthClient, desired: &DesiredApp<'_>) -> Self {
        let was_archived = existing.status() == ApplicationStatus::Archived;
        let name_changed = existing.client_name() != desired.app_cfg.name;
        let uris_changed = existing.redirect_uris() != desired.redirect_uris;
        let grants_changed = existing.grant_types() != desired.grant_types;
        let consent_changed = existing.require_consent() != desired.cfg_require_consent;
        let logo_changed = existing.client_logo_url() != desired.cfg_logo.as_deref();
        let dpop_changed = existing.dpop_bound_access_tokens() != desired.cfg_dpop;
        let pkce_changed = existing.require_pkce() != desired.cfg_require_pkce;
        let mode_changed = existing.access_token_authorization() != desired.cfg_mode;
        let jwks_changed = existing.jwks() != desired.cfg_jwks.as_deref();
        let post_logout_changed = existing.post_logout_redirect_uris() != desired.cfg_post_logout;
        let id_token_alg_changed =
            existing.id_token_signed_response_alg().as_str() != desired.cfg_id_token_alg;
        Self {
            was_archived,
            name_changed,
            uris_changed,
            grants_changed,
            consent_changed,
            logo_changed,
            dpop_changed,
            pkce_changed,
            mode_changed,
            jwks_changed,
            post_logout_changed,
            id_token_alg_changed,
        }
    }

    fn any(&self) -> bool {
        self.was_archived
            || self.name_changed
            || self.uris_changed
            || self.grants_changed
            || self.consent_changed
            || self.logo_changed
            || self.dpop_changed
            || self.pkce_changed
            || self.mode_changed
            || self.jwks_changed
            || self.post_logout_changed
            || self.id_token_alg_changed
    }
}

pub(super) fn update_existing_application(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    desired: DesiredApp<'_>,
    existing: &OAuthClient,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    let changes = AppChanges::of(existing, &desired);
    if refuses_publicizing_change(realm_name, &desired, &changes, existing, report) {
        return Ok(());
    }
    if !changes.any() {
        return Ok(());
    }
    let app_key = desired.app_key;
    let client_id = desired.client_id.clone();
    let was_archived = changes.was_archived;
    engine.update_client_from_config(realm_id, &client_id, &update_request(desired, &changes))?;
    if was_archived {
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
    changes: &AppChanges,
    existing: &OAuthClient,
    report: &mut ReconcileReport,
) -> bool {
    let app_key = desired.app_key;
    let cfg_jwks = &desired.cfg_jwks;
    let jwks_changed = changes.jwks_changed;
    let jwks_after = if jwks_changed {
        cfg_jwks.as_deref()
    } else {
        existing.jwks()
    };
    let public_after = existing.client_secret_hash().is_none()
        && existing.assertion_public_key().is_none()
        && existing.jwks_uri().is_none()
        && jwks_after.is_none();
    if !existing.is_public() && public_after {
        let reason = "the change would remove the client's last credential \
                      (its jwks) and make it a public client; \
                      declare the jwks again, or give it a secret"
            .to_string();
        warn!(
            realm = realm_name,
            app = app_key,
            "refusing hearth.yaml change to application: {reason}"
        );
        report.applications.push(AppReconcileEntry {
            realm: realm_name.to_string(),
            app_key: app_key.to_string(),
            action: AppReconcileAction::Refused { reason },
        });
        return true;
    }
    false
}

fn update_request(desired: DesiredApp<'_>, changes: &AppChanges) -> UpdateClientRequest {
    let DesiredApp {
        app_key,
        app_cfg,
        client_id: _,
        grant_types,
        redirect_uris,
        cfg_require_consent,
        cfg_logo,
        cfg_post_logout,
        cfg_id_token_alg,
        cfg_jwks,
        cfg_dpop,
        cfg_require_pkce,
        cfg_mode,
    } = desired;
    let AppChanges {
        was_archived,
        name_changed,
        uris_changed,
        grants_changed,
        consent_changed,
        logo_changed,
        dpop_changed,
        pkce_changed,
        mode_changed,
        jwks_changed,
        post_logout_changed,
        id_token_alg_changed,
    } = *changes;
    UpdateClientRequest {
        client_name: if name_changed {
            Some(app_cfg.name.clone())
        } else {
            None
        },
        redirect_uris: if uris_changed {
            Some(redirect_uris)
        } else {
            None
        },
        grant_types: if grants_changed {
            Some(grant_types)
        } else {
            None
        },
        require_consent: if consent_changed {
            Some(cfg_require_consent)
        } else {
            None
        },
        client_logo_url: if logo_changed {
            Some(cfg_logo.clone())
        } else {
            None
        },
        dpop_bound_access_tokens: dpop_changed.then_some(cfg_dpop),
        require_pkce: pkce_changed.then_some(cfg_require_pkce),
        access_token_authorization: mode_changed.then_some(cfg_mode),
        jwks: jwks_changed.then(|| cfg_jwks.clone()),
        post_logout_redirect_uris: if post_logout_changed {
            Some(cfg_post_logout.clone())
        } else {
            None
        },
        id_token_signed_response_alg: id_token_alg_changed.then(|| cfg_id_token_alg.clone()),
        slug: Some(app_cfg.slug.clone().unwrap_or_else(|| app_key.to_string())),
        trust_level: app_cfg.trust_level,
        declared_scopes: app_cfg.declared_scopes.clone(),
        consent_spans_orgs: app_cfg.consent_spans_orgs,
        status: if was_archived {
            Some(ApplicationStatus::Active)
        } else {
            None
        },
        ..Default::default()
    }
}

pub(super) fn create_application(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    desired: DesiredApp<'_>,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    let app_key = desired.app_key;
    engine.import_client(realm_id, &desired.import_request())?;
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
    Ok(())
}

pub(super) fn archive_removed_applications(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    apps: &HashMap<String, ApplicationYamlConfig>,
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
                    || !is_deterministic_id(realm_name, &cid)
                    || client.status() == ApplicationStatus::Archived
                {
                    continue;
                }
                engine.update_client_from_config(
                    realm_id,
                    &cid,
                    &UpdateClientRequest {
                        status: Some(ApplicationStatus::Archived),
                        ..Default::default()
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
