use std::sync::Arc;

use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::federation::apple::AppleConnector;
use crate::identity::federation::connector::{AuthorizeUrl, IdpConnector};
use crate::identity::federation::github::GithubConnector;
use crate::identity::federation::http::FederationHttpTransport;
use crate::identity::federation::oidc::{verify_iss_param, GenericOidcConnector};
use crate::identity::federation::state::{
    generate_nonce, generate_pkce_verifier, generate_state_token,
};
use crate::identity::federation::types::{
    ConfirmLinkTicket, ExternalIdentity, IdpConfig, IdpKind, LinkMode, StateBag,
};
use crate::identity::{IdentityEngine, IdentityError, UserStatus};

const FED_STATE_TTL_MICROS: i64 = 10 * 60 * 1_000_000;

#[derive(Clone)]
pub struct FederationService {
    engine: Arc<dyn IdentityEngine>,
    http: Arc<dyn FederationHttpTransport>,
    redirect_uri: String,
}

#[derive(Debug)]
pub enum FederationOutcome {
    ExistingUser(UserId, ExternalIdentity),
    JitProvision(ExternalIdentity),
    ConfirmLinkRequired(ConfirmLinkTicket),
    AutoLinked {
        user_id: UserId,
        external_sub: String,
    },
}

#[must_use]
pub fn connector_callback_url(realm_callback_url: &str, idp_name: &str) -> String {
    format!(
        "{realm_callback_url}/{}",
        super::saml::binding::url_encode(idp_name)
    )
}

impl FederationService {
    pub fn new(
        identity: &crate::identity::IdentityFacade,
        http: Arc<dyn FederationHttpTransport>,
        redirect_uri: String,
    ) -> Self {
        Self {
            engine: Arc::clone(&identity.engine),
            http,
            redirect_uri,
        }
    }

    pub fn begin(
        &self,
        realm_id: &RealmId,
        idp_name: &str,
        return_to: &str,
        now: Timestamp,
    ) -> Result<(AuthorizeUrl, String), IdentityError> {
        let cfg = self
            .engine
            .get_idp_by_name(realm_id, idp_name)?
            .ok_or(IdentityError::FederationUnknownConnector)?;

        let bag = StateBag {
            state_token: generate_state_token()?,
            realm_id: cfg.realm_id.clone(),
            idp_id: cfg.id.clone(),
            nonce: generate_nonce()?,
            pkce_verifier: generate_pkce_verifier()?,
            return_to: return_to.to_string(),
            expires_at: Timestamp::from_micros(now.as_micros() + FED_STATE_TTL_MICROS),
            apple_user_json: None,
        };
        let state_token = bag.state_token.clone();
        self.engine.put_federation_state(&bag)?;
        let url = self.connector_for(&cfg)?.begin(&bag)?;
        Ok((url, state_token))
    }

    pub async fn callback(
        &self,
        realm_id: &RealmId,
        idp_name: &str,
        state_token: &str,
        code: &str,
        iss_hint: Option<&str>,
        link_mode: LinkMode,
        now: Timestamp,
        user_json: Option<&str>,
    ) -> Result<(StateBag, FederationOutcome), IdentityError> {
        let mut bag = self.engine.take_federation_state(realm_id, state_token)?;
        if let Some(uj) = user_json {
            bag.apple_user_json = Some(uj.to_string());
        }
        let cfg = self
            .engine
            .get_idp(realm_id, &bag.idp_id)?
            .ok_or(IdentityError::FederationUnknownConnector)?;

        if cfg.name != idp_name {
            return Err(IdentityError::FederationIdpMixup);
        }
        verify_iss_param(iss_hint, &cfg.issuer)?;

        let connector = self.connector_for(&cfg)?;

        let code_owned = code.to_string();
        let bag_for_exchange = bag.clone();
        let identity = tokio::task::spawn_blocking(move || {
            connector.exchange(&code_owned, &bag_for_exchange, now)
        })
        .await
        .map_err(|_| IdentityError::FederationUpstreamError {
            provider: "transport".to_string(),
            reason: "connector task panicked".to_string(),
        })??;

        let outcome = self.resolve_identity(realm_id, identity, link_mode, &bag.return_to, now)?;
        Ok((bag, outcome))
    }

    fn connector_of(
        &self,
        realm_id: &RealmId,
        identity: &ExternalIdentity,
    ) -> Result<IdpConfig, IdentityError> {
        self.engine
            .get_idp(realm_id, &identity.idp_id)?
            .filter(|connector| connector.issuer == identity.issuer)
            .ok_or(IdentityError::FederationInvalidState)
    }

    pub fn linked_user(
        &self,
        realm_id: &RealmId,
        identity: &ExternalIdentity,
    ) -> Result<Option<UserId>, IdentityError> {
        let linked = self.engine.find_user_by_external_identity(
            realm_id,
            &identity.idp_id,
            &identity.external_sub,
        )?;
        self.connector_of(realm_id, identity)?;
        Ok(linked)
    }

    pub fn resolve_identity(
        &self,
        realm_id: &RealmId,
        mut identity: ExternalIdentity,
        link_mode: LinkMode,
        return_to: &str,
        now: Timestamp,
    ) -> Result<FederationOutcome, IdentityError> {
        if crate::identity::validation::validate_email(&identity.email).is_err() {
            identity.email.clear();
            identity.email_verified = false;
        }

        let realm = self.engine.get_realm(realm_id)?;
        if !realm.is_some_and(|r| r.config().allows_auth_method("federation")) {
            return Err(IdentityError::AuthMethodNotAllowed {
                method: "federation",
            });
        }
        if identity.session_until.is_some_and(|until| until <= now) {
            return Err(IdentityError::FederationInvalidState);
        }

        let connector = self.engine.get_idp(realm_id, &identity.idp_id)?;
        let connector = connector
            .filter(|connector| connector.issuer == identity.issuer)
            .ok_or(IdentityError::FederationInvalidState)?;
        if identity.external_sub.trim().is_empty() {
            tracing::warn!(idp = %connector.name, "the provider's answer has an empty user ID");
            return Err(IdentityError::FederationInvalidState);
        }

        if let Some(user_id) = self.linked_user(realm_id, &identity)? {
            return Ok(FederationOutcome::ExistingUser(user_id, identity));
        }

        let holder = if identity.email.is_empty() {
            None
        } else {
            self.engine.get_user_by_email(realm_id, &identity.email)?
        };
        if holder.is_some() {
            if let Some(user_id) = self.linked_user(realm_id, &identity)? {
                return Ok(FederationOutcome::ExistingUser(user_id, identity));
            }
        }

        if identity.is_linkable_by_email() {
            if let Some(existing) = holder {
                let administers = || self.engine.is_administrator(realm_id, existing.id());
                match link_mode {
                    LinkMode::Disabled => {}
                    LinkMode::Auto if !administers()? => {
                        self.engine.link_external_identity(
                            realm_id,
                            existing.id(),
                            &identity.idp_id,
                            &identity.issuer,
                            &identity.external_sub,
                        )?;
                        return Ok(FederationOutcome::AutoLinked {
                            user_id: existing.id().clone(),
                            external_sub: identity.external_sub,
                        });
                    }
                    LinkMode::Auto | LinkMode::Confirm => {
                        let ticket = ConfirmLinkTicket::issue(
                            realm_id.clone(),
                            existing.id().clone(),
                            identity.clone(),
                            return_to.to_string(),
                            now,
                        );
                        self.engine.put_confirm_link_ticket(&ticket)?;
                        return Ok(FederationOutcome::ConfirmLinkRequired(ticket));
                    }
                }
                let administers = || self.engine.is_administrator(realm_id, existing.id());
                let joins = match link_mode {
                    LinkMode::Disabled => return Ok(FederationOutcome::JitProvision(identity)),
                    _ if self.engine.awaits_first_proof(realm_id, &existing)? => true,
                    LinkMode::Auto => !administers()?,
                    LinkMode::Confirm => false,
                };
                if joins {
                    self.engine.link_external_identity(
                        realm_id,
                        existing.id(),
                        &identity.idp_id,
                        &identity.issuer,
                        &identity.external_sub,
                    )?;
                    let user_id = existing.id().clone();
                    return Ok(FederationOutcome::AutoLinked(user_id, identity));
                }
                let ticket = ConfirmLinkTicket::issue(
                    realm_id.clone(),
                    existing.id().clone(),
                    identity.clone(),
                    return_to.to_string(),
                    now,
                );
                self.engine.put_confirm_link_ticket(&ticket)?;
                return Ok(FederationOutcome::ConfirmLinkRequired(ticket));
            }
        }

        Ok(FederationOutcome::JitProvision(identity))
    }

    fn connector_for(&self, cfg: &IdpConfig) -> Result<Box<dyn IdpConnector>, IdentityError> {
        let redirect_uri = connector_callback_url(&self.redirect_uri, &cfg.name);
        match cfg.kind {
            IdpKind::Oidc => Ok(Box::new(GenericOidcConnector::new(
                cfg.clone(),
                self.http.clone(),
                redirect_uri,
            ))),
            IdpKind::GitHub => Ok(Box::new(GithubConnector::new(
                cfg.clone(),
                self.http.clone(),
                redirect_uri,
            ))),
            IdpKind::Apple => Ok(Box::new(AppleConnector::new(
                cfg.clone(),
                self.http.clone(),
                redirect_uri,
            )?)),
            IdpKind::Saml => Err(IdentityError::InvalidInput {
                reason: "SAML IdPs use a dedicated SP service path — \
                             FederationService::begin / exchange are not applicable"
                    .to_string(),
            }),
        }
    }
}
