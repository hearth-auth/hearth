use axum::extract::{Form, Path as AxumPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::sync::Arc;
use tracing::Instrument as _;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{IdpId, RealmId};
use crate::identity::federation::saml::authn_request::BuildAuthnRequestParams;
use crate::identity::federation::saml::types::{
    SamlNameIdFormat, SamlStateBag, SAML_ASSERTION_SENTINEL_SKEW_SECS,
};
use crate::identity::federation::saml::SamlError;
use crate::identity::federation::saml::{
    build_authn_request_xml, build_redirect_url, build_sp_metadata, certificate_expiry_notices,
    parse_post_form_saml, parse_response, SamlSpOutcome, SamlSpService, SpMetadataParams,
};
use crate::identity::federation::{IdpConfig, IdpKind};
use crate::identity::{IdentityError, IdentityFacade};

use super::signed_out_page::accepts_html;
use super::WebState;
use crate::abuse::redirect::validate_return_to;

#[derive(Deserialize)]
pub struct SpMetadataQuery {
    pub idp: String,
}

pub async fn sp_metadata(
    State(state): State<Arc<WebState>>,
    AxumPath(realm_name): AxumPath<String>,
    headers: axum::http::HeaderMap,
    Query(q): Query<SpMetadataQuery>,
) -> Response {
    let realm = match resolve_realm(&state, &realm_name).await {
        Ok(realm) => realm,
        Err(e) => return saml_endpoint_error(&e),
    };

    let Ok(Some(idp)) = state.identity.get_idp_by_name(&realm, &q.idp).await else {
        return saml_refusal(SamlError::UnknownIdp);
    };
    if idp.kind != IdpKind::Saml {
        return saml_refusal(SamlError::UnknownIdp);
    }

    let Some(realm_url) = realm_base_url_from_headers(&state, &headers, &realm_name) else {
        return saml_origin_unconfigured();
    };
    let acs_url = format!("{realm_url}/federation/saml/acs");
    let sp_entity_id = realm_url.clone();

    let certificates = match state
        .identity
        .saml_signing_certificates(&realm, &sp_entity_id)
        .await
    {
        Ok(certificates) => certificates,
        Err(error) => return saml_key_unavailable(&error),
    };

    let xml = build_sp_metadata(&SpMetadataParams {
        entity_id: &sp_entity_id,
        acs_url: &acs_url,
        slo_url: None,
        sign_authn_requests: idp.sign_authn_requests,
        want_assertions_signed: true,
        signing_certs_der: &certificates,
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "application/samlmetadata+xml; charset=utf-8",
        )
        .body(xml.into())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Deserialize)]
pub struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,
    #[serde(default, rename = "RelayState")]
    pub relay_state: Option<String>,
}

pub async fn sp_acs(
    State(state): State<Arc<WebState>>,
    crate::protocol::client_info::PeerAddr(peer_addr): crate::protocol::client_info::PeerAddr,
    AxumPath(realm_name): AxumPath<String>,
    headers: axum::http::HeaderMap,
    Form(form): Form<AcsForm>,
) -> Response {
    let realm = match resolve_realm(&state, &realm_name).await {
        Ok(realm) => realm,
        Err(e) => return unknown_realm(&headers, &e),
    };

    let span = tracing::info_span!(
        "hearth.saml.sp_acs",
        "hearth.realm_id" = %realm,
        "hearth.saml.role" = "sp",
    );
    async {
        let client = super::required_action::client_context(&state, &headers, peer_addr);
        let caller = state.identity_for(&client);
        let begun_here = form
            .relay_state
            .as_deref()
            .filter(|relay| super::federation::began_in_this_browser(&state, &headers, relay));
        let Some(relay) = begun_here else {
            let answer = begin_from_portal(
                &state,
                &caller,
                &headers,
                &realm,
                &realm_name,
                &form.saml_response,
            )
            .await;
            return for_browser(&headers, &realm_name, None, answer);
        };
        let (xml, bag, idp_cfg) =
            match begun_sign_in(&state, &caller, &realm, relay, &form.saml_response).await {
                Ok(begun) => begun,
                Err((refusal, return_to)) => {
                    return for_browser(&headers, &realm_name, return_to.as_deref(), refusal)
                }
            };
        let for_browser =
            |answer| for_browser(&headers, &realm_name, bag.return_to.as_deref(), answer);

        if let Some(reason) = refused_by_provider(&xml, &idp_cfg.name) {
            audit_saml_failure(&caller, &realm, reason, "").await;
            return super::federation::login_error(
                &realm_name,
                "federation_denied",
                bag.return_to.as_deref(),
            );
        }

        let saml_idp = saml_idp_config(&idp_cfg);

        let Some(realm_url) = realm_base_url_from_headers(&state, &headers, &realm_name) else {
            return for_browser(saml_origin_unconfigured());
        };
        let sp_entity_id = realm_url.clone();
        let acs_url = format!("{realm_url}/federation/saml/acs");
        let now = state.clock.now();

        let outcome = SamlSpService::complete(
            &saml_idp,
            &sp_entity_id,
            &acs_url,
            Some(&bag.request_id),
            now,
            &xml,
        );

        match outcome {
            SamlSpOutcome::Accepted {
                identity,
                assertion,
                ..
            } => {
                warn_about_certificates(&idp_cfg, now);
                let answer = accept_saml_assertion(
                    &state,
                    &caller,
                    &headers,
                    peer_addr,
                    &realm,
                    &realm_name,
                    &bag,
                    &idp_cfg,
                    identity,
                    *assertion,
                    now,
                )
                .await;
                end_portal_round(&headers, &idp_cfg.id, for_browser(answer))
            }
            SamlSpOutcome::Rejected { error } => {
                let refused = reject_saml_response(&caller, &realm, &error).await;
                back_to_login(&error, &headers, &realm_name, &bag, &idp_cfg)
                    .unwrap_or_else(|| for_browser(refused))
            }
        }
    }
    .instrument(span)
    .await
}

fn back_to_login(
    error: &IdentityError,
    headers: &axum::http::HeaderMap,
    realm_name: &str,
    bag: &SamlStateBag,
    idp: &IdpConfig,
) -> Option<Response> {
    match error {
        IdentityError::Saml(SamlError::UserIdMissing { .. }) if accepts_html(headers) => {
            let code = super::federation::link_error_code(error);
            let return_to = bag.return_to.as_deref();
            Some(super::federation::login_error(realm_name, code, return_to))
        }
        IdentityError::FederationInvalidState => {
            tracing::warn!(idp = %idp.name, "the provider's answer has an empty user ID");
            Some(login_failed(realm_name, bag))
        }
        _ => None,
    }
}

fn end_portal_round(
    headers: &axum::http::HeaderMap,
    idp: &IdpId,
    mut response: Response,
) -> Response {
    if portal_round_running(headers, idp) {
        super::handlers::append_cookie(&mut response, &portal_cookie(idp, "", 0));
    }
    response
}

fn login_failed(realm_name: &str, bag: &SamlStateBag) -> Response {
    super::federation::login_error(realm_name, "federation_failed", bag.return_to.as_deref())
}

async fn begun_sign_in(
    state: &WebState,
    caller: &IdentityFacade,
    realm: &RealmId,
    relay: &str,
    saml_response: &str,
) -> Result<(Vec<u8>, SamlStateBag, IdpConfig), (Response, Option<String>)> {
    let xml = match parse_post_form_saml(saml_response) {
        Ok(b) => b,
        Err(e) => {
            audit_saml_failure(caller, realm, "parse", "").await;
            return Err((saml_endpoint_error(&e), None));
        }
    };
    let bag = match state.identity.take_saml_state(realm, relay).await {
        Ok(bag) => bag,
        Err(e) => {
            if e.is_refusal() {
                audit_saml_failure(caller, realm, "relay_state", "").await;
            }
            let refusal = saml_refusal(SamlError::InvalidAuthnRequest {
                reason: "unknown RelayState".to_string(),
            });
            return Err((refusal, None));
        }
    };

    let idp_cfg = match state.identity.get_idp(realm, &bag.idp_id).await {
        Ok(Some(idp_cfg)) if idp_cfg.kind == IdpKind::Saml => idp_cfg,
        Ok(_) => {
            audit_saml_failure(caller, realm, "unknown_idp", "").await;
            return Err((saml_refusal(SamlError::UnknownIdp), bag.return_to));
        }
        Err(_) => return Err((saml_refusal(SamlError::UnknownIdp), bag.return_to)),
    };
    Ok((xml, bag, idp_cfg))
}

fn warn_about_certificates(idp: &IdpConfig, now: crate::core::Timestamp) {
    for notice in certificate_expiry_notices(idp.client_secret.expose_secret(), now) {
        tracing::warn!(idp = %idp.name, "{notice}; the sign-in was accepted");
    }
}

fn saml_idp_config(
    idp_cfg: &crate::identity::federation::IdpConfig,
) -> crate::identity::federation::saml::SamlIdpConfig {
    crate::identity::federation::saml::SamlIdpConfig {
        idp_id: idp_cfg.id.clone(),
        name: idp_cfg.name.clone(),
        entity_id: idp_cfg.issuer.clone(),
        sso_url: idp_cfg.authorization_endpoint.clone(),
        slo_url: idp_cfg.userinfo_endpoint.clone(),
        idp_certificates_pem: crate::identity::federation::saml::split_pem_certificates(
            idp_cfg.client_secret.expose_secret(),
        ),
        sign_authn_requests: idp_cfg.sign_authn_requests,
        want_assertions_signed: idp_cfg.want_assertions_signed,
        trust_asserted_email: idp_cfg.trust_asserted_email,
        attribute_map: idp_cfg.claim_mappings.clone(),
    }
}

fn refused_by_provider(xml: &[u8], idp: &str) -> Option<&'static str> {
    let refusal = parse_response(xml).ok()?.refusal()?;
    tracing::warn!(idp, error = %refusal, "SAML sign-in refused");
    Some(refusal.category())
}

async fn accept_saml_assertion(
    state: &Arc<WebState>,
    caller: &IdentityFacade,
    headers: &axum::http::HeaderMap,
    peer_addr: std::net::SocketAddr,
    realm: &RealmId,
    realm_name: &str,
    bag: &SamlStateBag,
    idp: &IdpConfig,
    identity: crate::identity::federation::ExternalIdentity,
    assertion: crate::identity::federation::saml::Assertion,
    now: crate::core::Timestamp,
) -> Response {
    if let Err(response) = consume_saml_assertion(caller, realm, bag, &assertion, now).await {
        return response;
    }

    let return_to = bag
        .return_to
        .as_deref()
        .and_then(|u| validate_return_to(u, state.allowed_return_to_origins()))
        .unwrap_or_else(|| "/ui/account".to_string());

    if bag
        .fresh
        .is_some_and(|fresh| !fresh.met_by(identity.authenticated_at, idp.leeway_seconds, now))
    {
        tracing::warn!(idp = %idp.name, "the provider did not confirm a new sign-in");
        audit_saml_failure(caller, realm, "not_fresh", &assertion.id).await;
        return super::federation::login_error(
            realm_name,
            "federation_not_fresh",
            Some(&return_to),
        );
    }

    let service = super::federation::build_service(state, realm_name);
    let link_mode = match super::federation::link_mode(state, realm).await {
        Ok(mode) => mode,
        Err(answer) => return answer,
    };
    let external_sub = identity.external_sub.clone();
    let fed_outcome = match service.resolve_identity(realm, identity, link_mode, &return_to, now) {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = %e, "SAML identity resolution failed");
            if e.is_refusal() {
                audit_saml_failure(caller, realm, "link", &assertion.id).await;
            }
            let code = super::federation::link_error_code(&e);
            return super::federation::login_error(realm_name, code, Some(&return_to));
        }
    };

    let secure = state.is_secure_request(headers);
    let client = super::federation::client_since(state, headers, peer_addr, bag.replaces.as_ref());
    let response = super::federation::complete_federation_outcome(
        state,
        headers,
        &client,
        realm,
        realm_name,
        &bag.idp_id,
        fed_outcome,
        &return_to,
        secure,
    )
    .await;

    if let Some(refused) = super::federation::refusal(&response) {
        audit_saml_failure(caller, realm, refused.reason, &assertion.id).await;
    } else if issued_session_cookie(&response) {
        let user = state
            .identity
            .find_user_by_external_identity(realm, &bag.idp_id, &external_sub)
            .await;
        let user = (user.ok().flatten(), external_sub.as_str());
        audit_saml_completed(state, realm, user, &assertion.id, &idp.name);
    } else if response.status().is_redirection() {
        tracing::info!(
            assertion_id = %assertion.id,
            "SAML assertion accepted; login pending a further step"
        );
    } else if !response.status().is_server_error() {
        audit_saml_failure(caller, realm, "session", &assertion.id).await;
    }
    response
}

async fn consume_saml_assertion(
    caller: &IdentityFacade,
    realm: &RealmId,
    bag: &SamlStateBag,
    assertion: &crate::identity::federation::saml::Assertion,
    now: crate::core::Timestamp,
) -> Result<(), Response> {
    let sentinel_expiry_secs = assertion
        .not_on_or_after
        .map_or(now.as_micros() / 1_000_000, |noa| {
            noa.as_micros() / 1_000_000
        })
        .saturating_add(SAML_ASSERTION_SENTINEL_SKEW_SECS);
    if let Err(e) = caller
        .mark_saml_assertion_consumed(realm, &bag.idp_id, &assertion.id, sentinel_expiry_secs)
        .await
    {
        if !e.is_refusal() {
            tracing::error!(error = %e, "the SAML assertion could not be marked as used");
            return Err(saml_endpoint_error(&e));
        }
        audit_saml_failure(caller, realm, "replay", &assertion.id).await;
        return Err(saml_refusal(SamlError::Replay));
    }
    Ok(())
}

fn audit_saml_completed(
    state: &WebState,
    realm: &RealmId,
    (user, external_sub): (Option<crate::core::UserId>, &str),
    assertion_id: &str,
    idp_name: &str,
) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user.map_or_else(|| "unknown".to_string(), |user| user.as_uuid().to_string()),
            action: AuditAction::SamlLoginCompleted,
            resource_type: "saml".to_string(),
            resource_id: assertion_id.to_owned(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "idp": idp_name, "external_sub": external_sub }),
            )),
        },
    );
}

async fn audit_saml_failure(
    caller: &IdentityFacade,
    realm: &RealmId,
    reason: &str,
    assertion_id: &str,
) {
    caller
        .record_provider_sign_in(&CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "anonymous".to_string(),
            action: AuditAction::SamlLoginFailed,
            resource_type: "saml".to_string(),
            resource_id: assertion_id.to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "reason": reason }),
            )),
        })
        .await;
}

async fn reject_saml_response(
    caller: &IdentityFacade,
    realm: &RealmId,
    error: &IdentityError,
) -> Response {
    let reason = match &error {
        crate::identity::IdentityError::Saml(ref e) => e.category(),
        _ => "parse",
    };
    tracing::warn!(%reason, error = %error, "SAML response rejected");
    audit_saml_failure(caller, realm, reason, "").await;
    if matches!(error, IdentityError::Saml(_)) {
        saml_endpoint_error(error)
    } else {
        saml_refusal(SamlError::Parse {
            reason: "SAML response rejected".to_string(),
        })
    }
}

#[derive(Deserialize)]
pub struct SpBeginQuery {
    pub idp: String,
    #[serde(default)]
    pub return_to: Option<String>,
}

pub async fn sp_begin(
    State(state): State<Arc<WebState>>,
    AxumPath(realm_name): AxumPath<String>,
    headers: axum::http::HeaderMap,
    Query(q): Query<SpBeginQuery>,
) -> Response {
    let realm = match resolve_realm(&state, &realm_name).await {
        Ok(realm) => realm,
        Err(e) => return unknown_realm(&headers, &e),
    };
    let return_to = q.return_to.as_deref();
    let connector = state.identity.get_idp_by_name(&realm, &q.idp).await;
    let answer = match connector {
        Ok(Some(idp)) if idp.kind == IdpKind::Saml => {
            begin_sign_in(&state, &headers, &realm, &realm_name, &idp, return_to).await
        }
        _ => saml_refusal(SamlError::UnknownIdp),
    };
    for_browser(&headers, &realm_name, return_to, answer)
}

const PORTAL_COOKIE: &str = "hearth_saml_portal";
const PORTAL_ROUND_SECS: u32 = 60;

fn portal_cookie(connector: &IdpId, value: &str, max_age_secs: u32) -> String {
    let same_site = super::federation::SAME_SITE_CROSS_SITE_POST;
    let name = portal_cookie_name(connector);
    format!("{name}={value}; HttpOnly; Path=/; SameSite={same_site}; Max-Age={max_age_secs}")
}

fn portal_cookie_name(connector: &IdpId) -> String {
    format!("{PORTAL_COOKIE}_{}", connector.as_uuid().simple())
}

fn portal_round_running(headers: &axum::http::HeaderMap, connector: &IdpId) -> bool {
    super::auth::cookie_value_from_headers(headers, &portal_cookie_name(connector)).is_some()
}

async fn begin_from_portal(
    state: &WebState,
    caller: &IdentityFacade,
    headers: &axum::http::HeaderMap,
    realm: &RealmId,
    realm_name: &str,
    saml_response: &str,
) -> Response {
    let refuse = |reason: &str| {
        tracing::warn!(%reason, "SAML response refused");
        saml_refusal(SamlError::InvalidAuthnRequest {
            reason: reason.to_string(),
        })
    };
    let Some(connector) = portal_connector(state, realm, saml_response).await else {
        audit_saml_failure(caller, realm, "browser", "").await;
        return refuse("the sign-in did not begin in this browser");
    };
    if portal_round_running(headers, &connector.id) {
        audit_saml_failure(caller, realm, "portal_repeated", "").await;
        return refuse("the provider answered a sign-in request with another portal message");
    }
    let mut response = begin_sign_in(state, headers, realm, realm_name, &connector, None).await;
    if response.status().is_redirection() {
        super::handlers::append_cookie(
            &mut response,
            &portal_cookie(&connector.id, "1", PORTAL_ROUND_SECS),
        );
    }
    response
}

async fn portal_connector(
    state: &WebState,
    realm: &RealmId,
    saml_response: &str,
) -> Option<IdpConfig> {
    let mut connectors = state.identity.list_idps(realm).await.ok()?;
    connectors.retain(|idp| idp.kind == IdpKind::Saml && idp.portal_sign_in);
    if connectors.is_empty() {
        return None;
    }
    let message = parse_response(&parse_post_form_saml(saml_response).ok()?).ok()?;
    if message.in_response_to.is_some() {
        return None;
    }
    let issuer = if message.issuer.is_empty() {
        &message.assertions.first()?.issuer
    } else {
        &message.issuer
    };
    connectors.retain(|idp| idp.issuer == *issuer);
    match connectors.len() {
        1 => connectors.pop(),
        _ => None,
    }
}

pub(super) async fn begin_sign_in(
    state: &WebState,
    headers: &axum::http::HeaderMap,
    realm: &RealmId,
    realm_name: &str,
    idp_cfg: &IdpConfig,
    return_to: Option<&str>,
) -> Response {
    if !super::federation::providers_allowed(state, realm).await {
        return super::federation::login_error(realm_name, "federation_not_allowed", return_to);
    }
    let Some(realm_url) = realm_base_url_from_headers(state, headers, realm_name) else {
        return saml_origin_unconfigured();
    };
    let sp_entity_id = realm_url.clone();
    let acs_url = format!("{realm_url}/federation/saml/acs");

    let signing_key = if idp_cfg.sign_authn_requests {
        match state
            .identity
            .get_or_create_saml_signing_key(realm, &sp_entity_id)
            .await
        {
            Ok(key) => Some(key),
            Err(error) => return saml_key_unavailable(&error),
        }
    } else {
        None
    };

    let req_id = format!("_h{}", uuid::Uuid::new_v4().simple());
    let state_token = crate::core::random_secret_hex();
    let now = state.clock.now();

    let validated_return_to =
        return_to.and_then(|u| validate_return_to(u, state.allowed_return_to_origins()));
    let fresh = super::federation::fresh_sign_in(
        state,
        headers,
        realm,
        validated_return_to.as_deref(),
        now,
    );

    let authn_xml = build_authn_request_xml(&BuildAuthnRequestParams {
        id: &req_id,
        destination: &idp_cfg.authorization_endpoint,
        issuer: &sp_entity_id,
        acs_url: &acs_url,
        issue_instant: now,
        nameid_format: Some(SamlNameIdFormat::EmailAddress.as_uri()),
        force_authn: fresh.is_some(),
    });

    let bag = SamlStateBag {
        token: state_token.clone(),
        request_id: req_id.clone(),
        realm_id: realm.clone(),
        idp_id: idp_cfg.id.clone(),
        return_to: validated_return_to,
        created_at: now,
        fresh,
        replaces: super::auth::session_in_cookie(headers, &state.cookie_secret),
    };
    if state.identity.put_saml_state(&bag).await.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "state persist failed").into_response();
    }

    let Ok(url) = build_redirect_url(
        &idp_cfg.authorization_endpoint,
        "SAMLRequest",
        authn_xml.as_bytes(),
        Some(&state_token),
        signing_key.as_deref(),
    ) else {
        return saml_refusal(SamlError::InvalidAuthnRequest {
            reason: "redirect build failed".to_string(),
        });
    };

    state
        .identity
        .record_provider_sign_in(&CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "anonymous".to_string(),
            action: AuditAction::SamlLoginInitiated,
            resource_type: "saml".to_string(),
            resource_id: req_id,
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "idp": idp_cfg.name }),
            )),
        })
        .await;

    super::federation::redirect_bound_to_browser(
        state,
        headers,
        &url,
        &state_token,
        super::federation::SAME_SITE_CROSS_SITE_POST,
    )
}

async fn resolve_realm(state: &WebState, realm_name: &str) -> Result<RealmId, IdentityError> {
    state
        .identity
        .get_realm_by_name(realm_name)
        .await?
        .map(|r| r.id().clone())
        .ok_or(IdentityError::RealmNotFound)
}

fn issued_session_cookie(response: &Response) -> bool {
    let prefix = format!("{}=", super::auth::SESSION_COOKIE);
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|c| c.starts_with(&prefix) && !c.contains("Max-Age=0"))
}

fn unknown_realm(headers: &axum::http::HeaderMap, error: &IdentityError) -> Response {
    if accepts_html(headers) && matches!(error, IdentityError::RealmNotFound) {
        return super::handlers_common::not_found("Realm not found");
    }
    saml_endpoint_error(error)
}

pub(super) fn for_browser(
    headers: &axum::http::HeaderMap,
    realm_name: &str,
    return_to: Option<&str>,
    answer: Response,
) -> Response {
    let failed = answer.status().is_client_error() || answer.status().is_server_error();
    let is_page = answer
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"text/html"));
    if !failed || is_page || !accepts_html(headers) {
        return answer;
    }
    super::federation::login_error(realm_name, "federation_failed", return_to)
}

fn saml_endpoint_error(err: &IdentityError) -> Response {
    crate::protocol::http::identity_error_to_response(err).into_response()
}

fn saml_refusal(err: SamlError) -> Response {
    saml_endpoint_error(&IdentityError::Saml(err))
}

fn saml_key_unavailable(error: &IdentityError) -> Response {
    tracing::error!(%error, "the realm's SAML signing key is not available");
    saml_endpoint_error(error)
}

fn saml_origin_unconfigured() -> Response {
    tracing::warn!(
        "SAML endpoint refused: neither `onboarding.base_url` nor `oidc.issuer` is \
         configured, and the request Host is not loopback. SAML audience and \
         destination validation must be anchored to a configured absolute URL."
    );
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "SAML is not configured: set `onboarding.base_url` (or `oidc.issuer`) to this \
         server's public URL",
    )
        .into_response()
}

fn trusted_base_url(state: &WebState, headers: &axum::http::HeaderMap) -> Option<String> {
    let cfg = state.config.as_ref();
    let onboarding = cfg.and_then(|c| c.onboarding.base_url.as_deref());
    let issuer = cfg.and_then(|c| c.oidc.issuer.as_deref());
    trusted_origin(configured_public_origin(onboarding, issuer), headers)
}

fn configured_public_origin<'a>(
    onboarding_base_url: Option<&'a str>,
    oidc_issuer: Option<&'a str>,
) -> Option<&'a str> {
    onboarding_base_url
        .filter(|u| !u.trim().is_empty())
        .or_else(|| oidc_issuer.filter(|u| !u.trim().is_empty()))
}

fn trusted_origin(
    configured_base_url: Option<&str>,
    headers: &axum::http::HeaderMap,
) -> Option<String> {
    if let Some(u) = configured_base_url {
        return Some(u.trim_end_matches('/').to_string());
    }
    loopback_base_url_from_host(headers)
}

fn loopback_base_url_from_host(headers: &axum::http::HeaderMap) -> Option<String> {
    let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) else {
        return Some("http://localhost:8420".to_string());
    };
    let hostname = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    if matches!(hostname, "localhost" | "127.0.0.1" | "::1") {
        Some(format!("http://{host}"))
    } else {
        None
    }
}

pub(super) fn realm_base_url_from_headers(
    state: &WebState,
    headers: &axum::http::HeaderMap,
    realm_name: &str,
) -> Option<String> {
    trusted_base_url(state, headers).map(|base| format!("{base}/ui/realms/{realm_name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    fn headers_with_host(host: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("host", host.parse().expect("host header"));
        h
    }

    #[test]
    fn trusted_origin_ignores_spoofed_host_when_configured() {
        let headers = headers_with_host("evil.attacker.example");
        let origin = trusted_origin(Some("https://auth.company.example/"), &headers)
            .expect("a configured origin always resolves");
        assert_eq!(origin, "https://auth.company.example");
        assert!(
            !origin.contains("attacker"),
            "spoofed Host must not leak into the trusted origin"
        );
    }

    #[test]
    fn trusted_origin_trims_trailing_slash_on_config() {
        let headers = headers_with_host("ignored.example");
        assert_eq!(
            trusted_origin(Some("https://auth.company.example/"), &headers).as_deref(),
            Some("https://auth.company.example")
        );
    }

    #[test]
    fn trusted_origin_never_reads_x_forwarded_host() {
        let mut headers = headers_with_host("localhost:8420");
        headers.insert(
            "x-forwarded-host",
            "evil.attacker.example".parse().expect("xfh header"),
        );
        headers.insert("x-forwarded-proto", "https".parse().expect("xfp header"));
        let origin = trusted_origin(None, &headers);
        assert_eq!(
            origin.as_deref(),
            Some("http://localhost:8420"),
            "X-Forwarded-Host / -Proto must not steer the SAML origin"
        );
    }

    #[test]
    fn metadata_origin_refuses_a_spoofed_forwarded_host() {
        let mut headers = headers_with_host("auth.company.example");
        headers.insert(
            "x-forwarded-host",
            "evil.attacker.example".parse().expect("xfh header"),
        );
        headers.insert("x-forwarded-proto", "https".parse().expect("xfp header"));
        assert_eq!(
            trusted_origin(None, &headers),
            None,
            "SAML metadata must not derive entityID or the SSO/SLO URLs from X-Forwarded-Host"
        );
    }

    #[test]
    fn trusted_origin_refuses_unconfigured_non_loopback_host() {
        let headers = headers_with_host("auth.company.example");
        assert_eq!(
            trusted_origin(None, &headers),
            None,
            "an unconfigured deployment must refuse to anchor SAML to the Host header"
        );
    }

    #[test]
    fn trusted_origin_defaults_to_loopback_when_host_absent() {
        assert_eq!(
            trusted_origin(None, &HeaderMap::new()).as_deref(),
            Some("http://localhost:8420")
        );
    }

    #[test]
    fn trusted_origin_falls_back_to_loopback_host_when_unconfigured() {
        for host in ["localhost:8420", "127.0.0.1:8420", "[::1]:8420"] {
            let headers = headers_with_host(host);
            assert_eq!(
                trusted_origin(None, &headers).as_deref(),
                Some(format!("http://{host}").as_str()),
                "loopback host {host} must be usable in the dev fallback"
            );
        }
    }

    fn response_with_cookies(cookies: &[&str]) -> Response {
        let mut resp = StatusCode::SEE_OTHER.into_response();
        for c in cookies {
            resp.headers_mut().append(
                header::SET_COOKIE,
                axum::http::HeaderValue::from_str(c).expect("cookie header"),
            );
        }
        resp
    }

    #[test]
    fn issued_session_cookie_sees_a_real_login_cookie() {
        let resp =
            response_with_cookies(&["hearth_ui_session=abc.def; HttpOnly; Path=/ui; SameSite=Lax"]);
        assert!(
            issued_session_cookie(&resp),
            "a Set-Cookie for the session cookie must count as a completed login"
        );
    }

    #[test]
    fn issued_session_cookie_refuses_the_confirm_link_hop() {
        let resp = response_with_cookies(&[
            "hearth_ui_fed_confirm=tkt.mac; HttpOnly; Path=/ui; SameSite=Lax; Max-Age=600",
        ]);
        assert!(
            !issued_session_cookie(&resp),
            "a confirm-to-link ticket cookie is not a session"
        );
    }

    #[test]
    fn issued_session_cookie_refuses_a_cleared_session_cookie() {
        let resp = response_with_cookies(&[
            "hearth_ui_session=; HttpOnly; Path=/ui; SameSite=Lax; Max-Age=0",
        ]);
        assert!(
            !issued_session_cookie(&resp),
            "an expiring session cookie must not count as a completed login"
        );
    }

    #[test]
    fn issued_session_cookie_refuses_a_bare_redirect() {
        assert!(
            !issued_session_cookie(&response_with_cookies(&[])),
            "a redirect carrying no cookie authenticates nobody"
        );
    }

    #[test]
    fn issued_session_cookie_refuses_a_name_prefixed_cookie() {
        let resp =
            response_with_cookies(&["hearth_ui_session_hint=1; HttpOnly; Path=/ui; SameSite=Lax"]);
        assert!(
            !issued_session_cookie(&resp),
            "only the session cookie itself proves a session was issued"
        );
    }

    #[test]
    fn configured_public_origin_prefers_onboarding_then_issuer() {
        assert_eq!(
            configured_public_origin(Some("https://a.example"), Some("https://b.example")),
            Some("https://a.example")
        );
        assert_eq!(
            configured_public_origin(None, Some("https://b.example")),
            Some("https://b.example")
        );
        assert_eq!(configured_public_origin(None, None), None);
        assert_eq!(configured_public_origin(Some(""), None), None);
    }
}
