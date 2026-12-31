use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{IdpId, RealmId, SessionId, Timestamp, UserId};
use crate::identity::federation::http::provider_text;
use crate::identity::federation::oidc::USER_ID_MISSING;
use crate::identity::federation::saml::SamlError;
use crate::identity::federation::{
    compute_federation_state_mac, placeholder_address, verify_federation_state_mac,
    ExternalIdentity, FederatedAddress, FederationOutcome, FederationService, FreshSignIn, IdpKind,
    LinkMode,
};
use crate::identity::{CreateUserRequest, IdentityError, RealmStatus, UserStatus};
use crate::identity::{ProviderSignIn, SessionContext, SignedIn};
use crate::protocol::client_info::PeerAddr;

use super::auth;
use super::confirm_link::confirm_link_redirect;
use super::handlers_common;
use super::realm_resolver::{self, Unresolved};
use super::WebState;
use crate::abuse::redirect::validate_return_to;

const FED_BIND_COOKIE: &str = "hearth_fed_bind";
const FED_BIND_COOKIE_HTTPS: &str = "__Host-hearth_fed_bind";

fn bind_cookie_name(state: &WebState, headers: &HeaderMap) -> &'static str {
    if state.is_secure_request(headers) {
        FED_BIND_COOKIE_HTTPS
    } else {
        FED_BIND_COOKIE
    }
}

fn cleared_bind_cookie(state: &WebState, headers: &HeaderMap) -> String {
    let name = bind_cookie_name(state, headers);
    let secure = if state.is_secure_request(headers) {
        "; Secure"
    } else {
        ""
    };
    format!("{name}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0{secure}")
}
const REFUSED_COPY: &str = "This sign-in could not be completed. If you already have an account \
     here, sign in the way you did before. If not, ask an administrator to add you.";
pub(super) const SAME_SITE_CROSS_SITE_POST: &str = "None; Secure";

#[derive(Debug, Deserialize)]
pub struct BeginQuery {
    pub idp: String,
    #[serde(default)]
    pub return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub state: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
    #[serde(default)]
    pub iss: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CallbackForm {
    pub state: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
}

pub async fn begin_scoped(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Path(realm_name): Path<String>,
    Query(q): Query<BeginQuery>,
) -> Response {
    let (realm_id, realm_name) =
        match realm_resolver::resolve(state.as_ref(), Some(&realm_name)).await {
            Ok(r) => (r.id().clone(), r.name().to_string()),
            Err(Unresolved::NotFound) => return handlers_common::not_found("Realm not found"),
            Err(Unresolved::MustChoose(_)) => {
                return handlers_common::bad_request("Realm not specified")
            }
            Err(Unresolved::Storage(e)) => return handlers_common::lookup_failed(&e),
        };
    begin_impl(state, &headers, realm_id, &realm_name, q).await
}

pub async fn begin(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(q): Query<BeginQuery>,
) -> Response {
    let (realm_id, realm_name) = match realm_resolver::resolve(state.as_ref(), None).await {
        Ok(r) => (r.id().clone(), r.name().to_string()),
        Err(Unresolved::NotFound) => return handlers_common::not_found("Realm not found"),
        Err(Unresolved::MustChoose(_)) => {
            return handlers_common::bad_request("Realm not specified")
        }
        Err(Unresolved::Storage(e)) => return handlers_common::lookup_failed(&e),
    };
    begin_impl(state, &headers, realm_id, &realm_name, q).await
}

async fn begin_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    realm_id: RealmId,
    realm_name: &str,
    q: BeginQuery,
) -> Response {
    if !providers_allowed(&state, &realm_id).await {
        return login_error(realm_name, "federation_not_allowed", q.return_to.as_deref());
    }
    let now = state.clock.now();
    let mut github = false;
    if let Ok(Some(cfg)) = state.identity.get_idp_by_name(&realm_id, &q.idp).await {
        if cfg.kind == IdpKind::Saml {
            let return_to = q.return_to.as_deref();
            let answer =
                super::saml::begin_sign_in(&state, headers, &realm_id, realm_name, &cfg, return_to)
                    .await;
            return super::saml::for_browser(headers, realm_name, return_to, answer);
        }
        github = cfg.kind == IdpKind::GitHub;
    }
    let service = build_service(&state, realm_name);
    let return_to_raw = q.return_to.as_deref().unwrap_or("/ui/account");
    let return_to = validate_return_to(return_to_raw, state.allowed_return_to_origins())
        .unwrap_or_else(|| "/ui/account".to_string());
    let fresh = fresh_sign_in(&state, headers, &realm_id, q.return_to.as_deref(), now);
    if github && fresh.is_some_and(|fresh| fresh.required) {
        return login_error(realm_name, "federation_cannot_confirm", Some(&return_to));
    }
    let replaces = auth::session_in_cookie(headers, &state.cookie_secret);
    match service.begin(&realm_id, &q.idp, &return_to, fresh, replaces, now) {
        Ok((url, state_token)) => {
            audit_federation_started(&state, &realm_id, &q.idp).await;
            let secure = state.is_secure_request(headers);
            let same_site = if uses_form_post_callback(&state, &realm_id, &q.idp).await {
                SAME_SITE_CROSS_SITE_POST
            } else if secure {
                "Lax; Secure"
            } else {
                "Lax"
            };
            redirect_bound_to_browser(&state, headers, url.as_str(), &state_token, same_site)
        }
        Err(IdentityError::FederationUnknownConnector) => {
            handlers_common::not_found("Connector not found")
        }
        Err(e) => {
            tracing::warn!(error = %e, "federation begin failed");
            handlers_common::server_error()
        }
    }
}

pub(super) fn fresh_sign_in(
    state: &WebState,
    headers: &HeaderMap,
    realm_id: &RealmId,
    return_to: Option<&str>,
    now: Timestamp,
) -> Option<FreshSignIn> {
    let demand = |max_age_secs, required| FreshSignIn {
        max_age_secs,
        asked_at: now,
        required,
    };
    let return_to = return_to?;
    let set_up = super::reauthentication::waits_for_set_up(return_to);
    if let Some(max_age) = super::reauthentication::demanded_by(return_to) {
        return Some(demand(if set_up { 0 } else { max_age }, true));
    }
    if set_up {
        return Some(demand(0, false));
    }
    if !return_to.starts_with("/ui/") || return_to.contains("/oauth/authorize") {
        return None;
    }
    auth::open_session_in_cookie(state, headers, realm_id)
        .filter(|session| !SignedIn::from(session).is_recent(now))
        .map(|_| demand(0, false))
}

pub(super) async fn providers_allowed(state: &WebState, realm_id: &RealmId) -> bool {
    let realm = state.identity.get_realm(realm_id).await;
    matches!(realm, Ok(Some(realm)) if realm.config().allows_auth_method("federation"))
}

pub(super) fn redirect_bound_to_browser(
    state: &WebState,
    headers: &HeaderMap,
    url: &str,
    state_token: &str,
    same_site: &str,
) -> Response {
    let name = bind_cookie_name(state, headers);
    let bind_mac = compute_federation_state_mac(cookie_secret_32(state), state_token);
    let bind_cookie =
        format!("{name}={bind_mac}; HttpOnly; Path=/; SameSite={same_site}; Max-Age=600");
    let mut response = Redirect::to(url).into_response();
    super::handlers::append_cookie(&mut response, &bind_cookie);
    response
}

pub(super) fn began_in_this_browser(
    state: &WebState,
    headers: &HeaderMap,
    state_token: &str,
) -> bool {
    auth::cookie_value_from_headers(headers, bind_cookie_name(state, headers))
        .is_some_and(|mac| verify_federation_state_mac(cookie_secret_32(state), state_token, mac))
}

pub async fn callback_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Path((realm_name, idp_name)): Path<(String, String)>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let (realm_id, realm_name) =
        match realm_resolver::resolve(state.as_ref(), Some(&realm_name)).await {
            Ok(r) => (r.id().clone(), r.name().to_string()),
            Err(Unresolved::NotFound) => return handlers_common::not_found("Realm not found"),
            Err(Unresolved::MustChoose(_)) => {
                return handlers_common::bad_request("Realm not specified")
            }
            Err(Unresolved::Storage(e)) => return handlers_common::lookup_failed(&e),
        };
    let answer = callback_impl(
        Arc::clone(&state),
        &headers,
        peer_addr,
        realm_id,
        &realm_name,
        &idp_name,
        q.state,
        q.code,
        q.error.map(|error| (error, q.error_description)),
        q.iss,
        None,
    )
    .await;
    recorded(&state, &headers, peer_addr, answer).await
}

pub async fn callback_scoped_post(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Path((realm_name, idp_name)): Path<(String, String)>,
    Form(f): Form<CallbackForm>,
) -> Response {
    let (realm_id, realm_name) =
        match realm_resolver::resolve(state.as_ref(), Some(&realm_name)).await {
            Ok(r) => (r.id().clone(), r.name().to_string()),
            Err(Unresolved::NotFound) => return handlers_common::not_found("Realm not found"),
            Err(Unresolved::MustChoose(_)) => {
                return handlers_common::bad_request("Realm not specified")
            }
            Err(Unresolved::Storage(e)) => return handlers_common::lookup_failed(&e),
        };
    let answer = callback_impl(
        Arc::clone(&state),
        &headers,
        peer_addr,
        realm_id,
        &realm_name,
        &idp_name,
        f.state,
        f.code,
        f.error.map(|error| (error, f.error_description)),
        f.iss,
        f.user,
    )
    .await;
    recorded(&state, &headers, peer_addr, answer).await
}

async fn callback_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    realm_id: RealmId,
    realm_name: &str,
    idp_name: &str,
    state_token: String,
    code: Option<String>,
    error: Option<(String, Option<String>)>,
    iss: Option<String>,
    user_json: Option<String>,
) -> Response {
    let begun_here = began_in_this_browser(&state, headers, &state_token);
    if let Some((error, description)) = error {
        let begun = if begun_here {
            tracing::warn!(
                realm = realm_name,
                idp = idp_name,
                error = %provider_text(&error, description.as_deref()),
                "the provider sent the user back without a sign-in"
            );
            state
                .identity
                .take_federation_state(&realm_id, &state_token)
                .await
                .ok()
        } else {
            None
        };
        let return_to = begun.as_ref().map(|bag| bag.return_to.as_str());
        let answer = login_error(realm_name, "federation_denied", return_to);
        let reason = if error == "access_denied" {
            "denied"
        } else {
            "provider_refused"
        };
        return refused(&realm_id, reason, answer);
    }

    let secure = state.is_secure_request(headers);

    if !begun_here {
        tracing::warn!("federation callback: missing or invalid state-binding cookie (A-48)");
        let answer = login_error(realm_name, "federation_failed", None);
        return refused(&realm_id, "browser", answer);
    }
    let Some(code) = code else {
        return refused(
            &realm_id,
            "parse",
            handlers_common::bad_request("Missing code"),
        );
    };
    let service = build_service(&state, realm_name);
    let link_mode = match link_mode(&state, &realm_id).await {
        Ok(mode) => mode,
        Err(answer) => return answer,
    };
    let now = state.clock.now();
    let begun = state
        .identity
        .get_federation_state(&realm_id, &state_token)
        .await
        .ok();
    let login_error = |realm_name: &str, code: &str, return_to: Option<&str>| {
        let begun = begun.as_ref().map(|bag| bag.return_to.as_str());
        login_error(realm_name, code, return_to.or(begun))
    };
    let (bag, outcome) = match service
        .callback(
            &realm_id,
            idp_name,
            &state_token,
            &code,
            iss.as_deref(),
            link_mode,
            now,
            user_json.as_deref(),
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                realm = realm_name,
                idp = idp_name,
                error = %e,
                "federation callback failed"
            );
            let answer = login_error(realm_name, link_error_code(&e), None);
            let reason = match &e {
                IdentityError::FederationTokenVerificationFailed { reason, .. } => reason,
                IdentityError::FederationUpstreamError { .. } => "provider_error",
                IdentityError::FederationSignInNotFresh => "not_fresh",
                _ => "rejected",
            };
            return refused_by(&e, &realm_id, reason, answer);
        }
    };

    let client = client_since(&state, headers, peer_addr, bag.replaces.as_ref());
    complete_federation_outcome(
        &state,
        headers,
        &client,
        &realm_id,
        realm_name,
        &bag.idp_id,
        outcome,
        &bag.return_to,
        secure,
    )
    .await
}

#[derive(Clone)]
pub(super) struct RefusedSignIn {
    realm_id: RealmId,
    pub(super) reason: &'static str,
}

fn refused(realm_id: &RealmId, reason: &'static str, mut answer: Response) -> Response {
    answer.extensions_mut().insert(RefusedSignIn {
        realm_id: realm_id.clone(),
        reason,
    });
    answer
}

pub(super) fn refused_by(
    error: &IdentityError,
    realm_id: &RealmId,
    reason: &'static str,
    answer: Response,
) -> Response {
    if error.is_refusal() {
        refused(realm_id, reason, answer)
    } else {
        answer
    }
}

pub(super) fn refusal(answer: &Response) -> Option<&RefusedSignIn> {
    answer.extensions().get()
}

pub(super) async fn recorded(
    state: &WebState,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    answer: Response,
) -> Response {
    if let Some(RefusedSignIn { realm_id, reason }) = refusal(&answer).cloned() {
        let context = super::required_action::client_context(state, headers, peer_addr);
        state
            .identity_for(&context)
            .record_failed_sign_in(&realm_id, None, "federation", reason)
            .await;
    }
    answer
}

pub(super) async fn inactive_realm(
    state: &WebState,
    realm_id: &RealmId,
    realm_name: &str,
) -> Option<Response> {
    match state.identity.get_realm(realm_id).await {
        Ok(Some(realm)) if realm.status() == RealmStatus::Active => None,
        Ok(Some(_)) => {
            let answer = login_error(realm_name, "federation_account_blocked", None);
            Some(refused(realm_id, "realm_suspended", answer))
        }
        _ => {
            tracing::warn!("federation: realm lookup failed after the upstream login");
            Some(handlers_common::server_error())
        }
    }
}

pub(super) async fn link_mode(state: &WebState, realm_id: &RealmId) -> Result<LinkMode, Response> {
    let Ok(Some(realm)) = state.identity.get_realm(realm_id).await else {
        tracing::warn!("federation: the realm's link mode could not be read");
        return Err(handlers_common::server_error());
    };
    let mode = realm.config().federation_link_mode;
    Ok(mode.unwrap_or(LinkMode::Confirm))
}

pub(super) fn login_error(realm_name: &str, code: &str, return_to: Option<&str>) -> Response {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.append_pair("error", code);
    if let Some(return_to) = return_to.and_then(auth::sanitize_return_to) {
        query.append_pair("return_to", &return_to);
    }
    let query = query.finish();
    Redirect::to(&format!("/ui/realms/{realm_name}/login?{query}")).into_response()
}

pub(super) fn link_error_code(error: &IdentityError) -> &'static str {
    match error {
        IdentityError::FederationAlreadyLinked => "fed_already_linked",
        IdentityError::FederationSignInNotFresh => "federation_not_fresh",
        IdentityError::AuthMethodNotAllowed { .. } => "federation_not_allowed",
        IdentityError::Unauthorized
        | IdentityError::RealmSuspended
        | IdentityError::UserNotVerified => "federation_account_blocked",
        IdentityError::Saml(SamlError::UserIdMissing { .. })
        | IdentityError::FederationTokenVerificationFailed {
            reason: USER_ID_MISSING,
            ..
        } => "federation_no_user_id",
        _ => "federation_failed",
    }
}

pub(super) fn client_since(
    state: &WebState,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    begun_under: Option<&(SessionId, RealmId)>,
) -> SessionContext {
    let client = super::required_action::client_context(state, headers, peer_addr);
    SessionContext {
        replaces: client.replaces.or_else(|| begun_under.cloned()),
        ..client
    }
}

pub(super) async fn complete_federation_outcome(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    client: &SessionContext,
    realm_id: &RealmId,
    realm_name: &str,
    bag_idp_id: &IdpId,
    outcome: FederationOutcome,
    return_to: &str,
    secure: bool,
) -> Response {
    if let Err(e) = state
        .identity
        .check_realm_network_policy(realm_id, client.ip_address.as_deref())
        .await
    {
        tracing::warn!(error = %e, "federation: refused by the realm's network policy");
        return login_error(realm_name, "fed_link_failed", Some(return_to));
    }
    if let Some(answer) = inactive_realm(state, realm_id, realm_name).await {
        return answer;
    }
    match outcome {
        FederationOutcome::ExistingUser(user_id, identity) => {
            sign_in_linked_user(
                state, headers, client, realm_id, realm_name, &user_id, &identity, None, return_to,
            )
            .await
        }
        FederationOutcome::AutoLinked(user_id, identity) => {
            sign_in_linked_user(
                state,
                headers,
                client,
                realm_id,
                realm_name,
                &user_id,
                &identity,
                Some("auto"),
                return_to,
            )
            .await
        }
        FederationOutcome::JitProvision(identity) => {
            provision_jit_user_and_login(
                state, headers, client, realm_id, realm_name, bag_idp_id, &identity, return_to,
            )
            .await
        }
        FederationOutcome::ConfirmLinkRequired(ticket) => {
            confirm_link_redirect(state, realm_name, &ticket, secure).await
        }
    }
}

pub(super) fn provider_sign_in(identity: &ExternalIdentity) -> ProviderSignIn {
    ProviderSignIn::new(&identity.idp_id, identity.session_until)
        .authenticated(identity.authenticated_at)
}

async fn sign_in_linked_user(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    client: &SessionContext,
    realm_id: &RealmId,
    realm_name: &str,
    user_id: &UserId,
    identity: &ExternalIdentity,
    just_linked: Option<&str>,
    return_to: &str,
) -> Response {
    if let Some(how) = just_linked {
        audit_federation_linked(
            state,
            realm_id,
            &identity.idp_id,
            user_id,
            how,
            &identity.external_sub,
        );
    }
    if let Some(user) = waiting_user(state, realm_id, user_id) {
        return verify_address_first(
            state, headers, realm_id, realm_name, &user, identity, return_to,
        )
        .await;
    }
    let first_time = just_linked.is_some();
    if first_time {
        mail_link_made(state, realm_id, user_id).await;
    }
    let link = (provider_sign_in(identity), first_time);
    complete_login(state, headers, client, realm_id, user_id, link, return_to).await
}

async fn provision_jit_user_and_login(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    client: &SessionContext,
    realm_id: &RealmId,
    realm_name: &str,
    bag_idp_id: &IdpId,
    identity: &ExternalIdentity,
    return_to: &str,
) -> Response {
    let link_mode = match link_mode(state, realm_id).await {
        Ok(mode) => mode,
        Err(answer) => return answer,
    };
    let email_taken = (link_mode == LinkMode::Disabled && identity.is_linkable_by_email())
        && match state.identity.get_user_by_email(realm_id, &identity.email) {
            Ok(existing) => existing.is_some(),
            Err(e) => {
                tracing::warn!(error = %e, "federation email collision lookup failed");
                return handlers_common::server_error();
            }
        };
    let synthetic = identity.email.is_empty() || email_taken;
    let email = if synthetic {
        placeholder_address(bag_idp_id)
    } else {
        identity.email.clone()
    };
    let display_name = jit_display_name(identity);
    let req = CreateUserRequest {
        email,
        display_name,
        first_name: identity.first_name.clone(),
        last_name: identity.last_name.clone(),
        attributes: BTreeMap::new(),
    };
    let address = match (synthetic, identity.email_verified) {
        (true, _) => FederatedAddress::Placeholder,
        (false, true) => FederatedAddress::Verified,
        (false, false) => FederatedAddress::Unverified,
    };
    let created = state
        .identity
        .provision_federated_user(realm_id, &req, identity, address)
        .await;
    let new_user = match created {
        Ok(u) => u,
        Err(e) => {
            return decide_again(
                state, headers, client, realm_id, realm_name, bag_idp_id, identity, return_to, &e,
            )
            .await;
        }
    };
    let external_sub = &identity.external_sub;
    audit_federation_jit(
        state,
        realm_id,
        &identity.idp_id,
        new_user.id(),
        external_sub,
    );
    audit_federation_linked(
        state,
        realm_id,
        &identity.idp_id,
        new_user.id(),
        "initial",
        external_sub,
    );
    if new_user.status() == UserStatus::PendingVerification {
        return verify_address_first(
            state, headers, realm_id, realm_name, &new_user, identity, return_to,
        )
        .await;
    }
    complete_login(
        state,
        headers,
        client,
        realm_id,
        new_user.id(),
        (provider_sign_in(identity), true),
        return_to,
    )
    .await
}

async fn decide_again(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    client: &SessionContext,
    realm_id: &RealmId,
    realm_name: &str,
    bag_idp_id: &IdpId,
    identity: &ExternalIdentity,
    return_to: &str,
    refusal: &IdentityError,
) -> Response {
    let link_mode = match link_mode(state, realm_id).await {
        Ok(mode) => mode,
        Err(answer) => return answer,
    };
    let decided = build_service(state, realm_name).resolve_identity(
        realm_id,
        identity.clone(),
        link_mode,
        return_to,
        state.clock.now(),
    );
    match decided {
        Ok(FederationOutcome::JitProvision(_)) => {
            let answer = refused_first_sign_in(
                state, headers, realm_id, realm_name, identity, return_to, refusal,
            )
            .await;
            refused_by(refusal, realm_id, "link", answer)
        }
        Ok(outcome) => {
            Box::pin(complete_federation_outcome(
                state,
                headers,
                client,
                realm_id,
                realm_name,
                bag_idp_id,
                outcome,
                return_to,
                state.is_secure_request(headers),
            ))
            .await
        }
        Err(e) => {
            tracing::warn!(error = %e, "federation: no account to sign in to");
            let answer = login_error(realm_name, link_error_code(&e), Some(return_to));
            refused_by(&e, realm_id, "link", answer)
        }
    }
}

async fn refused_first_sign_in(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm_id: &RealmId,
    realm_name: &str,
    identity: &ExternalIdentity,
    return_to: &str,
    refusal: &IdentityError,
) -> Response {
    let idp = &identity.idp_id;
    let unverified = !identity.email.is_empty() && !identity.email_verified;
    match refusal {
        IdentityError::RegistrationDisabled
        | IdentityError::RegistrationRequiresInvitation
        | IdentityError::RegistrationDomainNotAllowed { .. } => {
            let has_account = !identity.email.is_empty()
                && matches!(
                    state.identity.get_user_by_email(realm_id, &identity.email),
                    Ok(Some(_))
                );
            tracing::warn!(
                %idp,
                realm = realm_name,
                reason = %refusal,
                "federation: first sign-in refused: {}",
                refusal_hint(has_account, unverified)
            );
            handlers_common::sign_in_refused(realm_name, REFUSED_COPY)
        }
        IdentityError::DuplicateEmail | IdentityError::EmailReserved if unverified => {
            let hint = if matches!(refusal, IdentityError::DuplicateEmail) {
                refusal_hint(true, true)
            } else {
                "an account with this address was deleted, and the address stays blocked for 90 days"
            };
            tracing::warn!(
                %idp,
                realm = realm_name,
                reason = %refusal,
                "federation: no account created: {hint}"
            );
            let mail = if may_mail(state, realm_id, &identity.email, false).await {
                AddressMail::NotAccepted
            } else {
                AddressMail::Limit
            };
            await_email_verification(
                state,
                headers,
                realm_id,
                realm_name,
                &identity.email,
                mail,
                return_to,
            )
            .await
        }
        IdentityError::DuplicateEmail | IdentityError::EmailReserved => {
            tracing::warn!(%idp, realm = realm_name, reason = %refusal, "federation: no account created");
            handlers_common::sign_in_refused(realm_name, REFUSED_COPY)
        }
        e => {
            tracing::warn!(error = %e, "JIT user create failed");
            login_error(realm_name, link_error_code(e), Some(return_to))
        }
    }
}

fn refusal_hint(has_account: bool, unverified: bool) -> &'static str {
    match (has_account, unverified) {
        (true, true) => {
            "an account has this address, but the provider did not say that the address is \
             verified. For a SAML provider that you trust, set `trust_asserted_email: true`; an \
             OIDC provider has to send `email_verified: true`"
        }
        (true, false) => "an account has this address, but `link_existing_accounts` is `disabled`",
        (false, _) => {
            "no account has this address. To let this provider's users in, set \
             `allow_new_users: true` on it, or change `auth.registration`"
        }
    }
}

fn jit_display_name(identity: &ExternalIdentity) -> String {
    let local_part = identity.email.split('@').next().unwrap_or_default();
    [&identity.display_name, local_part]
        .into_iter()
        .find(|name| !name.is_empty())
        .unwrap_or(&identity.external_sub)
        .to_string()
}

pub(super) fn build_service(state: &WebState, realm_name: &str) -> FederationService {
    let redirect_uri = state.federation_callback_url(realm_name);
    FederationService::new(&state.identity.clone(), state.provider_http(), redirect_uri)
}

async fn uses_form_post_callback(state: &WebState, realm_id: &RealmId, idp_name: &str) -> bool {
    matches!(
        state.identity.get_idp_by_name(realm_id, idp_name).await,
        Ok(Some(cfg)) if cfg.kind == IdpKind::Apple
    )
}

pub(super) async fn complete_login(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    client: &SessionContext,
    realm_id: &RealmId,
    user_id: &UserId,
    (provider, linked_this_request): (ProviderSignIn, bool),
    return_to: &str,
) -> Response {
    let idp_id = provider.connector();
    let answer = sign_in_or_next_step(
        state, headers, client, realm_id, user_id, provider, return_to,
    )
    .await;
    if answer.status().is_redirection() && refusal(&answer).is_none() {
        audit_federation_completed(state, realm_id, &idp_id, user_id, linked_this_request);
    }
    answer
}

async fn sign_in_or_next_step(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    client: &SessionContext,
    realm_id: &RealmId,
    user_id: &UserId,
    provider: ProviderSignIn,
    return_to: &str,
) -> Response {
    let secure = state.is_secure_request(headers);
    let clear_bind = cleared_bind_cookie(state, headers);

    let (Ok(Some(realm)), Ok(Some(user))) = (
        state.identity.get_realm(realm_id).await,
        state.identity.get_user(realm_id, user_id),
    ) else {
        tracing::warn!("federation: realm or user lookup failed after the upstream login");
        return handlers_common::server_error();
    };

    let Ok(access_generation) = state.identity.access_generation(realm_id, user_id) else {
        return handlers_common::server_error();
    };
    if user.status() == UserStatus::Disabled || realm.status() != RealmStatus::Active {
        let answer = login_error(realm.name(), "federation_account_blocked", Some(return_to));
        return refused(realm_id, "session", answer);
    }

    let first = auth::FirstFactor::Federated(Some(provider));
    match super::second_factor::second_factor_step(state, &realm, &user, first).await {
        Ok(Some(step)) => {
            let mut response = super::second_factor::redirect_to_second_factor(
                state,
                realm_id,
                user_id,
                step,
                first,
                access_generation,
                Some(return_to),
                secure,
            );
            super::handlers::append_cookie(&mut response, &clear_bind);
            return response;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(error = %e, "federation: second-factor lookup failed");
            return handlers_common::server_error();
        }
    }

    let ctx = SessionContext {
        sign_in: first.sign_in_method(),
        ..client.clone()
    };
    let now = state.clock.now();
    if let Some(mut ra) = super::required_action::required_action_check_browser(
        state,
        realm_id,
        user_id,
        Some(return_to),
        &ctx,
        access_generation,
        first,
        headers,
        now,
    )
    .await
    {
        state.set_current_realm(realm_id.clone());
        super::handlers::append_cookie(&mut ra, &clear_bind);
        return ra;
    }

    let session = match state
        .identity
        .start_session(realm_id, user_id, access_generation, &ctx)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "create_session after federation failed");
            return match e {
                IdentityError::Storage { .. } => handlers_common::server_error(),
                e => {
                    let answer = handlers_common::limit_page(state, realm_id, &e)
                        .await
                        .unwrap_or_else(|| {
                            login_error(realm.name(), link_error_code(&e), Some(return_to))
                        });
                    refused_by(&e, realm_id, "session", answer)
                }
            };
        }
    };
    let cookies = auth::issue_auth_cookies(state, realm_id, &session, secure);
    state.set_current_realm(realm_id.clone());
    let mut response = Redirect::to(return_to).into_response();
    cookies.append_to(&mut response, secure);
    super::handlers::append_cookie(&mut response, &clear_bind);
    response
}

fn waiting_user(
    state: &WebState,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Option<crate::identity::User> {
    state
        .identity
        .get_user(realm_id, user_id)
        .ok()
        .flatten()
        .filter(|user| user.status() == UserStatus::PendingVerification)
}

async fn verify_address_first(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm_id: &RealmId,
    realm_name: &str,
    user: &crate::identity::User,
    identity: &ExternalIdentity,
    return_to: &str,
) -> Response {
    let mut mail = AddressMail::Limit;
    if may_mail(
        state,
        realm_id,
        user.email(),
        identity.vouches_for(user.email()),
    )
    .await
    {
        match state
            .identity
            .issue_provider_verification_token(realm_id, user, identity)
            .await
        {
            Ok(token) => mail = AddressMail::Verify(token),
            Err(e) => {
                tracing::warn!(error = %e, "federation: verification token issue failed");
                return handlers_common::server_error();
            }
        }
    }
    await_email_verification(
        state,
        headers,
        realm_id,
        realm_name,
        user.email(),
        mail,
        return_to,
    )
    .await
}

pub(super) async fn may_mail(
    state: &WebState,
    realm_id: &RealmId,
    recipient: &str,
    vouched: bool,
) -> bool {
    let admitted = state
        .identity
        .admit_provider_mail(realm_id, recipient, vouched)
        .await;
    if let Err(e) = &admitted {
        tracing::warn!(reason = %e, "federation: no mail sent");
    }
    admitted.is_ok()
}

enum AddressMail {
    Verify(String),
    NotAccepted,
    Limit,
}

async fn await_email_verification(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm_id: &RealmId,
    realm_name: &str,
    recipient: &str,
    mail: AddressMail,
    return_to: &str,
) -> Response {
    let clear_bind = cleared_bind_cookie(state, headers);
    let Ok(Some(realm)) = state.identity.get_realm(realm_id).await else {
        tracing::warn!("federation: realm lookup failed after JIT provisioning");
        return handlers_common::server_error();
    };
    let action_prefix = format!("/ui/realms/{realm_name}");
    let mut response = Redirect::to(&format!("{action_prefix}/register/sent")).into_response();
    super::handlers::append_cookie(&mut response, &clear_bind);
    let recipient = recipient.to_string();
    let token = match mail {
        AddressMail::Verify(token) => {
            super::handlers::send_verification_email_off_path(
                state,
                &realm,
                recipient,
                &token,
                &format!("{action_prefix}/verify-email"),
            );
            Some(token)
        }
        AddressMail::NotAccepted => {
            super::handlers::send_address_not_accepted_off_path(state, &realm, recipient);
            Some(crate::core::random_secret_hex())
        }
        AddressMail::Limit => None,
    };
    if let Some(token) = &token {
        super::handlers::append_cookie(
            &mut response,
            &super::link_token::origin_cookie(
                &state.cookie_secret,
                token,
                state.is_secure_request(headers),
            ),
        );
    }
    super::handlers::append_cookie(
        &mut response,
        &super::link_token::return_cookie(return_to, state.is_secure_request(headers)),
    );
    response
}

async fn audit_federation_started(state: &WebState, realm: &RealmId, idp_name: &str) {
    state
        .identity
        .record_provider_sign_in(&CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "anonymous".to_string(),
            action: AuditAction::FederationLoginStarted,
            resource_type: "federation_idp".to_string(),
            resource_id: idp_name.to_string(),
            metadata: None,
        })
        .await;
}

pub(super) fn audit_federation_completed(
    state: &Arc<WebState>,
    realm: &RealmId,
    idp: &IdpId,
    user: &UserId,
    linked_this_request: bool,
) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user.as_uuid().to_string(),
            action: AuditAction::FederationLoginCompleted,
            resource_type: "federation_idp".to_string(),
            resource_id: idp.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "linked_this_request": linked_this_request }),
            )),
        },
    );
}

pub(super) async fn mail_link_made(state: &WebState, realm_id: &RealmId, user_id: &UserId) {
    crate::protocol::sign_in_change_mail::notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        realm_id,
        user_id,
        crate::identity::email::SignInChange::Linked,
    )
    .await;
}

pub(super) fn audit_federation_linked(
    state: &Arc<WebState>,
    realm: &RealmId,
    idp: &IdpId,
    user: &UserId,
    mode: &str,
    external_sub: &str,
) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user.as_uuid().to_string(),
            action: AuditAction::FederationAccountLinked,
            resource_type: "federation_idp".to_string(),
            resource_id: idp.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "mode": mode, "external_sub": external_sub }),
            )),
        },
    );
}

fn audit_federation_jit(
    state: &Arc<WebState>,
    realm: &RealmId,
    idp: &IdpId,
    user: &UserId,
    external_sub: &str,
) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user.as_uuid().to_string(),
            action: AuditAction::FederationJitProvisioned,
            resource_type: "federation_idp".to_string(),
            resource_id: idp.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "external_sub": external_sub }),
            )),
        },
    );
}

pub(crate) fn audit_federation_unlinked(
    state: &Arc<WebState>,
    realm: &RealmId,
    idp: &IdpId,
    user: &UserId,
    via: &str,
) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user.as_uuid().to_string(),
            action: AuditAction::FederationAccountUnlinked,
            resource_type: "federation_idp".to_string(),
            resource_id: idp.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "via": via }),
            )),
        },
    );
}

pub(super) fn cookie_secret_32(state: &WebState) -> &[u8; 32] {
    auth::cookie_secret_bytes_32(&state.cookie_secret)
}
