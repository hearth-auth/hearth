use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{FormSecret, IdpId, RealmId, Timestamp, UserId};
use crate::identity::federation::{
    compute_federation_state_mac, verify_federation_state_mac, ExternalIdentity, FederatedAddress,
    FederationOutcome, FederationService, IdpKind,
};
use crate::identity::{CreateUserRequest, IdentityError, RealmStatus, UserStatus};
use crate::identity::{ProviderSignIn, SessionContext};
use crate::protocol::client_info::{build_session_context, PeerAddr};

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
        return login_error(realm_name, "federation_not_allowed", None);
    }
    if let Ok(Some(cfg)) = state.identity.get_idp_by_name(&realm_id, &q.idp).await {
        if cfg.kind == IdpKind::Saml {
            let return_to = q.return_to.as_deref();
            return super::saml::begin_sign_in(
                &state, headers, &realm_id, realm_name, &cfg, return_to,
            )
            .await;
        }
    }
    let service = build_service(&state, realm_name);
    let return_to_raw = q.return_to.as_deref().unwrap_or("/ui/account");
    let return_to = validate_return_to(return_to_raw, state.allowed_return_to_origins())
        .unwrap_or_else(|| "/ui/account".to_string());
    let now = state.clock.now();
    match service.begin(&realm_id, &q.idp, &return_to, now) {
        Ok((url, state_token)) => {
            audit_federation_started(&state, &realm_id, &q.idp);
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
    callback_impl(
        state,
        headers,
        peer_addr,
        realm_id,
        &realm_name,
        &idp_name,
        q.state,
        q.code,
        q.error,
        q.iss,
        None,
    )
    .await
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
    callback_impl(
        state,
        headers,
        peer_addr,
        realm_id,
        &realm_name,
        &idp_name,
        f.state,
        f.code,
        f.error,
        f.iss,
        f.user,
    )
    .await
}

async fn callback_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    peer_addr: SocketAddr,
    realm_id: RealmId,
    realm_name: &str,
    idp_name: &str,
    state_token: String,
    code: Option<String>,
    error: Option<String>,
    iss: Option<String>,
    user_json: Option<String>,
) -> Response {
    let begun_here = began_in_this_browser(&state, &headers, &state_token);
    if error.is_some() {
        let begun = if begun_here {
            state
                .identity
                .take_federation_state(&realm_id, &state_token)
                .await
                .ok()
        } else {
            None
        };
        let return_to = begun.as_ref().map(|bag| bag.return_to.as_str());
        return login_error(realm_name, "federation_denied", return_to);
    }

    let secure = state.is_secure_request(&headers);

    if !begun_here {
        tracing::warn!("federation callback: missing or invalid state-binding cookie (A-48)");
        return login_error(realm_name, "federation_failed", None);
    }
    let Some(code) = code else {
        return handlers_common::bad_request("Missing code");
    };
    let service = build_service(&state, realm_name);
    let link_mode = match state.identity.get_realm(&realm_id).await {
        Ok(Some(r)) => r
            .config()
            .federation_link_mode
            .unwrap_or(crate::identity::federation::LinkMode::Confirm),
        _ => crate::identity::federation::LinkMode::Confirm,
    };
    let now = state.clock.now();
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
            tracing::warn!(error = %e, "federation callback failed");
            return login_error(realm_name, link_error_code(&e), None);
        }
    };

    complete_federation_outcome(
        &state,
        &headers,
        peer_addr,
        &realm_id,
        realm_name,
        &bag.idp_id,
        None,
        outcome,
        &bag.return_to,
        secure,
    )
    .await
}

pub(super) fn login_error(realm_name: &str, code: &str, return_to: Option<&str>) -> Response {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.append_pair("error", code);
    if let Some(return_to) = return_to {
        query.append_pair("return_to", return_to);
    }
    let query = query.finish();
    Redirect::to(&format!("/ui/realms/{realm_name}/login?{query}")).into_response()
}

pub(super) fn link_error_code(error: &IdentityError) -> &'static str {
    match error {
        IdentityError::FederationAlreadyLinked => "fed_already_linked",
        IdentityError::AuthMethodNotAllowed { .. } => "federation_not_allowed",
        IdentityError::Unauthorized | IdentityError::RealmSuspended => "federation_account_blocked",
        _ => "federation_failed",
    }
}

pub(super) async fn complete_federation_outcome(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    realm_id: &RealmId,
    realm_name: &str,
    bag_idp_id: &IdpId,
    session_until: Option<Timestamp>,
    outcome: FederationOutcome,
    return_to: &str,
    secure: bool,
) -> Response {
    let client_ip = readable_client_ip(headers, peer_addr, &state.trusted_proxies);
    if let Err(e) = state
        .identity
        .check_realm_network_policy(realm_id, client_ip.as_deref())
        .await
    {
        tracing::warn!(error = %e, "federation: refused by the realm's network policy");
        return login_error(realm_name, "fed_link_failed", None);
    }
    let provider = ProviderSignIn::new(bag_idp_id, session_until);
    match outcome {
        FederationOutcome::ExistingUser(user_id) => {
            audit_federation_completed(state, realm_id, bag_idp_id, &user_id, false);
            complete_login(
                state, headers, peer_addr, realm_id, &user_id, provider, return_to,
            )
            .await
        }
        FederationOutcome::AutoLinked {
            user_id,
            external_sub,
        } => {
            audit_federation_linked(state, realm_id, bag_idp_id, &user_id, "auto", &external_sub);
            audit_federation_completed(state, realm_id, bag_idp_id, &user_id, true);
            complete_login(
                state, headers, peer_addr, realm_id, &user_id, provider, return_to,
            )
            .await
        }
        FederationOutcome::JitProvision(identity) => {
            provision_jit_user_and_login(
                state, headers, peer_addr, realm_id, realm_name, bag_idp_id, &identity, return_to,
            )
            .await
        }
        FederationOutcome::ConfirmLinkRequired(ticket) => {
            confirm_link_redirect(state, realm_name, &ticket, secure).await
        }
    }
}

async fn sign_in_linked_user(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    realm_id: &RealmId,
    realm_name: &str,
    user_id: &UserId,
    identity: &ExternalIdentity,
    just_linked: Option<&str>,
    return_to: &str,
) -> Response {
    if let Some(how) = just_linked {
        audit_federation_linked(state, realm_id, &identity.idp_id, user_id, how);
    }
    if let Some(user) = waiting_user(state, realm_id, user_id) {
        return verify_address_first(
            state, headers, realm_id, realm_name, &user, identity, return_to,
        )
        .await;
    }
    let first_time = just_linked.is_some();
    audit_federation_completed(state, realm_id, &identity.idp_id, user_id, first_time);
    complete_login(state, headers, peer_addr, realm_id, user_id, return_to).await
}

async fn provision_jit_user_and_login(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    realm_id: &RealmId,
    realm_name: &str,
    bag_idp_id: &IdpId,
    identity: &ExternalIdentity,
    return_to: &str,
) -> Response {
    let email_taken = if identity.is_linkable_by_email() {
        match state.identity.get_user_by_email(realm_id, &identity.email) {
            Ok(existing) => existing.is_some(),
            Err(e) => {
                tracing::warn!(error = %e, "federation email collision lookup failed");
                return handlers_common::server_error();
            }
        }
    } else {
        false
    };
    let synthetic = identity.email.is_empty() || email_taken;
    let email = if synthetic {
        synthetic_federation_email(bag_idp_id)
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
            let linked = build_service(state, realm_name).linked_user(realm_id, identity);
            let user_id = match linked {
                Ok(Some(user_id)) => user_id,
                Ok(None) => {
                    return refused_first_sign_in(
                        state, headers, realm_id, realm_name, identity, return_to, &e,
                    )
                    .await
                }
                Err(e) => {
                    tracing::warn!(error = %e, "federation: no link to sign in with");
                    return login_error(realm_name, link_error_code(&e), Some(return_to));
                }
            };
            audit_federation_completed(state, realm_id, bag_idp_id, &user_id, false);
            let provider = ProviderSignIn::new(&identity.idp_id, identity.session_until);
            return complete_login(
                state, headers, peer_addr, realm_id, &user_id, provider, return_to,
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
    audit_federation_completed(state, realm_id, &identity.idp_id, new_user.id(), true);
    complete_login(
        state,
        headers,
        peer_addr,
        realm_id,
        new_user.id(),
        ProviderSignIn::new(&identity.idp_id, identity.session_until),
        return_to,
    )
    .await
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
            let token = may_mail(state, realm_id, &identity.email, false)
                .await
                .then(crate::core::random_secret_hex);
            await_email_verification(
                state,
                headers,
                realm_id,
                realm_name,
                &identity.email,
                token.as_deref(),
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

fn confirm_link_redirect(
    state: &Arc<WebState>,
    realm_name: &str,
    ticket: &ConfirmLinkTicket,
    secure: bool,
) -> Response {
    let tag = compute_confirm_ticket_mac(cookie_secret_32(state), &ticket.user_id, &ticket.ticket);
    let secure_flag = if secure { "; Secure" } else { "" };
    let cookie = format!(
        "{CONFIRM_LINK_COOKIE}={}.{tag}; HttpOnly; Path=/ui; SameSite=Lax; Max-Age=600{secure_flag}",
        ticket.ticket
    );
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&cookie)
            .unwrap_or_else(|_| header::HeaderValue::from_static("")),
    );
    (
        resp_headers,
        Redirect::to(&format!("/ui/realms/{realm_name}/federation/confirm-link")),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ConfirmLinkForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub ticket: String,
    #[serde(default)]
    pub password: FormSecret,
}

#[derive(Template)]
#[template(path = "ui/federation/confirm_link.html")]
struct ConfirmLinkPage {
    ticket: String,
    form_action: String,
    signed_in: bool,
    has_password: bool,
    login_url: String,
    sign_in_url: String,
    external_email: String,
    idp_display_name: String,
    chrome: bool,
    active: &'static str,
    narrow: bool,
    is_admin: bool,
    user_email: Option<String>,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn confirm_link_page_scoped(
    State(state): State<Arc<WebState>>,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
) -> Response {
    confirm_link_page_impl(state, Some(realm_name), headers).await
}

pub async fn confirm_link_page(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    confirm_link_page_impl(state, None, headers).await
}

fn login_page(realm_name: Option<&str>) -> String {
    match realm_name {
        Some(name) => format!("/ui/realms/{name}/login"),
        None => "/ui/login".to_string(),
    }
}

fn signed_in_since(state: &WebState, headers: &HeaderMap, ticket: &ConfirmLinkTicket) -> bool {
    auth::cookie_value_from_headers(headers, auth::SESSION_COOKIE)
        .and_then(|cookie| auth::parse_session_cookie(&state.cookie_secret, cookie))
        .filter(|(_, realm_id)| *realm_id == ticket.realm_id)
        .and_then(|(session_id, realm_id)| {
            auth::resolve_session(&state.identity, &realm_id, &session_id)
        })
        .is_some_and(|session| {
            *session.user_id() == ticket.user_id
                && session.created_at().as_micros() >= ticket.issued_at().as_micros()
        })
}

async fn confirm_link_page_impl(
    state: Arc<WebState>,
    realm_name: Option<String>,
    headers: HeaderMap,
) -> Response {
    let login_url = login_page(realm_name.as_deref());
    let offered = match ticket_in_cookie(&headers) {
        Some(ticket) => offered_ticket(&state, realm_name.as_deref(), &headers, ticket).await,
        None => None,
    };
    let Some((realm_id, _, ticket_rec)) = offered else {
        return Redirect::to(&login_url).into_response();
    };
    let idp = state
        .identity
        .get_idp(&realm_id, &ticket_rec.identity.idp_id)
        .await
        .ok()
        .flatten();
    let form_action = match realm_name.as_deref() {
        Some(name) => format!("/ui/realms/{name}/federation/confirm-link"),
        None => "/ui/federation/confirm-link".to_string(),
    };
    let sign_in_url = {
        let back = form_urlencoded::byte_serialize(form_action.as_bytes()).collect::<String>();
        format!("{login_url}?return_to={back}")
    };
    let has_password = state
        .identity
        .has_password_credential(&realm_id, &ticket_rec.user_id)
        .await
        .unwrap_or(false);
    let (csrf_value, csrf_cookie) = auth::fresh_csrf_cookie(state.is_secure_request(&headers));
    let tmpl = ConfirmLinkPage {
        ticket: ticket_rec.ticket.clone(),
        form_action,
        signed_in: signed_in_since(&state, &headers, &ticket_rec),
        has_password,
        login_url,
        sign_in_url,
        external_email: ticket_rec.identity.email.clone(),
        idp_display_name: idp.map_or_else(|| "external IdP".to_string(), |c| c.display_name),
        chrome: false,
        active: "login",
        narrow: true,
        is_admin: false,
        user_email: None,
        flash: None,
        csrf: Some(csrf_value),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    let mut resp = render(&tmpl);
    if let Ok(v) = header::HeaderValue::from_str(&csrf_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

pub async fn confirm_link_submit_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<ConfirmLinkForm>,
) -> Response {
    confirm_link_submit_impl(state, Some(realm_name), headers, peer_addr, form).await
}

pub async fn confirm_link_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<ConfirmLinkForm>,
) -> Response {
    confirm_link_submit_impl(state, None, headers, peer_addr, form).await
}

async fn verify_link_password(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm_id: &RealmId,
    realm_name: &str,
    user_id: &UserId,
    password: &FormSecret,
) -> Result<(), Response> {
    let cleartext = crate::identity::CleartextPassword::new(password.as_bytes().to_vec());
    let (identity, realm, user) = (state.identity.clone(), realm_id.clone(), user_id.clone());
    match crate::identity::gate()
        .admitted(identity.verify_password(&realm, &user, cleartext))
        .await
    {
        Ok(Ok(true)) => Ok(()),
        Ok(Err(crate::identity::IdentityError::RateLimited)) => {
            Err(locked_account_response(state, realm_id, user_id))
        }
        Err(crate::identity::KdfGateError::Overloaded { retry_after }) => Err(
            super::handlers::kdf_shed_html_response(state, headers, retry_after, None, None, None),
        ),
        other => {
            if let Err(crate::identity::KdfGateError::Join(e)) = other {
                tracing::warn!(error = %e, "confirm-link verify_password KDF task panicked");
            }
            Err(login_error(realm_name, "fed_link_failed", None))
        }
    }
}

fn locked_account_response(state: &WebState, realm_id: &RealmId, user_id: &UserId) -> Response {
    let retry_after = crate::identity::password_retry_after(&state.identity, realm_id, user_id);
    let mut resp = handlers_common::too_many_requests(
        state,
        "Too many failed sign-in attempts for this account. Wait a few minutes, then sign in \
         with your identity provider again.",
    );
    crate::protocol::step_up::set_retry_after(&mut resp, retry_after);
    resp
}

async fn offered_ticket(
    state: &WebState,
    realm_name: Option<&str>,
    headers: &HeaderMap,
    ticket: &str,
) -> Option<(RealmId, String, ConfirmLinkTicket)> {
    let cookie = auth::cookie_value_from_headers(headers, CONFIRM_LINK_COOKIE)?;
    let mac = confirm_cookie_mac_for(cookie, ticket)?;
    let realm = realm_resolver::resolve(state, realm_name).await.ok()?;
    let offered = state
        .identity
        .get_confirm_link_ticket(realm.id(), ticket)
        .await
        .ok()?;
    let connector = state
        .identity
        .get_idp(realm.id(), &offered.identity.idp_id)
        .await
        .ok()??;
    let genuine = verify_confirm_ticket_mac(
        cookie_secret_32(state),
        &offered.user_id,
        &offered.ticket,
        mac,
    );
    let allowed = realm.config().allows_auth_method("federation");
    (genuine && allowed && connector.issuer == offered.identity.issuer)
        .then(|| (realm.id().clone(), realm.name().to_string(), offered))
}

fn ticket_in_cookie(headers: &HeaderMap) -> Option<&str> {
    let cookie = auth::cookie_value_from_headers(headers, CONFIRM_LINK_COOKIE)?;
    Some(cookie.rsplit_once('.')?.0)
}

pub(super) async fn link_waiting_for(
    state: &WebState,
    headers: &HeaderMap,
    realm_name: &str,
    user_id: &UserId,
) -> Option<String> {
    let ticket = ticket_in_cookie(headers)?;
    let (_, realm, offered) = offered_ticket(state, Some(realm_name), headers, ticket).await?;
    (offered.user_id == *user_id).then(|| format!("/ui/realms/{realm}/federation/confirm-link"))
}

async fn confirm_link_submit_impl(
    state: Arc<WebState>,
    realm_name: Option<String>,
    headers: HeaderMap,
    peer_addr: SocketAddr,
    form: ConfirmLinkForm,
) -> Response {
    match auth::csrf_cookie_value_from_headers(&headers) {
        Some(cookie) if auth::csrf_token_eq(cookie, form.csrf.as_str()) => {}
        _ => return auth::csrf_failure_response(),
    }

    let login_url = login_page(realm_name.as_deref());
    let Some((realm_id, realm, ticket_rec)) =
        offered_ticket(&state, realm_name.as_deref(), &headers, &form.ticket).await
    else {
        return Redirect::to(&login_url).into_response();
    };
    let client_ip = build_session_context(&headers, peer_addr, &state.trusted_proxies).ip_address;
    if state
        .identity
        .check_realm_network_policy(&realm_id, client_ip.as_deref())
        .await
        .is_err()
    {
        return login_error(&realm, "fed_link_failed", None);
    }
    let signed_in = signed_in_since(&state, &headers, &ticket_rec);
    if !signed_in && form.password.is_empty() {
        return Redirect::to(&format!("/ui/realms/{realm}/federation/confirm-link"))
            .into_response();
    }
    let Ok(ticket_rec) = state
        .identity
        .take_confirm_link_ticket(&realm_id, &form.ticket)
        .await
    else {
        return Redirect::to(&login_url).into_response();
    };
    if !signed_in {
        if let Err(refusal) = verify_link_password(
            &state,
            &headers,
            &realm_id,
            &realm,
            &ticket_rec.user_id,
            &form.password,
        )
        .await
        {
            return refusal;
        }
    }
    if let Err(e) = state
        .identity
        .link_external_identity(
            &realm_id,
            &ticket_rec.user_id,
            &ticket_rec.identity.idp_id,
            &ticket_rec.identity.issuer,
            &ticket_rec.identity.external_sub,
        )
        .await
    {
        tracing::warn!(error = %e, "link_external_identity failed");
        return login_error(&realm, link_error_code(&e), None);
    }
    audit_federation_linked(
        &state,
        &realm_id,
        &ticket_rec.identity.idp_id,
        &ticket_rec.user_id,
        "confirm",
        &ticket_rec.identity.external_sub,
    );
    audit_federation_completed(
        &state,
        &realm_id,
        &ticket_rec.identity.idp_id,
        &ticket_rec.user_id,
        true,
    );
    if signed_in {
        return Redirect::to(&ticket_rec.return_to).into_response();
    }
    complete_login(
        &state,
        &headers,
        peer_addr,
        &realm_id,
        &ticket_rec.user_id,
        ProviderSignIn::new(
            &ticket_rec.identity.idp_id,
            ticket_rec.identity.session_until,
        ),
        &ticket_rec.return_to,
    )
    .await
}

pub(super) fn build_service(state: &WebState, realm_name: &str) -> FederationService {
    let redirect_uri = state.federation_callback_url(realm_name);
    FederationService::new(&state.identity.clone(), state.outgoing_http(), redirect_uri)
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
    peer_addr: SocketAddr,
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

    if user.status() == UserStatus::Disabled || realm.status() != RealmStatus::Active {
        return login_error(realm.name(), "federation_account_blocked", None);
    }

    let first = auth::FirstFactor::Federated(provider);
    match super::second_factor::second_factor_step(state, &realm, &user, first).await {
        Ok(Some(step)) => {
            let mut response = super::second_factor::redirect_to_second_factor(
                state,
                realm_id,
                user_id,
                step,
                first,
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
        ..build_session_context(headers, peer_addr, &state.trusted_proxies)
    };
    let now = state.clock.now();
    if let Some(mut ra) = super::required_action::required_action_check_browser(
        state,
        realm_id,
        user_id,
        Some(return_to),
        &ctx,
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

    auth::revoke_prior_session_cookie(&state.identity, headers, &state.cookie_secret).await;
    let session = match state.identity.create_session(realm_id, user_id, &ctx).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "create_session after federation failed");
            return match e {
                IdentityError::Storage { .. } => handlers_common::server_error(),
                refusal => login_error(realm.name(), link_error_code(&refusal), None),
            };
        }
    };
    let auth::IssuedCookies {
        session_cookie,
        csrf_cookie,
    } = auth::issue_auth_cookies(&state.cookie_secret, realm_id, session.id(), secure);
    state.set_current_realm(realm_id.clone());
    let mut response = Redirect::to(return_to).into_response();
    super::handlers::append_cookie(&mut response, &session_cookie);
    super::handlers::append_cookie(&mut response, &csrf_cookie);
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
    let mut token = None;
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
            Ok(issued) => token = Some(issued),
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
        token.as_deref(),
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

async fn await_email_verification(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm_id: &RealmId,
    realm_name: &str,
    recipient: &str,
    token: Option<&str>,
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
    if let Some(token) = token {
        super::handlers::send_verification_email_off_path(
            state,
            &realm,
            recipient.to_string(),
            token,
            &action_prefix,
        );
        super::handlers::append_cookie(
            &mut response,
            &super::link_token::federated_origin_cookie(
                &state.cookie_secret,
                token,
                state.is_secure_request(headers),
            ),
        );
    }
    super::handlers::append_cookie(
        &mut response,
        &super::link_token::federated_return_cookie(return_to, state.is_secure_request(headers)),
    );
    response
}

fn synthetic_federation_email(idp_id: &IdpId) -> String {
    format!("{}@fed.{}.local", uuid::Uuid::new_v4(), idp_id.as_uuid())
}

fn audit_federation_started(state: &Arc<WebState>, realm: &RealmId, idp_name: &str) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "anonymous".to_string(),
            action: AuditAction::FederationLoginStarted,
            resource_type: "federation_idp".to_string(),
            resource_id: idp_name.to_string(),
            metadata: None,
        },
    );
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
