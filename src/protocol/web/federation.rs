use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{FormSecret, IdpId, RealmId, UserId};
use crate::identity::federation::{
    compute_confirm_ticket_mac, compute_federation_state_mac, verify_confirm_ticket_mac,
    verify_federation_state_mac, ConfirmLinkTicket, ExternalIdentity, FederatedAddress,
    FederationOutcome, FederationService,
};
use crate::identity::SessionContext;
use crate::identity::{CreateUserRequest, IdentityError, UserStatus};
use crate::protocol::client_info::{build_session_context, readable_client_ip, PeerAddr};

use super::auth;
use super::handlers_common;
use super::realm_resolver::{self, Unresolved};
use super::templates::render;
use super::WebState;
use crate::abuse::redirect::validate_return_to;

const CONFIRM_LINK_COOKIE: &str = "hearth_ui_fed_confirm";

const MAILED_LINK_COPY: &str = "Open the link in the same browser where you started to sign in. \
     It works once, for 10 minutes. To get a new link, sign in with your provider again.";

const FED_BIND_COOKIE: &str = "hearth_fed_bind";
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
            redirect_bound_to_browser(&state, url.as_str(), &state_token, same_site)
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

pub(super) fn redirect_bound_to_browser(
    state: &WebState,
    url: &str,
    state_token: &str,
    same_site: &str,
) -> Response {
    let bind_mac = compute_federation_state_mac(cookie_secret_32(state), state_token);
    let bind_cookie = format!(
        "{FED_BIND_COOKIE}={bind_mac}; HttpOnly; Path=/; SameSite={same_site}; Max-Age=600"
    );
    let mut response = Redirect::to(url).into_response();
    super::handlers::append_cookie(&mut response, &bind_cookie);
    response
}

pub(super) fn began_in_this_browser(
    state: &WebState,
    headers: &HeaderMap,
    state_token: &str,
) -> bool {
    auth::cookie_value_from_headers(headers, FED_BIND_COOKIE)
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
    if error.is_some() {
        return Redirect::to("/ui/login?error=federation_denied").into_response();
    }

    let secure = state.is_secure_request(&headers);

    if !began_in_this_browser(&state, &headers, &state_token) {
        tracing::warn!("federation callback: missing or invalid state-binding cookie (A-48)");
        return Redirect::to("/ui/login?error=federation_failed").into_response();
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
            return Redirect::to("/ui/login?error=federation_failed").into_response();
        }
    };

    complete_federation_outcome(
        &state,
        &headers,
        peer_addr,
        &realm_id,
        realm_name,
        &bag.idp_id,
        outcome,
        &bag.return_to,
        secure,
    )
    .await
}

pub(super) async fn complete_federation_outcome(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    realm_id: &RealmId,
    realm_name: &str,
    bag_idp_id: &IdpId,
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
        return Redirect::to("/ui/login?error=fed_link_failed").into_response();
    }
    if let FederationOutcome::ExistingUser(user_id, identity)
    | FederationOutcome::AutoLinked(user_id, identity) = &outcome
    {
        if let Some(user) = waiting_user(state, realm_id, user_id) {
            return verify_address_first(state, headers, realm_id, realm_name, &user, identity)
                .await;
        }
    }
    match outcome {
        FederationOutcome::ExistingUser(user_id, _) => {
            audit_federation_completed(state, realm_id, bag_idp_id, &user_id, false);
            complete_login(state, headers, peer_addr, realm_id, &user_id, return_to).await
        }
        FederationOutcome::AutoLinked(user_id, _) => {
            audit_federation_linked(state, realm_id, bag_idp_id, &user_id, "auto");
            audit_federation_completed(state, realm_id, bag_idp_id, &user_id, true);
            complete_login(state, headers, peer_addr, realm_id, &user_id, return_to).await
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
        synthetic_federation_email(bag_idp_id, &identity.external_sub)
    } else {
        identity.email.clone()
    };
    let display_name = jit_display_name(identity, &email);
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
        .provision_federated_user(realm_id, &req, &identity.idp_id, address)
        .await;
    let new_user = match created {
        Ok(u) => u,
        Err(e) => {
            return refused_first_sign_in(state, headers, realm_id, realm_name, identity, &e).await
        }
    };
    if let Err(e) = state
        .identity
        .link_external_identity(
            realm_id,
            new_user.id(),
            &identity.idp_id,
            &identity.external_sub,
        )
        .await
    {
        tracing::warn!(error = %e, "JIT link failed");
        return handlers_common::server_error();
    }
    audit_federation_jit(state, realm_id, &identity.idp_id, new_user.id());
    audit_federation_linked(state, realm_id, &identity.idp_id, new_user.id(), "initial");
    if new_user.status() == UserStatus::PendingVerification {
        return verify_address_first(state, headers, realm_id, realm_name, &new_user, identity)
            .await;
    }
    audit_federation_completed(state, realm_id, &identity.idp_id, new_user.id(), true);
    complete_login(
        state,
        headers,
        peer_addr,
        realm_id,
        new_user.id(),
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
            )
            .await
        }
        IdentityError::DuplicateEmail | IdentityError::EmailReserved => {
            tracing::warn!(%idp, realm = realm_name, reason = %refusal, "federation: no account created");
            handlers_common::sign_in_refused(realm_name, REFUSED_COPY)
        }
        e => {
            tracing::warn!(error = %e, "JIT user create failed");
            handlers_common::server_error()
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

fn jit_display_name(identity: &ExternalIdentity, email: &str) -> String {
    if !identity.display_name.is_empty() {
        identity.display_name.clone()
    } else if let Some((local, _)) = email.split_once('@') {
        if local.is_empty() {
            identity.external_sub.clone()
        } else {
            local.to_string()
        }
    } else {
        identity.external_sub.clone()
    }
}

enum AccountProof {
    Password,
    MailedLink { recipient: String, token: String },
}

async fn required_proof(
    state: &WebState,
    ticket: &ConfirmLinkTicket,
) -> Result<AccountProof, IdentityError> {
    let (realm_id, user_id) = (&ticket.realm_id, &ticket.user_id);
    let user = state
        .identity
        .get_user(realm_id, user_id)?
        .ok_or(IdentityError::UserNotFound)?;
    let signs_in_here = state
        .identity
        .has_password_credential(realm_id, user_id)
        .await?
        || !state
            .identity
            .list_webauthn_credentials(realm_id, user_id)
            .await?
            .is_empty();
    if signs_in_here || user.status() != UserStatus::Active {
        return Ok(AccountProof::Password);
    }
    let token = super::link_token::keyed_binding(
        &state.cookie_secret,
        "hearth-provider-link",
        &format!("{}|{}", ticket.ticket, user.email()),
    );
    Ok(AccountProof::MailedLink {
        recipient: user.email().to_string(),
        token,
    })
}

fn holds_mailed_link(headers: &HeaderMap, token: &str) -> bool {
    super::link_token::read(headers)
        .is_some_and(|held| crate::core::ct_eq_secret_str(token, held.expose()))
}

async fn mail_provider_link(
    state: &Arc<WebState>,
    realm_name: &str,
    ticket: &ConfirmLinkTicket,
) -> Result<(), IdentityError> {
    let AccountProof::MailedLink { recipient, token } = required_proof(state, ticket).await? else {
        return Ok(());
    };
    let realm = state
        .identity
        .get_realm(&ticket.realm_id)
        .await?
        .ok_or(IdentityError::RealmNotFound)?;
    let Some(email_service) = state.email.clone() else {
        tracing::warn!("provider link email: no email transport configured");
        return Ok(());
    };
    if !may_mail(state, &ticket.realm_id, &recipient, true).await {
        return Ok(());
    }
    let base = state.public_base_url();
    email_service.send_provider_link_off_request_path(
        crate::identity::email::OutboundCheck {
            guards: Arc::clone(&state.abuse_guards),
            audit: Arc::clone(&state.audit),
            realm_id: ticket.realm_id.clone(),
        },
        crate::identity::email::LinkEmail {
            recipient,
            url: format!("{base}/ui/realms/{realm_name}/federation/confirm-link?token={token}"),
            branding: realm.config().email_branding.clone(),
            stored: None,
        },
    );
    Ok(())
}

async fn confirm_link_redirect(
    state: &Arc<WebState>,
    realm_name: &str,
    ticket: &ConfirmLinkTicket,
    secure: bool,
) -> Response {
    if let Err(e) = mail_provider_link(state, realm_name, ticket).await {
        tracing::warn!(error = %e, "federation: could not prepare the account link");
        return handlers_common::server_error();
    }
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
    external_email: String,
    idp_display_name: String,
    asks_password: bool,
    awaits_mail: bool,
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

async fn confirm_link_page_impl(
    state: Arc<WebState>,
    realm_name: Option<String>,
    headers: HeaderMap,
) -> Response {
    let no_ticket = || {
        if super::link_token::read(&headers).is_some() {
            super::link_token::mark_spent(handlers_common::bad_request(MAILED_LINK_COPY))
        } else {
            Redirect::to("/ui/login").into_response()
        }
    };
    let Some((ticket, mac)) = auth::cookie_value_from_headers(&headers, CONFIRM_LINK_COOKIE)
        .and_then(|c| c.rsplit_once('.'))
        .filter(|(ticket, mac)| !ticket.is_empty() && !mac.is_empty())
    else {
        return no_ticket();
    };
    let realm_id = match realm_resolver::resolve(state.as_ref(), realm_name.as_deref()).await {
        Ok(r) => r.id().clone(),
        Err(_) => return Redirect::to("/ui/login").into_response(),
    };
    let Ok(ticket_rec) = state
        .identity
        .get_confirm_link_ticket(&realm_id, ticket)
        .await
    else {
        return no_ticket();
    };
    if !verify_confirm_ticket_mac(
        cookie_secret_32(&state),
        &ticket_rec.user_id,
        &ticket_rec.ticket,
        mac,
    ) {
        return Redirect::to("/ui/login").into_response();
    }
    let (asks_password, awaits_mail) = match required_proof(&state, &ticket_rec).await {
        Ok(AccountProof::Password) => (true, false),
        Ok(AccountProof::MailedLink { token, .. }) => (false, !holds_mailed_link(&headers, &token)),
        Err(e) => {
            tracing::warn!(error = %e, "federation: could not read the account to link");
            return handlers_common::server_error();
        }
    };
    let idp = state
        .identity
        .get_idp(&realm_id, &ticket_rec.identity.idp_id)
        .await
        .ok()
        .flatten();
    let form_action = confirm_link_path(realm_name.as_deref());
    let (csrf_value, csrf_cookie) = auth::fresh_csrf_cookie(state.is_secure_request(&headers));
    let tmpl = ConfirmLinkPage {
        ticket: ticket_rec.ticket.clone(),
        form_action,
        external_email: ticket_rec.identity.email.clone(),
        idp_display_name: idp.map_or_else(|| "external IdP".to_string(), |c| c.display_name),
        asks_password,
        awaits_mail,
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

fn confirm_link_path(realm_name: Option<&str>) -> String {
    match realm_name {
        Some(name) => format!("/ui/realms/{name}/federation/confirm-link"),
        None => "/ui/federation/confirm-link".to_string(),
    }
}

async fn prove_account(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    ticket: &ConfirmLinkTicket,
    password: &FormSecret,
) -> Result<(), Response> {
    match required_proof(state, ticket).await {
        Ok(AccountProof::Password) => {
            let (realm_id, user_id) = (&ticket.realm_id, &ticket.user_id);
            verify_link_password(state, realm_id, user_id, password).await
        }
        Ok(AccountProof::MailedLink { token, .. }) if holds_mailed_link(headers, &token) => Ok(()),
        Ok(AccountProof::MailedLink { .. }) => Err(handlers_common::bad_request(MAILED_LINK_COPY)),
        Err(e) => {
            tracing::warn!(error = %e, "federation: could not read the account to link");
            Err(handlers_common::server_error())
        }
    }
}

async fn verify_link_password(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &UserId,
    password: &FormSecret,
) -> Result<(), Response> {
    let cleartext = crate::identity::CleartextPassword::new(password.as_bytes().to_vec());
    match state
        .identity
        .verify_password(realm_id, user_id, cleartext)
        .await
    {
        Ok(true) => Ok(()),
        Err(crate::identity::IdentityError::RateLimited) => {
            Err(locked_account_response(state, realm_id, user_id))
        }
        _ => Err(Redirect::to("/ui/login?error=fed_link_failed").into_response()),
    }
}

async fn take_confirmed_ticket(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm_id: &RealmId,
    form: &ConfirmLinkForm,
    mac: &str,
    client_ip: Option<&str>,
) -> Result<ConfirmLinkTicket, Response> {
    let Ok(ticket) = state
        .identity
        .take_confirm_link_ticket(realm_id, &form.ticket)
        .await
    else {
        return Err(Redirect::to("/ui/login").into_response());
    };
    if !verify_confirm_ticket_mac(
        cookie_secret_32(state),
        &ticket.user_id,
        &ticket.ticket,
        mac,
    ) {
        return Err(Redirect::to("/ui/login").into_response());
    }
    if state
        .identity
        .check_realm_network_policy(realm_id, client_ip)
        .await
        .is_err()
    {
        return Err(Redirect::to("/ui/login?error=fed_link_failed").into_response());
    }
    prove_account(state, headers, &ticket, &form.password).await?;
    Ok(ticket)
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

    let Some(cookie_val) = auth::cookie_value_from_headers(&headers, CONFIRM_LINK_COOKIE) else {
        return Redirect::to("/ui/login").into_response();
    };
    let Some(mac) = confirm_cookie_mac_for(cookie_val, &form.ticket) else {
        return Redirect::to("/ui/login").into_response();
    };
    let realm_id = match realm_resolver::resolve(state.as_ref(), realm_name.as_deref()).await {
        Ok(r) => r.id().clone(),
        Err(_) => return Redirect::to("/ui/login").into_response(),
    };
    let client_ip = readable_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let taken = crate::identity::gate()
        .admitted(take_confirmed_ticket(
            &state,
            &headers,
            &realm_id,
            &form,
            mac,
            client_ip.as_deref(),
        ))
        .await;
    let ticket_rec = match taken {
        Ok(Ok(ticket)) => ticket,
        Ok(Err(refusal)) => return refusal,
        Err(crate::identity::KdfGateError::Overloaded { retry_after }) => {
            let page = confirm_link_path(realm_name.as_deref());
            return super::handlers::kdf_shed_html_response(&state, retry_after, Some(page));
        }
        Err(crate::identity::KdfGateError::Join(e)) => {
            tracing::warn!(error = %e, "confirm-link verify_password KDF task panicked");
            return handlers_common::server_error();
        }
    };
    if let Err(e) = state
        .identity
        .link_external_identity(
            &realm_id,
            &ticket_rec.user_id,
            &ticket_rec.identity.idp_id,
            &ticket_rec.identity.external_sub,
        )
        .await
    {
        tracing::warn!(error = %e, "link_external_identity failed");
        return handlers_common::server_error();
    }
    audit_federation_linked(
        &state,
        &realm_id,
        &ticket_rec.identity.idp_id,
        &ticket_rec.user_id,
        "confirm",
    );
    audit_federation_completed(
        &state,
        &realm_id,
        &ticket_rec.identity.idp_id,
        &ticket_rec.user_id,
        true,
    );
    super::link_token::mark_spent(
        complete_login(
            &state,
            &headers,
            peer_addr,
            &realm_id,
            &ticket_rec.user_id,
            "/ui/account",
        )
        .await,
    )
}

pub(super) fn build_service(state: &WebState, realm_name: &str) -> FederationService {
    let redirect_uri = state.federation_callback_url(realm_name);
    FederationService::new(&state.identity.clone(), state.outgoing_http(), redirect_uri)
}

async fn uses_form_post_callback(state: &WebState, realm_id: &RealmId, idp_name: &str) -> bool {
    matches!(
        state.identity.get_idp_by_name(realm_id, idp_name).await,
        Ok(Some(cfg)) if cfg.kind == crate::identity::federation::IdpKind::Apple
    )
}

async fn complete_login(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    realm_id: &RealmId,
    user_id: &UserId,
    return_to: &str,
) -> Response {
    let secure = state.is_secure_request(headers);
    let clear_bind = format!("{FED_BIND_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0");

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
    let first = auth::FirstFactor::Federated;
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

    let now = state.clock.now();
    if let Some(mut ra) = super::required_action::required_action_check_browser(
        state,
        realm_id,
        user_id,
        Some(return_to),
        &SessionContext {
            sign_in: crate::identity::SignInMethod::Federated,
            ..build_session_context(headers, peer_addr, &state.trusted_proxies)
        },
        access_generation,
        auth::FirstFactor::Federated,
        headers,
        now,
    )
    .await
    {
        state.set_current_realm(realm_id.clone());
        super::handlers::append_cookie(&mut ra, &clear_bind);
        return ra;
    }

    let ctx = SessionContext {
        sign_in: crate::identity::SignInMethod::Federated,
        ..build_session_context(headers, peer_addr, &state.trusted_proxies)
    };
    auth::revoke_prior_session_cookie(&state.identity, headers, &state.cookie_secret).await;
    let session = match state
        .identity
        .start_session(realm_id, user_id, access_generation, &ctx)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "create_session after federation failed");
            return handlers_common::server_error();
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
    )
    .await
}

async fn may_mail(state: &WebState, realm_id: &RealmId, recipient: &str, vouched: bool) -> bool {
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
) -> Response {
    let clear_bind = format!("{FED_BIND_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0");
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
    response
}

fn synthetic_federation_email(idp_id: &IdpId, external_sub: &str) -> String {
    format!("{external_sub}@fed.{}.local", idp_id.as_uuid())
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

fn audit_federation_completed(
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

fn audit_federation_linked(
    state: &Arc<WebState>,
    realm: &RealmId,
    idp: &IdpId,
    user: &UserId,
    mode: &str,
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
                &serde_json::json!({ "mode": mode }),
            )),
        },
    );
}

fn audit_federation_jit(state: &Arc<WebState>, realm: &RealmId, idp: &IdpId, user: &UserId) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user.as_uuid().to_string(),
            action: AuditAction::FederationJitProvisioned,
            resource_type: "federation_idp".to_string(),
            resource_id: idp.as_uuid().to_string(),
            metadata: None,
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

fn cookie_secret_32(state: &WebState) -> &[u8; 32] {
    auth::cookie_secret_bytes_32(&state.cookie_secret)
}

fn confirm_cookie_mac_for<'a>(cookie_val: &'a str, supplied: &str) -> Option<&'a str> {
    let (ticket_cookie, mac) = cookie_val.rsplit_once('.')?;
    crate::core::ct_eq_secret_str(ticket_cookie, supplied).then_some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICKET: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn confirm_cookie_mac_is_returned_when_the_ticket_matches() {
        let cookie = format!("{TICKET}.the-mac");
        assert_eq!(confirm_cookie_mac_for(&cookie, TICKET), Some("the-mac"));
    }

    #[test]
    fn confirm_cookie_same_length_ticket_mismatch_is_rejected() {
        let cookie = format!("{TICKET}.the-mac");
        let forged = format!("{}0", &TICKET[..TICKET.len() - 1]);
        assert_eq!(forged.len(), TICKET.len());
        assert_ne!(forged, TICKET);
        assert_eq!(confirm_cookie_mac_for(&cookie, &forged), None);
    }

    #[test]
    fn confirm_cookie_different_length_ticket_is_rejected() {
        let cookie = format!("{TICKET}.the-mac");
        assert_eq!(
            confirm_cookie_mac_for(&cookie, &TICKET[..TICKET.len() - 1]),
            None
        );
        assert_eq!(confirm_cookie_mac_for(&cookie, &format!("{TICKET}0")), None);
        assert_eq!(confirm_cookie_mac_for(&cookie, ""), None);
    }

    #[test]
    fn confirm_cookie_without_a_mac_separator_is_rejected() {
        assert_eq!(confirm_cookie_mac_for(TICKET, TICKET), None);
    }

    #[test]
    fn confirm_link_form_password_is_zeroized_and_redacted() {
        let form: ConfirmLinkForm =
            serde_urlencoded::from_str("ticket=t&password=CANARY-pw").expect("form parses");
        crate::core::secrets::assert_zeroize_on_drop(&form.password);
        assert_eq!(form.password.expose(), "CANARY-pw");
        let dbg = format!("{form:?}");
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }
}
