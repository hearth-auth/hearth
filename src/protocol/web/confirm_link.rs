use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::core::{FormSecret, RealmId, UserId};
use crate::identity::federation::{
    compute_confirm_ticket_mac, verify_confirm_ticket_mac, ConfirmLinkTicket,
};
use crate::identity::{IdentityError, UserStatus};
use crate::protocol::client_info::{readable_client_ip, PeerAddr};

use super::auth;
use super::federation::{
    audit_federation_completed, audit_federation_linked, complete_login, cookie_secret_32,
    inactive_realm, link_error_code, login_error, may_mail, recorded, refused_by,
};
use super::handlers_common;
use super::realm_resolver;
use super::templates::render;
use super::WebState;

const CONFIRM_LINK_COOKIE: &str = "hearth_ui_fed_confirm";

const MAILED_LINK_COPY: &str = "Open the link in the same browser where you started to sign in. \
     It works once, for 10 minutes. To get a new link, sign in with your provider again.";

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

pub(super) async fn confirm_link_redirect(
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
    signed_in: bool,
    has_password: bool,
    login_url: String,
    sign_in_url: String,
    external_email: String,
    idp_display_name: String,
    proven_by_mail: bool,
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
        if super::link_token::read(&headers).is_some() {
            return super::link_token::mark_spent(handlers_common::bad_request(MAILED_LINK_COPY));
        }
        return Redirect::to(&login_url).into_response();
    };
    let signed_in = signed_in_since(&state, &headers, &ticket_rec);
    let (proven_by_mail, awaits_mail) = match required_proof(&state, &ticket_rec).await {
        Ok(AccountProof::Password) => (false, false),
        Ok(AccountProof::MailedLink { token, .. }) => {
            let held = holds_mailed_link(&headers, &token);
            (held, !signed_in && !held)
        }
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
        signed_in,
        has_password,
        login_url,
        sign_in_url,
        external_email: ticket_rec.identity.email.clone(),
        idp_display_name: idp.map_or_else(|| "external IdP".to_string(), |c| c.display_name),
        proven_by_mail,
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
    let answer = confirm_link_submit_impl(
        Arc::clone(&state),
        Some(realm_name),
        &headers,
        peer_addr,
        form,
    )
    .await;
    recorded(&state, &headers, peer_addr, answer).await
}

pub async fn confirm_link_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<ConfirmLinkForm>,
) -> Response {
    let answer =
        confirm_link_submit_impl(Arc::clone(&state), None, &headers, peer_addr, form).await;
    recorded(&state, &headers, peer_addr, answer).await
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
    realm_name: &str,
    ticket: &ConfirmLinkTicket,
    password: &FormSecret,
) -> Result<(), Response> {
    match required_proof(state, ticket).await {
        Ok(AccountProof::Password) => {
            let (realm_id, user_id) = (&ticket.realm_id, &ticket.user_id);
            verify_link_password(state, realm_id, realm_name, user_id, password).await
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
    realm_name: &str,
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
        Err(IdentityError::RateLimited) => Err(locked_account_response(state, realm_id, user_id)),
        _ => Err(login_error(realm_name, "fed_link_failed", None)),
    }
}

async fn take_confirmed_ticket(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm_id: &RealmId,
    realm_name: &str,
    form: &ConfirmLinkForm,
) -> Result<(ConfirmLinkTicket, bool), Response> {
    let Ok(ticket) = state
        .identity
        .take_confirm_link_ticket(realm_id, &form.ticket)
        .await
    else {
        return Err(Redirect::to(&login_page(Some(realm_name))).into_response());
    };
    let signed_in = signed_in_since(state, headers, &ticket);
    if !signed_in {
        prove_account(state, headers, realm_name, &ticket, &form.password).await?;
    }
    Ok((ticket, signed_in))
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
    (genuine && connector.issuer == offered.identity.issuer)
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
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    form: ConfirmLinkForm,
) -> Response {
    match auth::csrf_cookie_value_from_headers(headers) {
        Some(cookie) if auth::csrf_token_eq(cookie, form.csrf.as_str()) => {}
        _ => return auth::csrf_failure_response(),
    }

    let login_url = login_page(realm_name.as_deref());
    let Some((realm_id, realm, ticket_rec)) =
        offered_ticket(&state, realm_name.as_deref(), headers, &form.ticket).await
    else {
        return Redirect::to(&login_url).into_response();
    };
    let client_ip = readable_client_ip(headers, peer_addr, &state.trusted_proxies);
    if state
        .identity
        .check_realm_network_policy(&realm_id, client_ip.as_deref())
        .await
        .is_err()
    {
        return login_error(&realm, "fed_link_failed", None);
    }
    if let Some(answer) = inactive_realm(&state, &realm_id, &realm).await {
        return answer;
    }
    if form.password.is_empty() && !signed_in_since(&state, headers, &ticket_rec) {
        let mailed = match required_proof(&state, &ticket_rec).await {
            Ok(AccountProof::Password) => false,
            Ok(AccountProof::MailedLink { token, .. }) => holds_mailed_link(headers, &token),
            Err(e) => {
                tracing::warn!(error = %e, "federation: could not read the account to link");
                return handlers_common::server_error();
            }
        };
        if !mailed {
            let confirm_page = confirm_link_path(Some(&realm));
            return Redirect::to(&confirm_page).into_response();
        }
    }
    let taken = crate::identity::gate()
        .admitted(take_confirmed_ticket(
            &state, headers, &realm_id, &realm, &form,
        ))
        .await;
    let (ticket_rec, signed_in) = match taken {
        Ok(Ok(proven)) => proven,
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
            &ticket_rec.identity.issuer,
            &ticket_rec.identity.external_sub,
        )
        .await
    {
        tracing::warn!(error = %e, "link_external_identity failed");
        let answer = login_error(&realm, link_error_code(&e), None);
        return refused_by(&e, &realm_id, "link", answer);
    }
    audit_federation_linked(
        &state,
        &realm_id,
        &ticket_rec.identity.idp_id,
        &ticket_rec.user_id,
        "confirm",
    );
    let link = (&ticket_rec.identity.idp_id, true);
    if signed_in {
        audit_federation_completed(&state, &realm_id, link.0, &ticket_rec.user_id, link.1);
        return super::link_token::mark_spent(Redirect::to(&ticket_rec.return_to).into_response());
    }
    super::link_token::mark_spent(
        complete_login(
            &state,
            headers,
            peer_addr,
            &realm_id,
            &ticket_rec.user_id,
            link,
            &ticket_rec.return_to,
        )
        .await,
    )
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
