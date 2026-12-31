use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::core::{RealmId, UserId};
use crate::identity::federation::{
    compute_confirm_ticket_mac, verify_confirm_ticket_mac, ConfirmLinkTicket,
};
use crate::identity::{
    step_up_need, verify_step_up, CleartextPassword, IdentityError, SignedIn, StepUpError,
    StepUpNeed, StepUpProof, UserStatus,
};
use crate::protocol::client_info::{readable_client_ip, PeerAddr};

use super::account::step_up::{ProofFields, StepUpView};
use super::auth;
use super::federation::{
    audit_federation_completed, audit_federation_linked, complete_login, cookie_secret_32,
    inactive_realm, link_error_code, login_error, mail_link_made, may_mail, provider_sign_in,
    recorded, refused_by,
};
use super::handlers_common;
use super::realm_resolver;
use super::templates::render;
use super::WebState;

const CONFIRM_LINK_COOKIE: &str = "hearth_ui_fed_confirm";

const MAILED_LINK_COPY: &str = "Open the link in the same browser where you started to sign in. \
     It works once, for 10 minutes. To get a new link, sign in with your provider again.";

enum AccountProof {
    StepUp(SignedIn, StepUpNeed),
    SignIn,
    Password,
    MailedLink { recipient: String, token: String },
}

fn required_proof(
    state: &WebState,
    signed_in: Option<SignedIn>,
    ticket: &ConfirmLinkTicket,
) -> Result<AccountProof, IdentityError> {
    let (realm_id, user_id) = (&ticket.realm_id, &ticket.user_id);
    let user = state
        .identity
        .get_user(realm_id, user_id)?
        .ok_or(IdentityError::UserNotFound)?;
    let now = state.clock.now();
    let need = |by| step_up_need(&state.identity, realm_id, user_id, by, now);
    if let Some(signed_in) = signed_in {
        return Ok(AccountProof::StepUp(signed_in, need(signed_in)?));
    }
    match need(SignedIn::never())? {
        StepUpNeed::Password => return Ok(AccountProof::Password),
        StepUpNeed::SignInAgain if user.status() == UserStatus::Active => {}
        _ => return Ok(AccountProof::SignIn),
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
    let AccountProof::MailedLink { recipient, token } = required_proof(state, None, ticket)? else {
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

#[derive(Deserialize)]
pub struct ConfirmLinkForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub ticket: String,
    #[serde(flatten)]
    pub proof: ProofFields,
}

#[derive(Template)]
#[template(path = "ui/federation/confirm_link.html")]
struct ConfirmLinkPage {
    ticket: String,
    form_action: String,
    error: Option<String>,
    signed_in: bool,
    step_up: StepUpView,
    login_url: String,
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
    confirm_link_page_impl(&state, Some(&realm_name), &headers, None).await
}

pub async fn confirm_link_page(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    confirm_link_page_impl(&state, None, &headers, None).await
}

fn login_page(realm_name: Option<&str>) -> String {
    match realm_name {
        Some(name) => format!("/ui/realms/{name}/login"),
        None => "/ui/login".to_string(),
    }
}

fn signed_in_since(
    state: &WebState,
    headers: &HeaderMap,
    ticket: &ConfirmLinkTicket,
) -> Option<SignedIn> {
    auth::open_session_in_cookie(state, headers, &ticket.realm_id)
        .filter(|session| {
            *session.user_id() == ticket.user_id
                && session.created_at().as_micros() >= ticket.issued_at().as_micros()
        })
        .map(|session| SignedIn::from(&session))
}

async fn confirm_link_page_impl(
    state: &Arc<WebState>,
    realm_name: Option<&str>,
    headers: &HeaderMap,
    error: Option<String>,
) -> Response {
    let login_url = login_page(realm_name);
    let offered = match ticket_in_cookie(headers) {
        Some(ticket) => offered_ticket(state, realm_name, headers, ticket).await,
        None => None,
    };
    let Some((realm_id, _, ticket_rec)) = offered else {
        if super::link_token::read(headers).is_some() {
            return super::link_token::mark_spent(handlers_common::bad_request(MAILED_LINK_COPY));
        }
        return Redirect::to(&login_url).into_response();
    };
    let signed_in = signed_in_since(state, headers, &ticket_rec);
    let proof = match required_proof(state, signed_in, &ticket_rec) {
        Ok(proof) => proof,
        Err(e) => {
            tracing::warn!(error = %e, "federation: could not read the account to link");
            return handlers_common::server_error();
        }
    };
    let (need, proven_by_mail, awaits_mail) = match proof {
        AccountProof::StepUp(_, need) => (need, false, false),
        AccountProof::Password => (StepUpNeed::Password, false, false),
        AccountProof::SignIn => (StepUpNeed::SignInAgain, false, false),
        AccountProof::MailedLink { token, .. } if holds_mailed_link(headers, &token) => {
            (StepUpNeed::Nothing, true, false)
        }
        AccountProof::MailedLink { .. } => (StepUpNeed::SignInAgain, false, true),
    };
    let idp = state
        .identity
        .get_idp(&realm_id, &ticket_rec.identity.idp_id)
        .await
        .ok()
        .flatten();
    let form_action = confirm_link_path(realm_name);
    let (csrf_value, csrf_cookie) = auth::fresh_csrf_cookie(state.is_secure_request(headers));
    let tmpl = ConfirmLinkPage {
        ticket: ticket_rec.ticket.clone(),
        error,
        signed_in: signed_in.is_some(),
        step_up: StepUpView::of(state, &realm_id, need, &form_action).await,
        form_action,
        login_url,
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

async fn verify_link_password(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    page_realm: Option<&str>,
    realm: &str,
    offered: &ConfirmLinkTicket,
    password: CleartextPassword,
) -> Result<(), Response> {
    let (realm_id, user_id) = (&offered.realm_id, &offered.user_id);
    match state
        .identity
        .verify_password(realm_id, user_id, password)
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) | Err(IdentityError::InvalidCredential { .. }) => {
            Err(step_up_refused(state, page_realm, headers, &StepUpError::WrongPassword).await)
        }
        Err(IdentityError::RateLimited) => {
            Err(locked_account_response(state, realm_id, user_id).await)
        }
        Err(e) => {
            tracing::warn!(error = %e, "federation: the password could not be checked");
            let return_to = Some(offered.return_to.as_str());
            Err(login_error(realm, "fed_link_failed", return_to))
        }
    }
}

async fn step_up_refused(
    state: &Arc<WebState>,
    realm_name: Option<&str>,
    headers: &HeaderMap,
    refusal: &StepUpError,
) -> Response {
    let why = Some(refusal.to_string());
    let mut page = confirm_link_page_impl(state, realm_name, headers, why).await;
    if page.status() != StatusCode::OK {
        return page;
    }
    *page.status_mut() = StatusCode::FORBIDDEN;
    if let StepUpError::Locked { retry_after } | StepUpError::Overloaded { retry_after } = refusal {
        *page.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        crate::protocol::step_up::set_retry_after(&mut page, *retry_after);
    }
    page
}

async fn take_proven_ticket(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    page_realm: Option<&str>,
    realm: &str,
    offered: &ConfirmLinkTicket,
    sent: StepUpProof,
) -> Result<(ConfirmLinkTicket, bool), Response> {
    let (realm_id, user_id) = (&offered.realm_id, &offered.user_id);
    let signed_in = signed_in_since(state, headers, offered);
    let needed = match required_proof(state, signed_in, offered) {
        Ok(needed) => needed,
        Err(e) => {
            tracing::warn!(error = %e, "federation: could not read the account to link");
            return Err(handlers_common::server_error());
        }
    };
    let take = || take_ticket(state, realm_id, realm, &offered.ticket);
    match (needed, sent) {
        (AccountProof::StepUp(signed_in, _), sent) => {
            let now = state.clock.now();
            if let Err(refusal) =
                verify_step_up(&state.identity, realm_id, user_id, signed_in, now, sent).await
            {
                return Err(step_up_refused(state, page_realm, headers, &refusal).await);
            }
            Ok((take().await?, true))
        }
        (AccountProof::MailedLink { token, .. }, _) if holds_mailed_link(headers, &token) => {
            Ok((take().await?, false))
        }
        (AccountProof::Password, StepUpProof::Password(password)) => {
            let taken = crate::identity::gate()
                .admitted(async {
                    verify_link_password(state, headers, page_realm, realm, offered, password)
                        .await?;
                    Ok((take().await?, false))
                })
                .await;
            match taken {
                Ok(proven) => proven,
                Err(crate::identity::KdfGateError::Overloaded { retry_after }) => {
                    let page = confirm_link_path(page_realm);
                    Err(super::handlers::kdf_shed_html_response(
                        state,
                        retry_after,
                        Some(page),
                    ))
                }
                Err(crate::identity::KdfGateError::Join(e)) => {
                    tracing::warn!(error = %e, "confirm-link verify_password KDF task panicked");
                    Err(handlers_common::server_error())
                }
            }
        }
        _ => Err(Redirect::to(&confirm_link_path(Some(realm))).into_response()),
    }
}

async fn take_ticket(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    realm_name: &str,
    ticket: &str,
) -> Result<ConfirmLinkTicket, Response> {
    let taken = state
        .identity
        .take_confirm_link_ticket(realm_id, ticket)
        .await;
    taken.map_err(|_| Redirect::to(&login_page(Some(realm_name))).into_response())
}

async fn locked_account_response(
    state: &WebState,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Response {
    let retry_after = crate::identity::password_retry_after(&state.identity, realm_id, user_id);
    let mut resp = handlers_common::too_many_requests(
        state,
        realm_id,
        "Too many failed sign-in attempts for this account. Wait a few minutes, then sign in \
         with your identity provider again.",
    )
    .await;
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
        return login_error(&realm, "fed_link_failed", Some(&ticket_rec.return_to));
    }
    if let Some(answer) = inactive_realm(&state, &realm_id, &realm).await {
        return answer;
    }
    let sent = form.proof.into_proof(&state.public_origin_str(headers));
    let page = realm_name.as_deref();
    let (ticket_rec, signed_in) =
        match take_proven_ticket(&state, headers, page, &realm, &ticket_rec, sent).await {
            Ok(proven) => proven,
            Err(refusal) => return refusal,
        };
    if let Err(e) = state.identity.link_confirmed_identity(&ticket_rec).await {
        tracing::warn!(error = %e, "link_external_identity failed");
        let answer = login_error(&realm, link_error_code(&e), Some(&ticket_rec.return_to));
        return refused_by(&e, &realm_id, "link", answer);
    }
    audit_federation_linked(
        &state,
        &realm_id,
        &ticket_rec.identity.idp_id,
        &ticket_rec.user_id,
        "confirm",
        &ticket_rec.identity.external_sub,
    );
    mail_link_made(&state, &realm_id, &ticket_rec.user_id).await;
    if signed_in {
        audit_federation_completed(
            &state,
            &realm_id,
            &ticket_rec.identity.idp_id,
            &ticket_rec.user_id,
            true,
        );
        return super::link_token::mark_spent(Redirect::to(&ticket_rec.return_to).into_response());
    }
    super::link_token::mark_spent(
        complete_login(
            &state,
            headers,
            &super::required_action::client_context(&state, headers, peer_addr),
            &realm_id,
            &ticket_rec.user_id,
            (provider_sign_in(&ticket_rec.identity), true),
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
        crate::core::secrets::assert_zeroize_on_drop(&form.proof.password);
        let StepUpProof::Password(password) = form.proof.into_proof("") else {
            panic!("the password is the proof");
        };
        assert_eq!(password.as_bytes(), b"CANARY-pw");
        let dbg = format!("{password:?}");
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }
}
