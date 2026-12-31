use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::abuse::device_approval::{DeviceApprovalDecision, DeviceApprovalGuard};
use crate::core::{ClientId, RealmId};
use crate::identity::user_code::USER_CODE_LENGTH;
use crate::identity::{ConsentKey, IdentityError, SessionContext};
use crate::protocol::client_info::PeerAddr;

use super::super::auth::UiSession;
use super::super::consent_view::ConsentView;
use super::super::templates::render;
use super::super::WebState;
use super::dashboard::is_admin;
use super::register::captcha_client_ip;

#[derive(Debug, Deserialize)]
pub struct DeviceApproveParams {
    pub flash: Option<String>,
    pub user_code: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/device_approve.html")]
pub struct DeviceApproveTemplate {
    pub chrome: bool,
    pub active: &'static str,
    pub user_email: Option<String>,
    pub is_admin: bool,
    pub flash: Option<super::templates::Flash>,
    pub csrf: Option<String>,
    pub narrow: bool,
    pub product_name: String,
    pub logo_url: String,
    pub realm_theme_url: Option<String>,
    pub inline_theme_css: Option<String>,
    pub pending: Option<(DevicePendingView, ConsentView)>,
    pub shown_code: String,
}

pub struct DevicePendingView {
    pub client_name: String,
    pub client_logo_url: Option<String>,
    pub user_code: String,
}

#[derive(Debug, Deserialize)]
pub struct DeviceApproveForm {
    pub user_code: String,
    #[serde(default)]
    pub csrf_token: Option<String>,
    #[serde(default)]
    pub decision: Option<String>,
}

fn bare_code(typed: &str) -> String {
    typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn grouped_code(code: &str) -> String {
    match code.split_at_checked(USER_CODE_LENGTH / 2) {
        Some((head, tail)) if !tail.is_empty() => {
            let tail: String = tail.chars().take(USER_CODE_LENGTH / 2).collect();
            format!("{head}-{tail}")
        }
        _ => code.to_string(),
    }
}

pub async fn device_approve_form(
    State(state): State<Arc<WebState>>,
    session: super::auth::UiSession,
    Query(params): Query<DeviceApproveParams>,
) -> Response {
    let admin = is_admin(&state, &session);
    let flash = match params.flash.as_deref() {
        Some("approved") => Some(super::templates::Flash {
            kind: "success",
            message: "Device approved successfully.".to_string(),
        }),
        Some("expired") => Some(super::templates::Flash {
            kind: "error",
            message: "That device code has expired.".to_string(),
        }),
        Some("invalid") => Some(super::templates::Flash {
            kind: "error",
            message: "Invalid device code. Please check and try again.".to_string(),
        }),
        Some("denied") => Some(super::templates::Flash {
            kind: "success",
            message: "Device access denied.".to_string(),
        }),
        _ => None,
    };

    render(&DeviceApproveTemplate {
        chrome: true,
        active: "",
        user_email: Some(session.label()),
        is_admin: admin,
        flash,
        csrf: session.csrf.clone(),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        pending: None,
        shown_code: grouped_code(&bare_code(params.user_code.as_deref().unwrap_or_default())),
    })
}

pub async fn device_approve_form_scoped(
    state: State<Arc<WebState>>,
    session: Result<super::auth::UiSession, Response>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    params: Query<DeviceApproveParams>,
) -> Response {
    let realm = match state.identity.get_realm_by_name(&realm_name).await {
        Ok(Some(realm)) => realm,
        Ok(None) => return super::handlers_common::not_found("Realm not found"),
        Err(e) => return super::handlers_common::lookup_failed(&e),
    };
    match session {
        Ok(session) if &session.realm_id == realm.id() => {
            device_approve_form(state, session, params).await
        }
        Err(to_sign_in) => to_sign_in,
        Ok(_) => {
            let code = bare_code(params.user_code.as_deref().unwrap_or_default());
            let page = format!("/ui/realms/{realm_name}/device?user_code={code}");
            let to = form_urlencoded::Serializer::new(String::new())
                .append_pair("return_to", &page)
                .finish();
            let login = super::auth::login_url_for_realm(Some(&realm_name));
            Redirect::to(&format!("{login}?{to}")).into_response()
        }
    }
}

pub async fn device_approve_submit(
    State(state): State<Arc<WebState>>,
    session: super::auth::UiSession,
    headers: HeaderMap,
    PeerAddr(peer_addr): PeerAddr,
    Form(form): Form<DeviceApproveForm>,
) -> Response {
    if let Err(resp) =
        super::auth::verify_csrf_form_field(&session, form.csrf_token.as_deref().unwrap_or(""))
    {
        return resp;
    }

    let guard_key = format!(
        "{}:{}",
        session.realm_id.as_uuid(),
        session.user_id.as_uuid()
    );
    let peer_ip = captcha_client_ip(&headers, peer_addr, &state.trusted_proxies);

    match state
        .device_approval_guard
        .check(&guard_key, peer_ip, &session.realm_id)
    {
        DeviceApprovalDecision::Allow => {}
        decision => return device_approval_refusal(decision),
    }

    let code = bare_code(&form.user_code);

    if code.is_empty() || code.len() > USER_CODE_LENGTH {
        let decision = state.device_approval_guard.record_failure(&guard_key);
        if decision != DeviceApprovalDecision::Allow {
            return device_approval_refusal(decision);
        }
        return Redirect::to("/ui/device?flash=invalid").into_response();
    }

    match form.decision.as_deref() {
        Some("approve") => {}
        Some("deny") => return deny_device(&state, &session, &guard_key, &code).await,
        _ => return confirm_device(&state, &session, &guard_key, &code).await,
    }

    let client_id = match state
        .identity
        .pending_device_authorization(&session.realm_id, &code)
        .await
    {
        Ok(pending) => pending.map(|p| p.client_id),
        Err(IdentityError::DeviceCodeExpired | IdentityError::InvalidAuthorizationCode) => None,
        Err(e) => return device_lookup_failed(&e),
    };
    if let Some(client_id) = client_id.as_ref() {
        if let Some(refusal) = device_mfa_use_gate(&state, &session, client_id, &code).await {
            return refusal;
        }
    }

    let access_generation = match super::required_action::generation_of_open_session(
        &state,
        &session.realm_id,
        &session.user_id,
        Some(&session.session_id),
    )
    .await
    {
        Ok(generation) => generation,
        Err(response) => return response,
    };
    let now = state.clock.now();
    if let Some(ra_response) = super::required_action::start_browser_actions(
        &state,
        &session.realm_id,
        &session.user_id,
        Some("/ui/device"),
        &SessionContext {
            mfa_proof: session.mfa_proof,
            sign_in: session.sign_in,
            ..super::required_action::client_context(&state, &headers, peer_addr)
        },
        access_generation,
        super::auth::FirstFactor::of_sign_in(session.sign_in),
        &headers,
        now,
        &super::required_action::ActionScope {
            client_id: client_id.as_ref(),
            set_up: None,
            open_session: Some((session.signed_in(), "/ui/device")),
        },
    )
    .await
    {
        return ra_response;
    }
    finish_device_approval(&state, &session, &code).await
}

pub(in crate::protocol::web) async fn finish_device_approval(
    state: &Arc<WebState>,
    session: &UiSession,
    code: &str,
) -> Response {
    let (realm, user_id) = (&session.realm_id, &session.user_id);
    let guard_key = format!("{}:{}", realm.as_uuid(), user_id.as_uuid());
    if let Err(resp) = record_device_consent(state, realm, user_id, code).await {
        return resp;
    }
    match state
        .identity
        .approve_device_from_session(
            realm,
            code,
            &session.session_id,
            session.client_ip.as_deref(),
        )
        .await
    {
        Ok(()) => {
            state.device_approval_guard.record_success(&guard_key);
            Redirect::to("/ui/device?flash=approved").into_response()
        }
        Err(e @ IdentityError::Storage(_)) => device_lookup_failed(&e),
        Err(e) => {
            tracing::warn!(error = %e, "device_approve: approve_device failed");
            let decision = state.device_approval_guard.record_failure(&guard_key);
            if decision != DeviceApprovalDecision::Allow {
                return device_approval_refusal(decision);
            }
            let flash = if matches!(e, IdentityError::DeviceCodeExpired) {
                "expired"
            } else {
                "invalid"
            };
            Redirect::to(&format!("/ui/device?flash={flash}")).into_response()
        }
    }
}

fn asked_consent(
    user_id: &crate::core::UserId,
    pending: &crate::identity::oidc::PendingDeviceAuthorization,
) -> (ConsentKey, Vec<String>) {
    let scopes = pending.scope.as_deref().unwrap_or_default();
    let key = ConsentKey {
        user_id: user_id.clone(),
        client_id: pending.client_id.clone(),
        org_id: None,
        resource: pending.resource.clone(),
    };
    (key, scopes.split_whitespace().map(str::to_string).collect())
}

async fn record_device_consent(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &crate::core::UserId,
    code: &str,
) -> Result<(), Response> {
    let pending = match state
        .identity
        .pending_device_authorization(realm, code)
        .await
    {
        Ok(Some(pending)) => pending,
        Ok(None)
        | Err(IdentityError::DeviceCodeExpired | IdentityError::InvalidAuthorizationCode) => {
            return Ok(());
        }
        Err(e) => return Err(device_lookup_failed(&e)),
    };
    let client = match state.identity.get_client(realm, &pending.client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return Ok(()),
        Err(e) => return Err(device_lookup_failed(&e)),
    };
    if !client.has_consent_step() {
        return Ok(());
    }
    let (key, scopes) = asked_consent(user_id, &pending);
    let grant = crate::identity::ConsentGrant {
        key,
        scopes,
        via: crate::identity::ConsentSurface::Device,
    };
    let granted = state.identity.grant_consent(realm, &grant).await;
    granted.map(drop).map_err(|e| device_lookup_failed(&e))
}

fn device_lookup_failed(err: &IdentityError) -> Response {
    tracing::warn!(error = %err, "device page: the store did not answer");
    super::handlers_common::lookup_failed(err)
}

async fn device_mfa_use_gate(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    client_id: &ClientId,
    code: &str,
) -> Option<Response> {
    match super::second_factor::must_sign_in_again(
        state,
        &session.realm_id,
        &session.user_id,
        client_id,
        session.sign_in,
        session.mfa_proof,
    )
    .await
    {
        Ok(false) => return None,
        Ok(true) => {}
        Err(e) => {
            tracing::warn!(error = %e, "device_approve: factor lookup failed at the MFA-use gate");
            return Some(super::handlers_common::server_error());
        }
    }
    if let Err(e) = state
        .identity
        .require_new_sign_in(&session.realm_id, &session.session_id)
        .await
    {
        tracing::warn!(error = %e, "device_approve: revoking an unproved session failed");
        return Some(super::handlers_common::server_error());
    }
    Some(Redirect::to(&format!("/ui/device?user_code={code}")).into_response())
}

async fn confirm_device(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    guard_key: &str,
    code: &str,
) -> Response {
    let pending = match state
        .identity
        .pending_device_authorization(&session.realm_id, code)
        .await
    {
        Ok(Some(pending)) => pending,
        Err(IdentityError::DeviceCodeExpired) => {
            return Redirect::to("/ui/device?flash=expired").into_response();
        }
        Ok(None) | Err(IdentityError::InvalidAuthorizationCode) => {
            let decision = state.device_approval_guard.record_failure(guard_key);
            if decision != DeviceApprovalDecision::Allow {
                return device_approval_refusal(decision);
            }
            return Redirect::to("/ui/device?flash=invalid").into_response();
        }
        Err(e) => return device_lookup_failed(&e),
    };
    let client = match state
        .identity
        .get_client(&session.realm_id, &pending.client_id)
        .await
    {
        Ok(Some(client)) => client,
        Ok(None) => return Redirect::to("/ui/device?flash=invalid").into_response(),
        Err(e) => return device_lookup_failed(&e),
    };
    let (key, scopes) = asked_consent(&session.user_id, &pending);
    let consent = match ConsentView::load(state, &session.realm_id, &key, &scopes).await {
        Ok(consent) => consent,
        Err(e) => return device_lookup_failed(&e),
    };
    let mut resp = render(&DeviceApproveTemplate {
        chrome: true,
        active: "",
        user_email: Some(session.label()),
        is_admin: is_admin(state, session),
        flash: None,
        csrf: session.csrf.clone(),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        pending: Some((
            DevicePendingView {
                client_name: client.client_name().to_string(),
                client_logo_url: client.client_logo_url().map(str::to_string),
                user_code: code.to_string(),
            },
            consent,
        )),
        shown_code: grouped_code(code),
    });
    super::super::security::allow_image(&mut resp, client.client_logo_url());
    resp
}

async fn deny_device(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    guard_key: &str,
    code: &str,
) -> Response {
    match state
        .identity
        .deny_device(&session.realm_id, code, &session.user_id)
        .await
    {
        Ok(()) => Redirect::to("/ui/device?flash=denied").into_response(),
        Err(IdentityError::DeviceCodeExpired) => {
            let decision = state.device_approval_guard.record_failure(guard_key);
            if decision != DeviceApprovalDecision::Allow {
                return device_approval_refusal(decision);
            }
            Redirect::to("/ui/device?flash=expired").into_response()
        }
        Err(e @ IdentityError::Storage(_)) => device_lookup_failed(&e),
        Err(e) => {
            tracing::warn!(error = %e, "device_approve: deny_device failed");
            let decision = state.device_approval_guard.record_failure(guard_key);
            if decision != DeviceApprovalDecision::Allow {
                return device_approval_refusal(decision);
            }
            Redirect::to("/ui/device?flash=invalid").into_response()
        }
    }
}

fn device_approval_refusal(decision: DeviceApprovalDecision) -> Response {
    let retry_after = match decision {
        DeviceApprovalDecision::LockedOut { until, .. } => {
            DeviceApprovalGuard::retry_after_secs(until)
        }
        _ => 1,
    };
    tracing::warn!(?decision, "device_approve: refused by brute-force guard");
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, retry_after.to_string())],
        "Too many device approval attempts. Please wait and try again.",
    )
        .into_response()
}
