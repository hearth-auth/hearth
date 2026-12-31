use std::sync::Arc;

use askama::Template;
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;

use crate::audit::Actor;
use crate::core::{RealmId, UserId};
use crate::identity::email::mask_email_address;
use crate::identity::{IdentityError, MailedCodeUse};
use crate::protocol::audit_log::signing_in;

use super::required_action::email_otp_hmac_key_bytes;
use super::templates::{render_status, Flash};
use super::{handlers_common, WebState};

#[derive(Debug, Deserialize)]
pub struct MailedCodeForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub code: String,
}

pub(super) struct Refusal {
    pub(super) message: &'static str,
    pub(super) status: StatusCode,
}

#[derive(Template)]
#[template(path = "ui/mailed_code.html")]
pub(super) struct MailedCodePage {
    pub(super) label: &'static str,
    pub(super) heading: &'static str,
    pub(super) purpose: &'static str,
    pub(super) send_url: String,
    pub(super) verify_url: String,
    pub(super) masked_email: String,
    pub(super) nonce: Option<String>,
    pub(super) error: Option<&'static str>,
    pub(super) chrome: bool,
    pub(super) active: &'static str,
    pub(super) user_email: Option<String>,
    pub(super) is_admin: bool,
    pub(super) narrow: bool,
    pub(super) flash: Option<Flash>,
    pub(super) csrf: Option<String>,
    pub(super) product_name: String,
    pub(super) logo_url: String,
    pub(super) realm_theme_url: Option<String>,
    pub(super) inline_theme_css: Option<String>,
}

impl MailedCodePage {
    pub(super) fn before_first_factor(
        state: &WebState,
        page: &str,
        query: &str,
        email: &str,
        csrf: Option<String>,
    ) -> Self {
        Self {
            label: "Required action",
            heading: "Confirm your email address",
            purpose: "This protects your account before you set up the first second factor.",
            send_url: format!("{page}/send{query}"),
            verify_url: format!("{page}/verify{query}"),
            masked_email: mask_email_address(email),
            nonce: None,
            error: None,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            narrow: true,
            flash: None,
            csrf,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        }
    }

    pub(super) fn show(&self) -> Response {
        render_status(self, StatusCode::OK)
    }

    pub(super) fn enter(mut self, nonce: &str, refusal: Option<Refusal>) -> Response {
        self.nonce = Some(nonce.to_string());
        match refusal {
            Some(refusal) => self.refused(&refusal),
            None => self.show(),
        }
    }

    pub(super) fn refused(mut self, refusal: &Refusal) -> Response {
        self.error = Some(refusal.message);
        render_status(&self, refusal.status)
    }
}

pub(super) async fn send(
    state: &Arc<WebState>,
    realm: &RealmId,
    email: &str,
    purpose: MailedCodeUse,
) -> Result<String, Refusal> {
    let Some(service) = state.email.as_ref() else {
        tracing::warn!("mailed code: email transport not configured");
        return Err(Refusal {
            message: "Email delivery is not configured. Contact your administrator.",
            status: StatusCode::SERVICE_UNAVAILABLE,
        });
    };
    let key = email_otp_hmac_key_bytes(state);
    let now = u64::try_from(state.clock.now().as_secs()).unwrap_or_default();
    state
        .identity
        .issue_email_otp(realm, email, &key, service, purpose, now)
        .await
        .map_err(|e| {
            tracing::warn!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                "mailed code: not sent"
            );
            match e {
                IdentityError::RateLimited => Refusal {
                    message: "Too many codes were requested. Wait a few minutes, then ask for a \
                              new one.",
                    status: StatusCode::TOO_MANY_REQUESTS,
                },
                _ => Refusal {
                    message: "Failed to send verification code. Please try again.",
                    status: StatusCode::SERVICE_UNAVAILABLE,
                },
            }
        })
}

pub(super) async fn check(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    email: &str,
    purpose: MailedCodeUse,
    form: &MailedCodeForm,
    client_ip: Option<&str>,
) -> Result<(), Refusal> {
    let wrong = |message| Refusal {
        message,
        status: StatusCode::UNPROCESSABLE_ENTITY,
    };
    let identity = &state.identity;
    let code = form.code.trim();
    if form.nonce.is_empty() || code.is_empty() {
        return Err(wrong("Invalid submission."));
    }
    let guess = identity.claim_second_factor_guess(realm, user_id).await;
    if guess.is_err() {
        return Err(Refusal {
            message: "Too many failed attempts. Please wait a few minutes and try again.",
            status: StatusCode::TOO_MANY_REQUESTS,
        });
    }
    let key = email_otp_hmac_key_bytes(state);
    let now = u64::try_from(state.clock.now().as_secs()).unwrap_or_default();
    let verified = identity
        .verify_email_otp(realm, &form.nonce, email, code, &key, purpose, now)
        .await;
    if let Err(e) = verified {
        identity
            .acting_as(signing_in(Actor::User(user_id.clone()), client_ip))
            .record_second_factor_failure(realm, user_id)
            .await;
        return Err(wrong(match e {
            IdentityError::EmailOtpSpent => handlers_common::EMAIL_CODE_SPENT,
            _ => "This code is not correct. Try again.",
        }));
    }
    identity.clear_second_factor_failures(realm, user_id).await;
    Ok(())
}
