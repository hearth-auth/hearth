use std::collections::BTreeMap;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::ra_token::RaClaims;
use crate::identity::{AttributeDefinition, RequiredAction};
use crate::protocol::client_info::PeerAddr;

use super::super::templates::{render, Flash};
use super::super::{handlers_common, WebState};

const FIELD_PREFIX: &str = "attr.";

struct AskedField {
    def: AttributeDefinition,
    id: String,
    typed: String,
    problem: Option<String>,
    described_by: String,
}

impl AskedField {
    fn new(
        number: usize,
        def: AttributeDefinition,
        answers: Option<&BTreeMap<String, String>>,
    ) -> Self {
        let id = format!("attr-{number}");
        let typed = answers
            .and_then(|a| a.get(&def.key))
            .cloned()
            .unwrap_or_default();
        let problem = answers.and_then(|_| def.check_answer(&typed).err());
        let notes = [
            problem.as_ref().map(|_| format!("{id}-error")),
            def.description_str().map(|_| format!("{id}-hint")),
        ];
        Self {
            described_by: notes.into_iter().flatten().collect::<Vec<_>>().join(" "),
            def,
            id,
            typed,
            problem,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/required_action/complete_profile.html")]
struct CompleteProfileTemplate {
    error: Option<String>,
    fields: Vec<AskedField>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn complete_profile_page(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let now = state.clock.now();
    let (realm, claims, _) = match super::validated_ra_session_at(&state, &headers, now).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let user_id = match super::ra_claims_user_id(&claims) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    if let Some(next) = unless_only_this_is_left(&claims) {
        return next;
    }
    let asked = match asked_of(&state, &realm, &user_id).await {
        Ok(asked) => asked,
        Err(response) => return response,
    };
    if asked.is_empty() {
        return super::skip_satisfied_action(
            &state,
            &realm,
            &user_id,
            claims,
            RequiredAction::CompleteProfile,
            "nothing_missing",
            &super::client_context(&state, &headers, peer_addr),
            state.is_secure_request(&headers),
            now,
        )
        .await;
    }
    render_form(&state, &headers, asked, None, None)
}

pub async fn complete_profile_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let now = state.clock.now();
    let (realm, claims, _) = match super::validated_ra_session_at(&state, &headers, now).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let csrf = form.iter().find(|(name, _)| name == "_csrf");
    if !super::ra_form_ok(&state, &headers, csrf.map_or("", |(_, token)| token)) {
        return super::forbidden_page();
    }
    let user_id = match super::ra_claims_user_id(&claims) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    if let Some(next) = unless_only_this_is_left(&claims) {
        return next;
    }
    let answers: BTreeMap<String, String> = form
        .into_iter()
        .filter_map(|(name, value)| Some((name.strip_prefix(FIELD_PREFIX)?.to_string(), value)))
        .collect();

    match state
        .identity
        .complete_profile(&realm, &user_id, &answers)
        .await
    {
        Ok(true) => record_completed(&state, &realm, &user_id),
        Ok(false) => {}
        Err(IdentityError::InvalidAttribute { reason }) => {
            return match asked_of(&state, &realm, &user_id).await {
                Ok(asked) => render_form(&state, &headers, asked, Some(&answers), Some(reason)),
                Err(response) => response,
            };
        }
        Err(e) => {
            tracing::warn!(error = %e, "complete_profile_submit: the answers were not stored");
            return handlers_common::server_error();
        }
    }
    super::advance_flow(
        &state,
        &realm,
        claims,
        RequiredAction::CompleteProfile,
        &super::client_context(&state, &headers, peer_addr),
        state.is_secure_request(&headers),
        now,
    )
    .await
}

fn unless_only_this_is_left(claims: &RaClaims) -> Option<Response> {
    let this = RequiredAction::CompleteProfile;
    let mut pending = claims.pending_actions.iter().copied();
    match pending.find(|action| action.priority() < this.priority()) {
        Some(earlier) => {
            let page = format!("/required-action/{}", earlier.as_path_segment());
            Some(Redirect::to(&page).into_response())
        }
        None => super::unless_pending(claims, this),
    }
}

async fn asked_of(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
) -> Result<Vec<AttributeDefinition>, Response> {
    let user = state.identity.get_user(realm, user_id);
    let (Ok(Some(user)), Ok(Some(realm))) = (user, state.identity.get_realm(realm).await) else {
        return Err(handlers_common::server_error());
    };
    if !user
        .required_actions()
        .contains(&RequiredAction::CompleteProfile)
    {
        return Ok(Vec::new());
    }
    let definitions = realm.config().attribute_definitions.as_ref();
    Ok(definitions.map_or_else(Vec::new, |d| d.to_ask(user.attributes()).cloned().collect()))
}

fn render_form(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    asked: Vec<AttributeDefinition>,
    answers: Option<&BTreeMap<String, String>>,
    reason: Option<String>,
) -> Response {
    let fields: Vec<AskedField> = (1..)
        .zip(asked)
        .map(|(number, def)| AskedField::new(number, def, answers))
        .collect();
    let error = if fields.iter().any(|field| field.problem.is_some()) {
        Some("Check the marked details.".to_string())
    } else {
        reason
    };
    render(&CompleteProfileTemplate {
        error,
        fields,
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: super::ra_form_token(state, headers),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

#[derive(serde::Serialize)]
struct Completed {
    action_type: &'static str,
}

fn record_completed(state: &Arc<WebState>, realm: &RealmId, user_id: &UserId) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user_id.as_uuid().to_string(),
            action: AuditAction::RequiredActionCompleted,
            resource_type: "user".to_string(),
            resource_id: user_id.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&Completed {
                action_type: RequiredAction::CompleteProfile.as_path_segment(),
            })),
        },
    );
}
