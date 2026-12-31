use super::*;
use crate::core::AgentId;
use crate::identity::{
    Agent, AgentLoginRequest, AgentNotServed, AgentOwner, AgentStatus, CreateAgentRequest,
    IdentityFacade, ListAgentsQuery,
};
use crate::protocol::web::approval_view::visible;
use crate::protocol::web::format_ts_iso;

const AGENTS_PER_PAGE: usize = 25;

struct AgentRow {
    id: String,
    name: String,
    description: String,
    owner: String,
    status: &'static str,
    status_class: &'static str,
    not_served: Option<&'static str>,
    created: String,
    created_iso: String,
    max_delegation_depth: u8,
    endpoint_url: Option<String>,
}

struct LoginView {
    client_id: String,
    scopes: Vec<String>,
    method: &'static str,
}

#[derive(Template)]
#[template(path = "ui/admin/agents/list.html")]
struct AgentListTemplate {
    realm_name: String,
    agents: Vec<AgentRow>,
    status_filter: String,
    paged: bool,
    next_cursor: Option<String>,
    flash: Option<Flash>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/agents/new.html")]
struct AgentNewTemplate {
    realm_name: String,
    form: AgentForm,
    error: Option<String>,
    flash: Option<Flash>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/agents/detail.html")]
struct AgentDetailTemplate {
    realm_name: String,
    agent: AgentRow,
    login: Option<LoginView>,
    client_secret: Option<String>,
    flash: Option<Flash>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AgentListParams {
    pub status: Option<String>,
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AgentForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub scopes: String,
    #[serde(default)]
    pub max_delegation_depth: String,
    #[serde(default)]
    pub endpoint_url: String,
}

#[derive(Debug, Deserialize)]
pub struct AgentActionForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

enum FormRefusal {
    Say(String),
    Fail(IdentityError),
}

impl From<IdentityError> for FormRefusal {
    fn from(e: IdentityError) -> Self {
        refusal_text(&e).map_or(Self::Fail(e), Self::Say)
    }
}

fn refusal_text(e: &IdentityError) -> Option<String> {
    match e {
        IdentityError::InvalidInput { reason } | IdentityError::InvalidScope { reason } => {
            Some(reason.clone())
        }
        IdentityError::AgentOwnerInactive
        | IdentityError::AgentRevoked
        | IdentityError::AgentNotReady { .. }
        | IdentityError::QuotaExceeded { .. }
        | IdentityError::RealmSuspended => Some(e.to_string()),
        _ => None,
    }
}

fn agents_url(target: &TargetRealm) -> String {
    format!("/ui/admin/realms/{}/agents", target.0.name())
}

pub(super) fn agent_url(target: &TargetRealm, id: &AgentId) -> String {
    format!("{}/{}", agents_url(target), id.as_uuid())
}

fn login_id(id: &AgentId) -> ClientId {
    ClientId::new(*id.as_uuid())
}

fn parse_id(raw: &str) -> Result<AgentId, Response> {
    raw.parse::<uuid::Uuid>()
        .map(AgentId::new)
        .map_err(|_| super::handlers_common::not_found("Agent not found"))
}

fn parse_status(raw: &str) -> Option<AgentStatus> {
    match raw {
        "active" => Some(AgentStatus::Active),
        "suspended" => Some(AgentStatus::Suspended),
        "revoked" => Some(AgentStatus::Revoked),
        _ => None,
    }
}

async fn owner_label(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    owner: &AgentOwner,
) -> Result<String, IdentityError> {
    Ok(match owner {
        AgentOwner::User(id) => match identity.get_user(realm_id, id)? {
            Some(user) => user.email().to_string(),
            None => format!("Deleted user {}", id.as_uuid()),
        },
        AgentOwner::Organization(id) => match identity.get_organization(realm_id, id).await? {
            Some(org) => format!("{} (organization)", visible(org.name())),
            None => format!("Deleted organization {}", id.as_uuid()),
        },
    })
}

async fn agent_rows(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    agents: &[Agent],
) -> Result<Vec<AgentRow>, IdentityError> {
    let reasons = identity.agents_not_served(realm_id, agents).await?;
    let mut rows = Vec::with_capacity(agents.len());
    for (agent, reason) in agents.iter().zip(reasons) {
        let (status, status_class) = match agent.status() {
            AgentStatus::Active => ("Active", "bg-success/[0.12] text-success-fg"),
            AgentStatus::Suspended => ("Suspended", "bg-warning/[0.12] text-warning-fg"),
            AgentStatus::Revoked => ("Revoked", "bg-danger/[0.12] text-danger-fg"),
        };
        rows.push(AgentRow {
            id: agent.id().as_uuid().to_string(),
            name: visible(agent.display_name()),
            description: agent.description().to_string(),
            owner: owner_label(identity, realm_id, agent.owner()).await?,
            status,
            status_class,
            not_served: reason.map(|reason| match reason {
                AgentNotServed::OwnerDisabled => "Not served: the owner is disabled",
                AgentNotServed::OwnerDeleted => "Not served: the owner is deleted",
            }),
            created: format_ts(agent.created_at()),
            created_iso: format_ts_iso(agent.created_at()),
            max_delegation_depth: agent.max_delegation_depth(),
            endpoint_url: agent.endpoint_url().map(str::to_string),
        });
    }
    Ok(rows)
}

pub async fn admin_agents_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    headers: axum::http::HeaderMap,
    DedupQuery(params): DedupQuery<AgentListParams>,
) -> Response {
    let status = params.status.as_deref().and_then(parse_status);
    let query = ListAgentsQuery {
        status,
        ..ListAgentsQuery::default()
    };
    let cursor = params.cursor.filter(|cursor| !cursor.is_empty());
    let listed = async {
        let page = state
            .identity
            .list_agents(target.id(), &query, cursor.as_deref(), AGENTS_PER_PAGE)
            .await?;
        let rows = agent_rows(&state.identity, target.id(), &page.items).await?;
        Ok::<_, IdentityError>((rows, page.next_cursor))
    };
    let (agents, next_cursor) = match listed.await {
        Ok(listed) => listed,
        Err(IdentityError::InvalidInput { .. }) => {
            return super::handlers_common::bad_request("This link to a page is not valid.")
        }
        Err(e) => return super::handlers_common::lookup_failed(&e),
    };
    let page = render(&AgentListTemplate {
        realm_name: target.0.name().to_string(),
        agents,
        status_filter: params
            .status
            .filter(|_| status.is_some())
            .unwrap_or_default(),
        paged: cursor.is_some(),
        next_cursor,
        flash: super::templates::take_flash_cookie(&headers),
        chrome: true,
        active: "agents",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name_for(target.id()),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    });
    super::templates::drop_shown_flash(page, &headers, state.is_secure_request(&headers))
}

fn new_page(
    state: &WebState,
    session: &super::auth::UiSession,
    target: &TargetRealm,
    form: AgentForm,
    error: Option<String>,
) -> Response {
    render(&AgentNewTemplate {
        realm_name: target.0.name().to_string(),
        form,
        error,
        flash: None,
        chrome: true,
        active: "agents",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name_for(target.id()),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub async fn admin_agent_new_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
) -> Response {
    let form = AgentForm {
        csrf: String::new(),
        display_name: String::new(),
        description: String::new(),
        owner: String::new(),
        scopes: String::new(),
        max_delegation_depth: "1".to_string(),
        endpoint_url: String::new(),
    };
    new_page(&state, &session, &target, form, None)
}

async fn owner_of_form(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    typed: &str,
) -> Result<AgentOwner, FormRefusal> {
    let typed = typed.trim();
    let owner = if typed.contains('@') {
        let user = identity.get_user_by_email(realm_id, typed)?;
        user.map(|user| AgentOwner::User(user.id().clone()))
    } else {
        let org = identity.get_organization_by_slug(realm_id, typed).await?;
        org.map(|org| AgentOwner::Organization(org.id().clone()))
    };
    owner.ok_or_else(|| {
        FormRefusal::Say(
            "No user of this realm has this e-mail address, and no organization has this slug."
                .to_string(),
        )
    })
}

async fn create_from_form(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    form: &AgentForm,
    admin: &crate::core::UserId,
) -> Result<crate::identity::CreatedAgent, FormRefusal> {
    let max_delegation_depth = form.max_delegation_depth.trim().parse().map_err(|_| {
        FormRefusal::Say("The delegation depth is a whole number from 1.".to_string())
    })?;
    let filled = |text: &str| Some(text.trim().to_string()).filter(|text| !text.is_empty());
    let request = CreateAgentRequest {
        display_name: form.display_name.clone(),
        description: filled(&form.description),
        owner: owner_of_form(identity, realm_id, &form.owner).await?,
        capabilities: Vec::new(),
        max_delegation_depth,
        endpoint_url: filled(&form.endpoint_url),
    };
    let login = AgentLoginRequest {
        scopes: form.scopes.split_whitespace().map(str::to_string).collect(),
        jwks: None,
        dpop_bound_access_tokens: false,
    };
    let created = identity
        .create_agent_with_login(realm_id, &request, &login, Some(admin))
        .await?;
    Ok(created)
}

pub async fn admin_agent_new_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    FriendlyForm(form): FriendlyForm<AgentForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let identity = state.identity_as(&session);
    match create_from_form(&identity, target.id(), &form, &session.user_id).await {
        Ok(created) => {
            if let Some(secret) = &created.client_secret {
                show_secret_once(&state, &session, &created.login, secret);
            }
            Redirect::to(&agent_url(&target, created.agent.id())).into_response()
        }
        Err(FormRefusal::Say(text)) => new_page(&state, &session, &target, form, Some(text)),
        Err(FormRefusal::Fail(e)) => {
            tracing::warn!(error = %e, "create_agent failed");
            super::handlers_common::server_error()
        }
    }
}

fn show_secret_once(
    state: &WebState,
    session: &super::auth::UiSession,
    login: &OAuthClient,
    secret: &crate::identity::GeneratedClientSecret,
) {
    state.secret_reveals.stash(
        &session.session_id,
        login.client_id(),
        zeroize::Zeroizing::new(secret.expose().to_string()),
    );
}

pub async fn admin_agent_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let identity = &state.identity;
    let found = async {
        let Some(agent) = identity.get_agent(target.id(), &id).await? else {
            return Ok(None);
        };
        let login = identity.get_client(target.id(), &login_id(&id)).await?;
        let rows = agent_rows(identity, target.id(), &[agent]).await?;
        Ok::<_, IdentityError>(rows.into_iter().next().zip(Some(login)))
    };
    let (agent, login) = match found.await {
        Ok(Some(found)) => found,
        Ok(None) => return super::handlers_common::not_found("Agent not found"),
        Err(e) => return super::handlers_common::lookup_failed(&e),
    };
    let page = render(&AgentDetailTemplate {
        realm_name: target.0.name().to_string(),
        agent,
        login: login.filter(OAuthClient::is_agent).map(|login| LoginView {
            client_id: login.client_id().as_uuid().to_string(),
            scopes: login.declared_scopes().to_vec(),
            method: if login.is_confidential() {
                "Client secret"
            } else {
                "Private key (private_key_jwt)"
            },
        }),
        client_secret: state
            .secret_reveals
            .take(&session.session_id, &login_id(&id))
            .map(|secret| secret.as_str().to_string()),
        flash: super::templates::take_flash_cookie(&headers),
        chrome: true,
        active: "agents",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name_for(target.id()),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    });
    super::templates::drop_shown_flash(page, &headers, state.is_secure_request(&headers))
}

#[derive(Clone, Copy)]
enum AgentAction {
    Suspend,
    Reactivate,
    Revoke,
    NewSecret,
    Delete,
}

async fn act_on_agent(
    state: &WebState,
    session: &super::auth::UiSession,
    target: &TargetRealm,
    headers: &axum::http::HeaderMap,
    (id, csrf): (&str, &str),
    action: AgentAction,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(session, csrf) {
        return resp;
    }
    let id = match parse_id(id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let (identity, realm_id) = (state.identity_as(session), target.id());
    let admin = Some(&session.user_id);
    let mut back = agent_url(target, &id);
    let done = match action {
        AgentAction::Suspend => identity
            .suspend_agent(realm_id, &id, admin)
            .await
            .map(|_| "Agent suspended."),
        AgentAction::Reactivate => identity
            .reactivate_agent(realm_id, &id, admin)
            .await
            .map(|_| "Agent reactivated. It can sign in again after about one minute."),
        AgentAction::Revoke => identity
            .revoke_agent(realm_id, &id, admin)
            .await
            .map(|_| "Agent revoked."),
        AgentAction::NewSecret => {
            identity
                .issue_agent_secret(realm_id, &id, admin)
                .await
                .map(|(login, secret)| {
                    show_secret_once(state, session, &login, &secret);
                    "The old secret no longer works."
                })
        }
        AgentAction::Delete => identity.delete_agent(realm_id, &id, admin).await.map(|()| {
            back = agents_url(target);
            "Agent deleted."
        }),
    };
    let secure = state.is_secure_request(headers);
    match done {
        Ok(message) => super::templates::redirect_with_flash(&back, message, "success", secure),
        Err(IdentityError::AgentNotFound) => super::handlers_common::not_found("Agent not found"),
        Err(e) => {
            let Some(text) = refusal_text(&e) else {
                tracing::warn!(error = %e, "a change of an agent failed");
                return super::handlers_common::server_error();
            };
            super::templates::redirect_with_flash(&back, &text, "error", secure)
        }
    }
}

pub async fn admin_agent_suspend(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AgentActionForm>,
) -> Response {
    let ask = (id.as_str(), form.csrf.as_str());
    act_on_agent(
        &state,
        &session,
        &target,
        &headers,
        ask,
        AgentAction::Suspend,
    )
    .await
}

pub async fn admin_agent_reactivate(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AgentActionForm>,
) -> Response {
    let ask = (id.as_str(), form.csrf.as_str());
    act_on_agent(
        &state,
        &session,
        &target,
        &headers,
        ask,
        AgentAction::Reactivate,
    )
    .await
}

pub async fn admin_agent_revoke(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AgentActionForm>,
) -> Response {
    let ask = (id.as_str(), form.csrf.as_str());
    act_on_agent(
        &state,
        &session,
        &target,
        &headers,
        ask,
        AgentAction::Revoke,
    )
    .await
}

pub async fn admin_agent_new_secret(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AgentActionForm>,
) -> Response {
    let ask = (id.as_str(), form.csrf.as_str());
    act_on_agent(
        &state,
        &session,
        &target,
        &headers,
        ask,
        AgentAction::NewSecret,
    )
    .await
}

pub async fn admin_agent_delete(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AgentActionForm>,
) -> Response {
    let ask = (id.as_str(), form.csrf.as_str());
    act_on_agent(
        &state,
        &session,
        &target,
        &headers,
        ask,
        AgentAction::Delete,
    )
    .await
}
