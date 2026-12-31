use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::core::{FormSecret, UserId};
use crate::identity::{
    gate, CleartextPassword, IdentityError, InvitationAcceptor, InvitationDetails, KdfGateError,
    MagicLinkSignIn, NewMember,
};
use crate::protocol::client_info::PeerAddr;

use super::super::auth::{self, UiSession};
use super::super::link_token;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::login::kdf_shed_html_response;
use super::login_page::with_return_to;
use super::magic_link::sign_in_from_mailbox;
use super::password_reset::MIN_BROWSER_PASSWORD_LENGTH;
use super::realm_resolution::{internal_error_response, resolve_pre_auth_realm, PreAuthRealm};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Joined,
    Invalid,
    SignIn,
    Accept,
    CreateAccount,
}

#[derive(Template)]
#[template(path = "ui/accept_invitation.html")]
struct AcceptInvitationTemplate {
    step: Step,
    asks_password: bool,
    org_name: String,
    invited_email: String,
    signed_in_as: Option<String>,
    error: Option<String>,
    first_name: String,
    last_name: String,
    form_action: String,
    link_binding: String,
    login_url: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Default, Deserialize)]
pub struct AcceptInvitationForm {
    #[serde(default)]
    pub link_binding: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub password: Option<FormSecret>,
    #[serde(default)]
    pub password_confirm: Option<FormSecret>,
}

type MaybeSession = Result<UiSession, Response>;

pub async fn accept_invitation_page(
    State(state): State<Arc<WebState>>,
    session: MaybeSession,
    headers: HeaderMap,
) -> Response {
    accept_invitation_form(state, session, headers, None).await
}

pub async fn accept_invitation_page_scoped(
    State(state): State<Arc<WebState>>,
    Path(realm_name): Path<String>,
    session: MaybeSession,
    headers: HeaderMap,
) -> Response {
    accept_invitation_form(state, session, headers, Some(realm_name)).await
}

pub async fn accept_invitation_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    session: MaybeSession,
    headers: HeaderMap,
    Form(form): Form<AcceptInvitationForm>,
) -> Response {
    accept_invitation_confirmed(state, session, headers, peer_addr, None, form).await
}

pub async fn accept_invitation_submit_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    Path(realm_name): Path<String>,
    session: MaybeSession,
    headers: HeaderMap,
    Form(form): Form<AcceptInvitationForm>,
) -> Response {
    accept_invitation_confirmed(state, session, headers, peer_addr, Some(realm_name), form).await
}

struct Invitation {
    state: Arc<WebState>,
    headers: HeaderMap,
    place: PreAuthRealm,
    session: Option<UiSession>,
}

impl Invitation {
    async fn new(
        state: Arc<WebState>,
        session: MaybeSession,
        headers: HeaderMap,
        path_realm: Option<String>,
        submitted: bool,
    ) -> Result<Self, Response> {
        let place = resolve_pre_auth_realm(&state, path_realm, submitted).await?;
        let session = session.ok().filter(|s| s.realm_id == *place.realm.id());
        Ok(Self {
            state,
            headers,
            place,
            session,
        })
    }

    fn page(&self, step: Step) -> AcceptInvitationTemplate {
        let prefix = &self.place.action_prefix;
        AcceptInvitationTemplate {
            step,
            asks_password: self.asks_password(),
            org_name: String::new(),
            invited_email: String::new(),
            signed_in_as: None,
            error: None,
            first_name: String::new(),
            last_name: String::new(),
            form_action: format!("{prefix}/accept-invitation"),
            link_binding: String::new(),
            login_url: format!("{prefix}/login"),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: self.state.product_name.clone(),
            logo_url: self.state.logo_url.clone(),
            realm_theme_url: self.state.realm_theme_url_for(self.place.realm.id()),
            inline_theme_css: self.state.inline_theme_css(),
        }
    }

    fn asks_password(&self) -> bool {
        !self.place.realm.config().first_sign_in_is_by_mail()
    }

    fn invalid(&self, error: &str) -> Response {
        let mut page = self.page(Step::Invalid);
        page.error = Some(error.to_string());
        link_token::mark_spent(render_status(&page, StatusCode::BAD_REQUEST))
    }

    fn step(&self, invited: &InvitationDetails) -> Step {
        match &self.session {
            _ if !invited.has_account => Step::CreateAccount,
            Some(session) if session.user_email == invited.email => Step::Accept,
            _ => Step::SignIn,
        }
    }

    fn open(
        &self,
        token: &str,
        invited: InvitationDetails,
        form: AcceptInvitationForm,
        error: Option<String>,
    ) -> Response {
        let mut page = self.page(self.step(&invited));
        if page.step == Step::SignIn {
            page.login_url = with_return_to(&page.login_url, Some(page.form_action.as_str()));
            page.signed_in_as = self.session.as_ref().map(|s| s.user_email.clone());
        }
        page.org_name = invited.org_name;
        page.invited_email = invited.email;
        page.error = error;
        page.first_name = form.first_name;
        page.last_name = form.last_name;
        page.link_binding = link_token::link_binding(&self.state.cookie_secret, token);
        let mut fresh_cookie = None;
        page.csrf = auth::csrf_cookie_value_from_headers(&self.headers).map(str::to_string);
        if page.csrf.is_none() {
            let secure = self.state.is_secure_request(&self.headers);
            let (value, cookie) = auth::fresh_csrf_cookie(secure);
            page.csrf = Some(value);
            fresh_cookie = HeaderValue::from_str(&cookie).ok();
        }
        let mut resp = render(&page);
        if let Some(cookie) = fresh_cookie {
            resp.headers_mut().append(header::SET_COOKIE, cookie);
        }
        resp
    }

    fn refused(&self, error: &IdentityError) -> Response {
        self.invalid(match error {
            IdentityError::AlreadyMember => "You are already a member of this organization.",
            IdentityError::MemberLimitReached => {
                "This organization has no free places. Ask an administrator of the organization."
            }
            IdentityError::OrganizationSuspended => "This organization is suspended.",
            _ => "This invitation has expired or is invalid.",
        })
    }
}

const LINK_MISSING: &str = "This invitation link is missing or invalid.";

async fn accept_invitation_form(
    state: Arc<WebState>,
    session: MaybeSession,
    headers: HeaderMap,
    path_realm: Option<String>,
) -> Response {
    let page = match Invitation::new(state, session, headers, path_realm, false).await {
        Ok(page) => page,
        Err(resp) => return resp,
    };
    let Some(token) = link_token::read(&page.headers) else {
        return page.invalid(LINK_MISSING);
    };
    let identity = &page.state.identity;
    match identity
        .invitation_details(page.place.realm.id(), &token)
        .await
    {
        Ok(invited) => page.open(&token, invited, AcceptInvitationForm::default(), None),
        Err(e) => page.refused(&e),
    }
}

async fn accept_invitation_confirmed(
    state: Arc<WebState>,
    session: MaybeSession,
    headers: HeaderMap,
    peer_addr: SocketAddr,
    path_realm: Option<String>,
    form: AcceptInvitationForm,
) -> Response {
    let page = match Invitation::new(state, session, headers, path_realm, true).await {
        Ok(page) => page,
        Err(resp) => return resp,
    };
    let confirmed = link_token::confirmed_token(
        &page.state,
        &page.headers,
        &form.link_binding,
        &form.csrf,
        true,
    );
    let Some(token) = confirmed else {
        return page.invalid(LINK_MISSING);
    };
    let realm_id = page.place.realm.id();
    let invited = match page
        .state
        .identity
        .invitation_details(realm_id, &token)
        .await
    {
        Ok(invited) => invited,
        Err(e) => return page.refused(&e),
    };
    let step = page.step(&invited);
    let acceptor = match (step, &page.session) {
        (Step::CreateAccount, _) => match new_member(&form, page.asks_password()) {
            Ok(new) => InvitationAcceptor::NewMember(new),
            Err(message) => return page.open(&token, invited, form, Some(message)),
        },
        (Step::Accept, Some(session)) => InvitationAcceptor::SignedIn(session.user_id.clone()),
        _ => return page.open(&token, invited, form, None),
    };
    let new_account = matches!(acceptor, InvitationAcceptor::NewMember(_));
    let accepted = page
        .state
        .identity
        .accept_invitation(realm_id, &token, acceptor);
    let accepted = if new_account {
        gate().admitted_to_create(accepted).await
    } else {
        Ok(accepted.await)
    };
    let accepted = match accepted {
        Ok(Err(IdentityError::KdfOverloaded { retry_after }))
        | Err(KdfGateError::Overloaded { retry_after }) => {
            let retry_url = format!("{}/accept-invitation", page.place.action_prefix);
            return kdf_shed_html_response(&page.state, retry_after, Some(retry_url));
        }
        Err(KdfGateError::Join(_)) => {
            return render_status(&page.page(Step::Invalid), StatusCode::INTERNAL_SERVER_ERROR)
        }
        Ok(accepted) => accepted,
    };
    match accepted {
        Ok(membership) if step == Step::CreateAccount && !page.asks_password() => {
            link_token::mark_spent(first_sign_in(&page, peer_addr, membership.user_id()).await)
        }
        Ok(_) => {
            let mut joined = page.page(Step::Joined);
            joined.org_name = invited.org_name;
            link_token::mark_spent(render(&joined))
        }
        Err(IdentityError::InvalidInput { reason }) => {
            page.open(&token, invited, form, Some(format!("{reason}.")))
        }
        Err(IdentityError::PasswordCompromised) => {
            let message = crate::protocol::web::handlers_common::PASSWORD_LEAKED.to_string();
            page.open(&token, invited, form, Some(message))
        }
        Err(e @ IdentityError::InvalidAttribute { .. }) => {
            tracing::warn!(error = %e, "accept_invitation: this realm needs an attribute");
            let message = super::register::ATTRIBUTE_NEEDED.to_string();
            page.open(&token, invited, form, Some(message))
        }
        Err(IdentityError::InvitationRequiresSignIn) => page.open(&token, invited, form, None),
        Err(e) => page.refused(&e),
    }
}

async fn first_sign_in(page: &Invitation, peer_addr: SocketAddr, user_id: &UserId) -> Response {
    let realm = &page.place.realm;
    let access_generation = match page.state.identity.access_generation(realm.id(), user_id) {
        Ok(generation) => generation,
        Err(e) => {
            tracing::warn!(error = %e, "accept_invitation: account lookup failed");
            return internal_error_response();
        }
    };
    let sign_in = MagicLinkSignIn {
        user_id: user_id.clone(),
        access_generation,
        return_to: None,
    };
    let prefix = &page.place.action_prefix;
    sign_in_from_mailbox(
        &page.state,
        &page.headers,
        peer_addr,
        realm,
        prefix,
        sign_in,
    )
    .await
}

fn new_member(form: &AcceptInvitationForm, asks_password: bool) -> Result<NewMember, String> {
    let password = if asks_password {
        Some(chosen_password(form)?)
    } else {
        None
    };
    Ok(NewMember {
        display_name: String::new(),
        first_name: form.first_name.clone(),
        last_name: form.last_name.clone(),
        password,
    })
}

fn chosen_password(form: &AcceptInvitationForm) -> Result<CleartextPassword, String> {
    let (Some(password), Some(confirm)) = (&form.password, &form.password_confirm) else {
        return Err("Choose a password.".to_string());
    };
    if **password != **confirm {
        return Err("Passwords do not match.".to_string());
    }
    if password.len() < MIN_BROWSER_PASSWORD_LENGTH {
        return Err(format!(
            "Password must be at least {MIN_BROWSER_PASSWORD_LENGTH} characters."
        ));
    }
    Ok(CleartextPassword::new(password.as_bytes().to_vec()))
}
