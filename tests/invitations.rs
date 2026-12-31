use std::sync::Arc;

use hearth::core::{Clock, FakeClock, OrganizationId, RealmId, Timestamp, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    AttributeDefinition, AttributeDefinitions, AttributeType, CleartextPassword,
    CreateInvitationRequest, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    IdentityError, InvitationAcceptor, InvitationStatus, OrganizationRole, RealmConfig,
    RegisterUserRequest, RegisterUserResponse, RegistrationPolicy, SessionContext,
    UpdateUserRequest, User, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::{new_member, TestHarness};
use hmac::{Hmac, Mac};

const COOKIE_KEY: [u8; 32] = [44u8; 32];
const INVITEE: &str = "invitee@example.com";
const PASSWORD: &str = "a long and quiet harbour 7";
const PAGE: &str = "/ui/realms/acme/accept-invitation";
const VERIFY_PAGE: &str = "/ui/realms/acme/verify-email";
const WEEK_MICROS: i64 = 7 * 24 * 60 * 60 * 1_000_000;

struct Rig {
    h: TestHarness,
    clock: Arc<FakeClock>,
    app: axum::Router,
    realm: RealmId,
    org: OrganizationId,
    token: String,
}

impl Rig {
    async fn new(policy: RegistrationPolicy) -> Self {
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
            1_700_000_000_000_000,
        )));
        let h = TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
            .await
            .expect("harness");
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: "acme".to_string(),
                config: Some(RealmConfig {
                    registration_policy: Some(policy),
                    ..RealmConfig::default()
                }),
            })
            .expect("realm")
            .id()
            .clone();
        let org = h
            .identity()
            .create_organization(
                &realm,
                &CreateOrganizationRequest {
                    name: "Harbour".to_string(),
                    slug: "harbour".to_string(),
                    ..Default::default()
                },
            )
            .expect("organization")
            .id()
            .clone();
        let app = web_app(&h);
        let mut rig = Self {
            h,
            clock,
            app,
            realm,
            org,
            token: String::new(),
        };
        let inviter = rig.active_user("inviter@example.com");
        let request = CreateInvitationRequest {
            org_id: rig.org.clone(),
            email: INVITEE.to_string(),
            role: OrganizationRole::Member,
            invited_by: inviter,
        };
        let created = rig.h.identity().create_invitation(&rig.realm, &request);
        rig.token = created.expect("invitation").1;
        rig
    }

    fn active_user(&self, email: &str) -> UserId {
        let request = CreateUserRequest {
            email: email.to_string(),
            display_name: email.to_string(),
            ..Default::default()
        };
        let identity = self.h.identity();
        let user = identity.create_user(&self.realm, &request).expect("user");
        let activate = UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..Default::default()
        };
        identity
            .update_user(&self.realm, user.id(), &activate)
            .expect("activate");
        user.id().clone()
    }

    fn register(
        &self,
        email: &str,
        password: &str,
        token: Option<&str>,
    ) -> Result<RegisterUserResponse, IdentityError> {
        self.h.identity().register_user(
            &self.realm,
            &RegisterUserRequest {
                email: email.to_string(),
                display_name: String::new(),
                first_name: "Somebody".to_string(),
                last_name: "Else".to_string(),
                password: CleartextPassword::from_string(password.to_string()),
                client_ip: None,
                invitation_token: token.map(str::to_string),
            },
        )
    }

    fn invitee(&self) -> Option<User> {
        self.h
            .identity()
            .get_user_by_email(&self.realm, INVITEE)
            .expect("lookup")
    }

    fn is_member(&self) -> bool {
        self.invitee().is_some_and(|user| {
            self.h
                .identity()
                .get_membership(&self.realm, &self.org, user.id())
                .expect("membership lookup")
                .is_some()
        })
    }

    fn password_works(&self, password: &str) -> bool {
        let user = self.invitee().expect("invitee has an account");
        let password = CleartextPassword::from_string(password.to_string());
        self.h
            .identity()
            .verify_password(&self.realm, user.id(), &password)
            .unwrap_or(false)
    }

    fn browser(&self, signed_in: Option<&UserId>) -> Browser {
        let mut browser = Browser::new(self.app.clone());
        if let Some(user_id) = signed_in {
            let session = self
                .h
                .identity()
                .create_session(&self.realm, user_id, &SessionContext::default())
                .expect("session");
            let (sid, rid) = (session.id().as_uuid(), self.realm.as_uuid());
            let mut mac = <Hmac<sha2::Sha256>>::new_from_slice(&COOKIE_KEY).expect("key");
            mac.update(sid.as_bytes());
            mac.update(b"|");
            mac.update(rid.as_bytes());
            let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
            browser.accept_set_cookie(&format!("hearth_ui_session={sid}.{rid}.{tag}; Path=/"), "/");
        }
        browser
    }

    async fn open(&self, browser: &mut Browser) -> String {
        let resp = browser.get(&format!("{PAGE}?token={}", self.token)).await;
        assert_eq!(location(&resp).as_deref(), Some(PAGE));
        body_text(browser.get(PAGE).await).await
    }

    async fn submit(browser: &mut Browser, html: &str, typed: &[(&str, &str)]) -> String {
        let mut fields = hidden_fields(html, PAGE);
        fields.extend(
            typed
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string())),
        );
        body_text(browser.post_form(PAGE, &fields).await).await
    }
}

fn web_app(h: &TestHarness) -> axum::Router {
    let data_dir = tempfile::tempdir().expect("tempdir").keep();
    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    let onboarding = Arc::new(OnboardingService::new(
        h.identity_arc(),
        h.rbac_arc(),
        Arc::new(email.expect("email service")),
        data_dir,
    ));
    let state = WebState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        onboarding,
        CookieSecret::from_bytes(COOKIE_KEY),
        None,
        h.clock_arc(),
    );
    web::router(state.with_dev_mode(true))
}

fn account(password: &str) -> [(&'static str, &str); 4] {
    [
        ("first_name", "Ada"),
        ("last_name", "Harbour"),
        ("password", password),
        ("password_confirm", password),
    ]
}

#[tokio::test]
async fn a_new_person_sets_a_password_and_joins_with_a_verified_address() {
    let rig = Rig::new(RegistrationPolicy::Disabled).await;
    let mut browser = rig.browser(None);
    let html = rig.open(&mut browser).await;

    let refused = Rig::submit(&mut browser, &html, &[]).await;
    assert!(refused.contains("Choose a password."), "{refused}");
    let refused = Rig::submit(&mut browser, &html, &account("too short")).await;
    assert!(
        rig.invitee().is_none(),
        "a refused password creates nothing: {refused}"
    );

    let joined = Rig::submit(&mut browser, &html, &account(PASSWORD)).await;
    assert!(joined.contains("joined Harbour"), "{joined}");
    let user = rig.invitee().expect("account");
    assert_eq!(user.status(), UserStatus::Active);
    assert!(user.email_verified());
    assert_eq!(user.display_name(), "Ada Harbour");
    assert!(rig.is_member());
    assert!(rig.password_works(PASSWORD));

    let mut again = rig.browser(None);
    let html = rig.open(&mut again).await;
    assert!(html.contains("expired or is invalid"), "{html}");
}

#[tokio::test]
async fn an_existing_user_joins_only_when_signed_in_to_the_invited_account() {
    let rig = Rig::new(RegistrationPolicy::Disabled).await;
    let invitee = rig.active_user(INVITEE);
    let somebody = rig.active_user("somebody@example.com");

    for signed_in in [None, Some(&somebody)] {
        let mut browser = rig.browser(signed_in);
        let html = rig.open(&mut browser).await;
        assert!(html.contains("return_to="), "asks to sign in: {html}");
    }
    for acceptor in [InvitationAcceptor::SignedIn(somebody), new_member()] {
        let identity = rig.h.identity();
        let refused = identity.accept_invitation(&rig.realm, &rig.token, &acceptor);
        assert!(
            matches!(refused, Err(IdentityError::InvitationRequiresSignIn)),
            "{refused:?}"
        );
    }
    assert!(!rig.is_member());

    let mut browser = rig.browser(Some(&invitee));
    let html = rig.open(&mut browser).await;
    let joined = Rig::submit(&mut browser, &html, &[]).await;
    assert!(joined.contains("joined Harbour"), "{joined}");
    assert!(rig.is_member());
}

#[tokio::test]
async fn an_invitation_replaces_a_password_that_somebody_else_registered() {
    let rig = Rig::new(RegistrationPolicy::Open).await;
    let earlier = "chosen by somebody else 3";
    let registered = rig.register(INVITEE, earlier, None).expect("register");

    let mut browser = rig.browser(None);
    let html = rig.open(&mut browser).await;
    let joined = Rig::submit(&mut browser, &html, &account(PASSWORD)).await;

    assert!(joined.contains("joined Harbour"), "{joined}");
    let user = rig.invitee().expect("account");
    assert_eq!(*user.id(), registered.user_id);
    assert_eq!(user.status(), UserStatus::Active);
    assert_eq!(user.display_name(), "Ada Harbour");
    assert!(rig.password_works(PASSWORD));
    assert!(!rig.password_works(earlier));
    let mailed = registered.verification_token.expect("token");
    let earlier_mail = rig.h.identity().verify_email_token(&rig.realm, &mailed);
    assert!(
        matches!(earlier_mail, Err(IdentityError::VerificationTokenInvalid)),
        "{earlier_mail:?}"
    );
}

#[tokio::test]
async fn an_invite_only_realm_registers_the_invited_address_once_and_joins_it() {
    let rig = Rig::new(RegistrationPolicy::InviteOnly).await;
    for (email, token) in [
        (INVITEE, None),
        (INVITEE, Some("not-a-token")),
        ("other@example.com", Some(rig.token.as_str())),
    ] {
        let refused = rig.register(email, PASSWORD, token);
        assert!(
            matches!(refused, Err(IdentityError::RegistrationRequiresInvitation)),
            "{refused:?}"
        );
    }

    let registered = rig
        .register(INVITEE, PASSWORD, Some(&rig.token))
        .expect("the invited address registers");
    assert!(
        registered.verification_token.is_none(),
        "the token proved the address"
    );
    assert!(rig.is_member());
    assert!(rig.password_works(PASSWORD));

    let again = rig.register(INVITEE, PASSWORD, Some(&rig.token));
    assert!(
        matches!(again, Err(IdentityError::RegistrationRequiresInvitation)),
        "{again:?}"
    );

    let mail_opened_elsewhere = rig.open(&mut rig.browser(None)).await;
    assert!(!mail_opened_elsewhere.contains("type=\"password\""));
    assert!(rig.password_works(PASSWORD));
}

#[tokio::test]
async fn an_expired_invitation_lets_nobody_register() {
    let rig = Rig::new(RegistrationPolicy::InviteOnly).await;
    rig.clock.advance(WEEK_MICROS);
    let refused = rig.register(INVITEE, PASSWORD, Some(&rig.token));
    assert!(
        matches!(refused, Err(IdentityError::RegistrationRequiresInvitation)),
        "{refused:?}"
    );
    assert!(rig.invitee().is_none());
}

#[tokio::test]
async fn an_invited_person_who_registers_first_verifies_on_another_device_and_then_joins() {
    let rig = Rig::new(RegistrationPolicy::Open).await;
    let registered = rig.register(INVITEE, PASSWORD, None).expect("register");
    let mailed = registered.verification_token.expect("token");

    let mut phone = rig.browser(None);
    phone.get(&format!("{VERIFY_PAGE}?token={mailed}")).await;
    let html = body_text(phone.get(VERIFY_PAGE).await).await;
    let mut fields = hidden_fields(&html, VERIFY_PAGE);
    fields.push(("password".to_string(), PASSWORD.to_string()));
    phone.post_form(VERIFY_PAGE, &fields).await;
    let user = rig.invitee().expect("account");
    assert_eq!(user.status(), UserStatus::Active);
    assert!(!rig.is_member());

    let stranger = rig.open(&mut rig.browser(None)).await;
    assert!(!stranger.contains("type=\"password\""), "{stranger}");
    let mut browser = rig.browser(Some(user.id()));
    let html = rig.open(&mut browser).await;
    let joined = Rig::submit(&mut browser, &html, &[]).await;
    assert!(joined.contains("joined Harbour"), "{joined}");
    assert!(rig.is_member());
    assert!(rig.password_works(PASSWORD));
}

#[tokio::test]
async fn a_second_invitation_after_an_unfinished_registration_leaves_the_account_alone() {
    let mut rig = Rig::new(RegistrationPolicy::Open).await;
    rig.register(INVITEE, "chosen by somebody else 3", None)
        .expect("register");
    let request = CreateOrganizationRequest {
        name: "Lighthouse".to_string(),
        slug: "lighthouse".to_string(),
        ..Default::default()
    };
    let identity = rig.h.identity();
    let second_org = identity
        .create_organization(&rig.realm, &request)
        .expect("organization")
        .id()
        .clone();
    let request = CreateInvitationRequest {
        org_id: second_org.clone(),
        email: INVITEE.to_string(),
        role: OrganizationRole::Member,
        invited_by: rig.active_user("second-inviter@example.com"),
    };
    let second = identity.create_invitation(&rig.realm, &request);
    let second = second.expect("second invitation").1;

    let mut browser = rig.browser(None);
    let html = rig.open(&mut browser).await;
    let joined = Rig::submit(&mut browser, &html, &account(PASSWORD)).await;
    assert!(joined.contains("joined Harbour"), "{joined}");

    let user = rig.invitee().expect("account");
    let refused = rig
        .h
        .identity()
        .accept_invitation(&rig.realm, &second, &new_member());
    assert!(
        matches!(refused, Err(IdentityError::InvitationRequiresSignIn)),
        "{refused:?}"
    );
    assert!(rig.password_works(PASSWORD));

    rig.token = second;
    let mut browser = rig.browser(Some(user.id()));
    let html = rig.open(&mut browser).await;
    let joined = Rig::submit(&mut browser, &html, &[]).await;
    assert!(joined.contains("joined Lighthouse"), "{joined}");
    let identity = rig.h.identity();
    for org in [&rig.org, &second_org] {
        let member = identity.get_membership(&rig.realm, org, user.id());
        assert!(member.expect("membership").is_some());
    }
}

#[tokio::test]
async fn deleting_a_user_withdraws_the_invitations_to_their_address() {
    let rig = Rig::new(RegistrationPolicy::InviteOnly).await;
    let identity = rig.h.identity();
    let invitee = rig.active_user(INVITEE);
    let request = |email: &str| CreateInvitationRequest {
        org_id: rig.org.clone(),
        email: email.to_string(),
        role: OrganizationRole::Member,
        invited_by: invitee.clone(),
    };
    let sent = identity.create_invitation(&rig.realm, &request("friend@example.com"));
    let (_, sent) = sent.expect("an invitation that the user sent");

    identity
        .delete_user(&rig.realm, &invitee)
        .expect("delete the user");

    let withdrawn = identity.invitation_details(&rig.realm, &rig.token);
    assert!(
        matches!(withdrawn, Err(IdentityError::InvitationInvalid)),
        "{withdrawn:?}"
    );
    let page = identity.list_invitations(&rig.realm, &rig.org, None, 10);
    let mut listed: Vec<(String, InvitationStatus)> = page
        .expect("list the invitations")
        .items
        .iter()
        .map(|invitation| (invitation.email().to_string(), invitation.status()))
        .collect();
    listed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let expected = [
        ("friend@example.com".to_string(), InvitationStatus::Pending),
        (INVITEE.to_string(), InvitationStatus::Revoked),
    ];
    assert_eq!(listed, expected);
    identity
        .invitation_details(&rig.realm, &sent)
        .expect("an invitation that the user sent stays open");
    identity
        .create_invitation(&rig.realm, &request(INVITEE))
        .expect("the address can be invited again");
}

#[tokio::test]
async fn a_person_who_is_invited_again_after_the_account_was_deleted_joins() {
    let mut rig = Rig::new(RegistrationPolicy::InviteOnly).await;
    let deleted = rig.active_user(INVITEE);
    let inviter = rig.active_user("second-inviter@example.com");
    let identity = rig.h.identity_arc();
    let delete = identity.delete_user(&rig.realm, &deleted);
    delete.expect("delete the user");
    let request = CreateInvitationRequest {
        org_id: rig.org.clone(),
        email: INVITEE.to_string(),
        role: OrganizationRole::Member,
        invited_by: inviter,
    };
    let created = identity.create_invitation(&rig.realm, &request);
    rig.token = created.expect("invitation").1;

    let mut browser = rig.browser(None);
    let html = rig.open(&mut browser).await;
    let joined = Rig::submit(&mut browser, &html, &account(PASSWORD)).await;
    assert!(joined.contains("joined Harbour"), "{joined}");
    let user = rig.invitee().expect("a new account");
    assert_ne!(user.id(), &deleted, "nothing of the old account comes back");
    assert!(rig.is_member());
    assert!(rig.password_works(PASSWORD));
}

#[tokio::test]
async fn an_invitation_to_an_address_that_somebody_left_does_not_give_it_away() {
    let rig = Rig::new(RegistrationPolicy::InviteOnly).await;
    let owner = rig.active_user(INVITEE);
    let identity = rig.h.identity();
    let moved = UpdateUserRequest {
        email: Some("moved@example.com".to_string()),
        ..Default::default()
    };
    let moved = identity.update_user(&rig.realm, &owner, &moved);
    moved.expect("the owner changes the address");

    let joined = identity.accept_invitation(&rig.realm, &rig.token, &new_member());
    assert!(
        matches!(joined, Err(IdentityError::EmailReserved)),
        "{joined:?}"
    );
    assert!(rig.invitee().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_in_user_joins_while_the_server_admits_no_new_account() {
    let gate = hearth::identity::UserCreateGateConfig {
        max_in_flight: 1,
        max_queue_wait: std::time::Duration::from_millis(20),
        retry_after: std::time::Duration::from_secs(1),
    };
    assert!(hearth::identity::init_user_create_gate(gate));
    let rig = Rig::new(RegistrationPolicy::Disabled).await;
    let user = rig.active_user(INVITEE);
    let place = hearth::identity::user_create_gate().try_admit();
    let _held = place.expect("the only place");

    let mut browser = rig.browser(Some(&user));
    let html = rig.open(&mut browser).await;
    let joined = Rig::submit(&mut browser, &html, &[]).await;
    assert!(joined.contains("joined Harbour"), "{joined}");
    assert!(rig.is_member());
}

#[tokio::test]
async fn a_required_attribute_is_named_as_the_reason_and_tells_nothing_about_an_address() {
    const REASON: &str = "needs information that this page cannot ask for";
    let rig = Rig::new(RegistrationPolicy::Open).await;
    rig.active_user("known@example.com");
    let config = RealmConfig {
        registration_policy: Some(RegistrationPolicy::Open),
        attribute_definitions: Some(AttributeDefinitions {
            users: vec![AttributeDefinition {
                key: "employee_id".to_string(),
                label: None,
                type_: AttributeType::String,
                required: true,
                ask_user: false,
                description: None,
                enum_values: Vec::new(),
            }],
            ..Default::default()
        }),
        ..RealmConfig::default()
    };
    let request = hearth::identity::UpdateRealmRequest {
        config: Some(config),
        ..Default::default()
    };
    let updated = rig.h.identity().update_realm(&rig.realm, &request);
    updated.expect("realm");

    let mut browser = rig.browser(None);
    let html = rig.open(&mut browser).await;
    let refused = Rig::submit(&mut browser, &html, &account(PASSWORD)).await;
    assert!(refused.contains(REASON), "{refused}");
    assert!(!refused.contains("expired or is invalid"), "{refused}");
    assert!(!refused.contains("employee_id"), "{refused}");
    assert!(rig.invitee().is_none());

    let register = "/ui/realms/acme/register";
    let mut answers = Vec::new();
    for email in ["known@example.com", "nobody@example.com"] {
        let mut browser = rig.browser(None);
        let form = body_text(browser.get(register).await).await;
        assert!(form.contains(REASON), "{form}");
        assert!(!form.contains("<form"), "{form}");
        let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
        let typed = account(PASSWORD).into_iter();
        let typed = typed.chain([("email", email), ("_csrf", csrf.as_str())]);
        let fields: Vec<_> = typed
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        let resp = browser.post_form(register, &fields).await;
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
        let page = body_text(resp).await.replace(csrf.as_str(), "");
        assert!(page.contains(REASON), "{page}");
        answers.push(page);
    }
    assert_eq!(answers[0], answers[1], "a taken address looks the same");
}
