use std::future::Future as _;
use std::sync::Arc;
use std::time::Duration;

use axum::response::Response;
use hearth::abuse::captcha::{TurnstileCaptchaProvider, TurnstileConfig};
use hearth::core::{Clock, FakeClock, RealmId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, ImportUserRequest, MfaProof,
    PasswordPolicy, RawCredential, RealmConfig, RegistrationPolicy, RequiredAction, SessionContext,
    UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::TestHarness;

const SECRET: [u8; 32] = [11u8; 32];
const REALM: &str = "flows";
const EMAIL: &str = "ada@example.com";
const OLD: &str = "old-but-correct-horse-1";
const NEW: &str = "brand-new-battery-staple-2";
const UPDATE: &str = "/required-action/UPDATE_PASSWORD";
const DAY: i64 = 24 * 60 * 60 * 1_000_000;

struct Rig {
    h: TestHarness,
    clock: Arc<FakeClock>,
    app: axum::Router,
    realm: RealmId,
}

fn password(text: &str) -> CleartextPassword {
    CleartextPassword::from_string(text.to_string())
}

fn field(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

impl Rig {
    async fn new(config: RealmConfig) -> Self {
        let clock = Arc::new(FakeClock::new(SystemClock.now()));
        let h = TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
            .await
            .expect("harness");
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: REALM.to_string(),
                config: Some(config),
            })
            .expect("create realm")
            .id()
            .clone();
        let email = EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service");
        let onboarding = OnboardingService::new(
            h.identity_arc(),
            h.rbac_arc(),
            Arc::new(email),
            std::env::temp_dir(),
        );
        let app = web::router(
            WebState::new(
                h.identity_arc(),
                h.rbac_arc(),
                h.audit_arc(),
                Arc::new(onboarding),
                CookieSecret::from_bytes(SECRET),
                None,
                h.clock_arc(),
            )
            .with_captcha_provider(Arc::new(TurnstileCaptchaProvider::new(
                TurnstileConfig {
                    site_key: "site-key".to_string(),
                    secret_key: "secret".to_string(),
                    verify_url: "http://127.0.0.1:9/siteverify".to_string(),
                },
            ))),
        );
        Self {
            h,
            clock,
            app,
            realm,
        }
    }

    fn user(&self, set_password: bool, actions: Vec<RequiredAction>) -> UserId {
        let id = self.h.identity();
        let user = id
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email: EMAIL.to_string(),
                    display_name: "Ada".to_string(),
                    ..CreateUserRequest::default()
                },
            )
            .expect("create user")
            .id()
            .clone();
        if set_password {
            id.set_password(&self.realm, &user, &password(OLD))
                .expect("set password");
        }
        id.update_user(
            &self.realm,
            &user,
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                add_required_actions: actions,
                ..UpdateUserRequest::default()
            },
        )
        .expect("activate");
        user
    }

    fn knows(&self, user: &UserId, text: &str) -> bool {
        self.h
            .identity()
            .verify_password(&self.realm, user, &password(text))
            .unwrap_or(false)
    }

    fn signed_in(&self, realm: &RealmId, user: &UserId, proof: MfaProof) -> Browser {
        let session = self
            .h
            .identity()
            .create_session(
                realm,
                user,
                &SessionContext {
                    mfa_proof: proof,
                    ..SessionContext::default()
                },
            )
            .expect("session");
        let issued = web::auth::session_cookies(
            &CookieSecret::from_bytes(SECRET),
            realm,
            session.id(),
            false,
        );
        let mut browser = Browser::new(self.app.clone());
        browser.accept_set_cookie(&issued.session_cookie, "/ui/login");
        browser.accept_set_cookie(&issued.csrf_cookie, "/ui/login");
        browser
    }
}

async fn sign_in(browser: &mut Browser, email: &str, with: &str) -> Response {
    let path = format!("/ui/realms/{REALM}/login");
    let page = body_text(browser.get(&path).await).await;
    let mut fields = hidden_fields(&page, &path);
    fields.extend([field("email", email), field("password", with)]);
    browser.post_form(&path, &fields).await
}

async fn update_password(browser: &mut Browser, current: Option<&str>) -> Response {
    let page = body_text(browser.get(UPDATE).await).await;
    assert_eq!(
        page.contains("name=\"current_password\""),
        current.is_some(),
        "the page asks for the current password only of a user who has one"
    );
    let mut fields = hidden_fields(&page, UPDATE);
    fields.extend(current.map(|text| field("current_password", text)));
    fields.extend([field("new_password", NEW), field("confirm_password", NEW)]);
    browser.post_form(UPDATE, &fields).await
}

fn max_age(days: u32) -> RealmConfig {
    RealmConfig {
        mfa_required: Some(false).into(),
        password_policy: Some(PasswordPolicy {
            max_age_days: Some(days),
            ..PasswordPolicy::default()
        }),
        ..RealmConfig::default()
    }
}

#[tokio::test]
async fn an_expired_password_signs_in_to_the_password_change() {
    let rig = Rig::new(max_age(30)).await;
    let user = rig.user(true, Vec::new());
    let mut browser = Browser::new(rig.app.clone());

    rig.clock.advance(31 * DAY);
    let wrong = sign_in(&mut browser, EMAIL, "not-the-password-9").await;
    assert_eq!(wrong.status().as_u16(), 401);
    let right = sign_in(&mut browser, EMAIL, OLD).await;
    assert_eq!(location(&right).as_deref(), Some(UPDATE));
    assert!(
        !browser.has_cookie("hearth_ui_session"),
        "no session before the password is changed"
    );

    let changed = update_password(&mut browser, Some(OLD)).await;
    assert!(changed.status().is_success() || changed.status().is_redirection());
    assert!(rig.knows(&user, NEW));
    let again = sign_in(&mut Browser::new(rig.app.clone()), EMAIL, NEW).await;
    assert_ne!(location(&again).as_deref(), Some(UPDATE));
}

#[tokio::test]
async fn an_expired_password_can_be_changed_on_the_account_page() {
    let rig = Rig::new(max_age(30)).await;
    let user = rig.user(true, Vec::new());
    rig.clock.advance(31 * DAY);
    let mut browser = rig.signed_in(&rig.realm, &user, MfaProof::None);

    let action = "/ui/account/password";
    let page = body_text(browser.get("/ui/account").await).await;
    let mut fields = hidden_fields(&page, action);
    fields.extend([
        field("current_password", OLD),
        field("new_password", NEW),
        field("confirm_password", NEW),
    ]);
    browser.post_form(action, &fields).await;

    assert!(rig.knows(&user, NEW));
}

#[tokio::test]
async fn a_task_given_during_the_last_one_comes_before_the_session() {
    let rig = Rig::new(max_age(30)).await;
    let user = rig.user(true, vec![RequiredAction::UpdatePassword]);
    let mut browser = Browser::new(rig.app.clone());
    let asked = sign_in(&mut browser, EMAIL, OLD).await;
    assert_eq!(location(&asked).as_deref(), Some(UPDATE));

    let one_more = UpdateUserRequest {
        add_required_actions: vec![RequiredAction::VerifyEmail],
        ..UpdateUserRequest::default()
    };
    let id = rig.h.identity();
    id.update_user(&rig.realm, &user, &one_more)
        .expect("one more task");
    let next = update_password(&mut browser, Some(OLD)).await;

    assert!(rig.knows(&user, NEW));
    assert_eq!(
        location(&next).as_deref(),
        Some("/required-action/VERIFY_EMAIL")
    );
}

#[tokio::test]
async fn a_user_without_a_password_sets_the_first_one() {
    let rig = Rig::new(max_age(30)).await;
    let user = rig.user(false, vec![RequiredAction::UpdatePassword]);
    let link = rig
        .h
        .identity()
        .request_magic_link(&rig.realm, EMAIL)
        .expect("sign-in link");
    let binding = web::link_token::link_binding(&CookieSecret::from_bytes(SECRET), link.token());
    let mut browser = Browser::new(rig.app.clone());
    browser.accept_set_cookie(&format!("hearth_link_token={}; Path=/", link.token()), "/");
    browser.accept_set_cookie("hearth_ui_csrf=form; Path=/", "/");
    let opened = browser
        .post_form(
            &format!("/ui/realms/{REALM}/magic-link"),
            &[field("link_binding", &binding), field("_csrf", "form")],
        )
        .await;
    assert_eq!(
        location(&opened).as_deref(),
        Some(UPDATE),
        "{}",
        body_text(opened).await
    );

    update_password(&mut browser, None).await;

    assert!(rig.knows(&user, NEW));
}

#[tokio::test]
async fn an_old_session_cookie_does_not_stop_the_required_action() {
    let rig = Rig::new(max_age(30)).await;
    let user = rig.user(true, vec![RequiredAction::UpdatePassword]);
    let mut browser = rig.signed_in(&rig.realm, &user, MfaProof::None);

    let signed_in = sign_in(&mut browser, EMAIL, OLD).await;
    assert_eq!(location(&signed_in).as_deref(), Some(UPDATE));
    update_password(&mut browser, Some(OLD)).await;

    assert!(rig.knows(&user, NEW));
}

#[tokio::test]
async fn the_required_action_cookie_follows_a_redirect_from_another_site() {
    let rig = Rig::new(max_age(30)).await;
    rig.user(true, vec![RequiredAction::UpdatePassword]);
    let response = sign_in(&mut Browser::new(rig.app.clone()), EMAIL, OLD).await;
    let cookie = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("hearth_ra_session="))
        .expect("the required-action cookie")
        .to_string();
    assert!(cookie.contains("SameSite=Lax"), "{cookie}");
    assert!(cookie.contains("HttpOnly"), "{cookie}");
}

#[tokio::test]
async fn a_refused_sign_in_takes_as_long_for_an_unknown_address() {
    let rig = Rig::new(RealmConfig::default()).await;
    rig.h
        .identity()
        .import_user(
            &rig.realm,
            &ImportUserRequest {
                id: None,
                email: EMAIL.to_string(),
                display_name: "Ada".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                status: UserStatus::Active,
                credential: Some(RawCredential {
                    phc_string: "$2b$08$abcdefghijklmnopqrstuuK5Q1w0sPcVb9nBvLw9JmUq2o6n0gN0W"
                        .to_string(),
                    created_at_micros: None,
                    pepper_version: None,
                }),
                attributes: std::collections::BTreeMap::new(),
                restored: None,
            },
        )
        .expect("import user");
    for email in [EMAIL, "nobody@example.com"] {
        let mut browser = Browser::new(rig.app.clone());
        let started = std::time::Instant::now();
        let refused = sign_in(&mut browser, email, "wrong-password-1").await;
        let took = started.elapsed();
        assert_eq!(refused.status().as_u16(), 401);
        assert!(
            took >= Duration::from_millis(500),
            "{email} was refused after {took:?}"
        );
    }
}

#[tokio::test]
async fn pages_with_a_captcha_may_load_it() {
    let rig = Rig::new(RealmConfig {
        registration_policy: Some(RegistrationPolicy::Open),
        ..RealmConfig::default()
    })
    .await;
    let mut browser = Browser::new(rig.app.clone());
    for path in ["register", "forgot-password"] {
        let path = format!("/ui/realms/{REALM}/{path}");
        let shown = browser.get(&path).await;
        let policy = |response: &Response| {
            response.headers()["content-security-policy"]
                .to_str()
                .expect("header text")
                .to_string()
        };
        assert!(policy(&shown).contains("https://challenges.cloudflare.com"));
        let mut fields = hidden_fields(&body_text(shown).await, &path);
        fields.push(field("email", EMAIL));
        fields.push(field("password", NEW));
        fields.push(field("password_confirm", NEW));
        let again = browser.post_form(&path, &fields).await;
        let csp = policy(&again);
        assert!(body_text(again).await.contains("cf-turnstile"), "{path}");
        assert!(csp.contains("https://challenges.cloudflare.com"), "{path}");
    }
}

#[tokio::test]
async fn a_user_is_created_with_the_password_when_the_request_is_cut() {
    let rig = Rig::new(RealmConfig::default()).await;
    let id = rig.h.identity();
    let system = RealmId::new(uuid::Uuid::nil());
    let admin = id
        .create_admin_user(&CreateUserRequest {
            email: "admin@example.com".to_string(),
            display_name: "Admin".to_string(),
            ..CreateUserRequest::default()
        })
        .expect("create admin");
    id.update_user(
        &system,
        admin.id(),
        &UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..UpdateUserRequest::default()
        },
    )
    .expect("activate admin");
    let rbac = rig.h.rbac_arc();
    rbac.seed_realm(&system).expect("seed roles");
    let role = rbac
        .get_role_by_name(&system, "realm.admin")
        .expect("read role")
        .expect("role");
    rbac.assign_role(
        &system,
        &AssignRoleRequest {
            subject: Subject::User(admin.id().clone()),
            role_id: role.id.clone(),
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("make admin");
    let mut browser = rig.signed_in(&system, admin.id(), MfaProof::ProvedWebAuthn);
    let path = format!("/ui/admin/realms/{REALM}/users/new");
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");

    let fields = [
        field("_csrf", &csrf),
        field("email", EMAIL),
        field("display_name", "Ada"),
        field("password", NEW),
    ];
    let found = || id.get_user_by_email(&rig.realm, EMAIL).expect("read user");
    {
        let mut request = Box::pin(browser.post_form(&path, &fields));
        std::future::poll_fn(|cx| {
            let done = request.as_mut().poll(cx).is_ready();
            if done || found().is_some() {
                std::task::Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
        })
        .await;
    }

    let user = found().expect("created").id().clone();
    let finished = tokio::time::timeout(Duration::from_secs(20), async {
        while !rig.knows(&user, NEW) {
            tokio::task::yield_now().await;
        }
    });
    finished
        .await
        .expect("the user has the password although the request was cut");
}
