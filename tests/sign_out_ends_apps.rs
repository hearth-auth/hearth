use std::sync::Arc;

use data_encoding::BASE64URL_NOPAD;
use hearth::core::{ClientId, Clock as _, FakeClock, RealmId, SessionId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::oidc::RpLogoutRequest;
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    AuthorizationRequest, CleartextPassword, ClientTrustLevel, CodeChallengeMethod, ConsentGrant,
    ConsentKey, ConsentSurface, CreateRealmRequest, CreateUserRequest, IdentityError, MfaProof,
    MfaSetting, OidcTokenResponse, RealmConfig, RealmStatus, RegisterClientRequest, RequiredAction,
    SessionContext, SessionLimitPolicy, TokenExchangeRequest, UpdateClientRequest,
    UpdateRealmRequest, UpdateUserRequest,
};
use hearth::protocol::http::BackchannelLogoutDispatcher;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common;

const CALLBACK: &str = "https://app.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

type Notices = tokio::sync::mpsc::UnboundedReceiver<String>;

struct App {
    session: SessionId,
    tokens: OidcTokenResponse,
}

struct Rig {
    h: common::TestHarness,
    realm: RealmId,
    user: UserId,
    clients: [ClientId; 2],
}

fn sid_of(jwt: &str) -> SessionId {
    let payload = jwt.split('.').nth(1).expect("a JWT");
    let claims: serde_json::Value =
        serde_json::from_slice(&BASE64URL_NOPAD.decode(payload.as_bytes()).expect("base64"))
            .expect("claims");
    let sid = claims["sid"].as_str().expect("sid");
    SessionId::new(sid.trim_start_matches("session_").parse().expect("a UUID"))
}

impl Rig {
    async fn new() -> (Self, Notices) {
        Self::with_clock(Arc::new(hearth::core::SystemClock)).await
    }

    async fn with_clock(clock: Arc<dyn hearth::core::Clock>) -> (Self, Notices) {
        let (sent, notices) = tokio::sync::mpsc::unbounded_channel();
        let dispatcher =
            BackchannelLogoutDispatcher::with_delivery(Arc::new(move |_: &str, token: &str| {
                let _ = sent.send(token.to_owned());
                Ok(())
            }));
        let h = common::TestHarness::in_process_with_identity(
            |config| config.backchannel_logout = dispatcher,
            clock,
        )
        .await
        .expect("harness");
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: "sign-out".to_string(),
                config: None,
            })
            .expect("realm")
            .id()
            .clone();
        let user = Self::add_user(&h, &realm, "ada@example.com");
        let clients = ["one", "two"].map(|name| Self::add_client(&h, &realm, name));
        for client in &clients {
            h.identity()
                .grant_consent(
                    &realm,
                    &ConsentGrant {
                        key: ConsentKey {
                            user_id: user.clone(),
                            client_id: client.clone(),
                            org_id: None,
                            resource: None,
                        },
                        scopes: vec!["openid".to_string()],
                        via: ConsentSurface::Web,
                    },
                )
                .expect("consent");
        }
        let rig = Self {
            h,
            realm,
            user,
            clients,
        };
        (rig, notices)
    }

    fn add_user(h: &common::TestHarness, realm: &RealmId, email: &str) -> UserId {
        h.identity()
            .create_user(
                realm,
                &CreateUserRequest {
                    email: email.to_string(),
                    display_name: "A User".to_string(),
                    ..CreateUserRequest::default()
                },
            )
            .expect("user")
            .id()
            .clone()
    }

    fn add_client(h: &common::TestHarness, realm: &RealmId, name: &str) -> ClientId {
        let id = h
            .identity()
            .register_client(
                realm,
                &RegisterClientRequest {
                    client_name: name.to_string(),
                    redirect_uris: vec![CALLBACK.to_string()],
                    grant_types: vec!["authorization_code".into(), "refresh_token".into()],
                    require_consent: false,
                    ..RegisterClientRequest::default()
                },
            )
            .expect("client")
            .client_id()
            .clone();
        h.identity()
            .update_client(
                realm,
                &id,
                &UpdateClientRequest {
                    backchannel_logout_uri: Some(Some(format!("https://{name}.example.com/bcl"))),
                    frontchannel_logout_uri: Some(Some(format!("https://{name}.example.com/fcl"))),
                    ..UpdateClientRequest::default()
                },
            )
            .expect("logout addresses");
        id
    }

    fn sign_in(&self, user: &UserId) -> SessionId {
        self.sign_in_over(None, user).expect("sign in")
    }

    fn sign_in_over(
        &self,
        browser: Option<&SessionId>,
        user: &UserId,
    ) -> Result<SessionId, IdentityError> {
        self.h
            .identity()
            .create_session(
                &self.realm,
                user,
                &SessionContext {
                    replaces: browser.map(|session| (session.clone(), self.realm.clone())),
                    ..SessionContext::default()
                },
            )
            .map(|session| session.id().clone())
    }

    fn open(&self, client: &ClientId, browser: &SessionId) -> App {
        let challenge = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VERIFIER.as_bytes());
        let code = self
            .h
            .identity()
            .authorize_from_session(
                &self.realm,
                &AuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: client.clone(),
                    redirect_uri: CALLBACK.to_string(),
                    scope: "openid".to_string(),
                    state: "state".to_string(),
                    response_type: "code".to_string(),
                    user_id: self.user.clone(),
                    code_challenge: Some(BASE64URL_NOPAD.encode(challenge.as_ref())),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
                MfaProof::None,
                Some(browser),
                None,
                false,
            )
            .expect("authorize")
            .code()
            .to_string();
        let tokens = self
            .h
            .identity()
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: client.clone(),
                    code,
                    redirect_uri: CALLBACK.to_string(),
                    code_verifier: Some(VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("code exchange");
        App {
            session: sid_of(tokens.id_token()),
            tokens,
        }
    }

    fn refresh(&self, app: &App) -> Result<(), IdentityError> {
        let refresh_token = app.tokens.refresh_token();
        self.h
            .identity()
            .refresh_tokens(&self.realm, refresh_token, None, None)
            .map(|_| ())
    }

    fn is_live(&self, session: &SessionId) -> bool {
        self.h
            .identity()
            .get_session(&self.realm, session)
            .expect("read the session")
            .is_some()
    }
}

async fn told(notices: &mut Notices, count: usize) -> Vec<SessionId> {
    let mut told = Vec::new();
    for _ in 0..count {
        let notice = tokio::time::timeout(std::time::Duration::from_secs(5), notices.recv())
            .await
            .expect("a notice within 5 s")
            .expect("a notice");
        told.push(sid_of(&notice));
    }
    told.sort_by_key(|sid| *sid.as_uuid());
    told
}

fn sorted(mut sessions: Vec<SessionId>) -> Vec<SessionId> {
    sessions.sort_by_key(|sid| *sid.as_uuid());
    sessions
}

#[tokio::test]
async fn each_end_of_a_sign_in_ends_its_apps_and_tells_each_of_them_once() {
    type End = fn(&Rig, &SessionId, &App) -> usize;
    let ends: [(&str, End); 3] = [
        (
            "session ended by the user or an administrator",
            |rig, browser, _| {
                rig.h
                    .identity()
                    .revoke_session(&rig.realm, browser)
                    .expect("end the session");
                2
            },
        ),
        ("sign-out in the Hearth pages", |rig, browser, _| {
            rig.h
                .identity()
                .sign_out(&rig.realm, browser)
                .expect("sign out")
                .len()
        }),
        ("logout at one of the apps", |rig, _, app| {
            rig.h
                .identity()
                .initiate_logout(
                    &rig.realm,
                    &RpLogoutRequest {
                        id_token_hint: Some(app.tokens.id_token().to_string()),
                        ..RpLogoutRequest::default()
                    },
                )
                .expect("log out")
                .frontchannel_targets
                .len()
        }),
    ];
    for (way, end) in ends {
        let (rig, mut notices) = Rig::new().await;
        let [one, two] = &rig.clients;
        let (browser, elsewhere) = (rig.sign_in(&rig.user), rig.sign_in(&rig.user));
        let apps = [rig.open(one, &browser), rig.open(two, &browser)];
        let kept = rig.open(one, &elsewhere);

        assert_eq!(end(&rig, &browser, &apps[0]), 2, "{way}: frames");

        assert!(!rig.is_live(&browser), "{way}");
        for app in &apps {
            assert!(!rig.is_live(&app.session), "{way}");
            assert!(
                matches!(
                    rig.refresh(app),
                    Err(IdentityError::TokenRevoked | IdentityError::SessionNotFound)
                ),
                "{way}"
            );
        }
        assert!(rig.is_live(&elsewhere), "{way}");
        rig.refresh(&kept).expect("the other browser's app");

        rig.h
            .identity()
            .revoke_session(&rig.realm, &kept.session)
            .expect("end the last app");
        let [first, second] = apps.map(|app| app.session);
        assert_eq!(
            told(&mut notices, 3).await,
            sorted(vec![first, second, kept.session]),
            "{way}: one notice for each app"
        );
    }
}

#[tokio::test]
async fn ending_one_app_ends_only_that_app() {
    let (rig, _notices) = Rig::new().await;
    let [one, two] = &rig.clients;
    let browser = rig.sign_in(&rig.user);
    let (ended, kept) = (rig.open(one, &browser), rig.open(two, &browser));

    rig.h
        .identity()
        .revoke_session(&rig.realm, &ended.session)
        .expect("end one app");

    assert!(!rig.is_live(&ended.session));
    assert!(rig.is_live(&browser));
    rig.refresh(&kept).expect("the other app");
}

#[tokio::test]
async fn the_same_user_signing_in_again_keeps_the_apps_and_a_later_sign_out_ends_them() {
    let (rig, mut notices) = Rig::new().await;
    let [one, two] = &rig.clients;
    let browser = rig.sign_in(&rig.user);
    let first = rig.open(one, &browser);

    let again = rig
        .sign_in_over(Some(&browser), &rig.user)
        .expect("sign in again");

    assert!(!rig.is_live(&browser));
    rig.refresh(&first).expect("the app stays signed in");
    let last = rig
        .sign_in_over(Some(&again), &rig.user)
        .expect("sign in a third time");
    let second = rig.open(two, &last);
    rig.h
        .identity()
        .revoke_session(&rig.realm, &browser)
        .expect("end a session that was replaced");
    assert!(rig.is_live(&last) && rig.is_live(&first.session));

    let frames = rig
        .h
        .identity()
        .sign_out(&rig.realm, &last)
        .expect("sign out");

    assert_eq!(frames.len(), 2);
    for app in [&first, &second] {
        assert!(matches!(
            rig.refresh(app),
            Err(IdentityError::TokenRevoked | IdentityError::SessionNotFound)
        ));
    }
    assert_eq!(
        told(&mut notices, 2).await,
        sorted(vec![first.session, second.session])
    );
}

#[tokio::test]
async fn another_user_signing_in_ends_the_apps_of_the_first_one() {
    let (rig, _notices) = Rig::new().await;
    let browser = rig.sign_in(&rig.user);
    let app = rig.open(&rig.clients[0], &browser);
    let other = Rig::add_user(&rig.h, &rig.realm, "grace@example.com");

    let theirs = rig
        .sign_in_over(Some(&browser), &other)
        .expect("the other user signs in");

    assert!(!rig.is_live(&browser));
    assert!(!rig.is_live(&app.session));
    assert!(rig.is_live(&theirs));
}

#[tokio::test]
async fn a_sign_in_that_is_refused_changes_nothing() {
    let (rig, _notices) = Rig::new().await;
    let browser = rig.sign_in(&rig.user);
    let app = rig.open(&rig.clients[0], &browser);
    rig.h
        .identity()
        .update_realm(
            &rig.realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    mfa_required: MfaSetting::from(Some(true)),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("require a second factor");
    let other = Rig::add_user(&rig.h, &rig.realm, "grace@example.com");

    for user in [&rig.user, &other] {
        assert!(matches!(
            rig.sign_in_over(Some(&browser), user),
            Err(IdentityError::MfaRequired)
        ));
        assert!(rig.is_live(&browser) && rig.is_live(&app.session));
    }
}

#[tokio::test]
async fn signing_in_again_takes_no_second_place_in_the_session_limit() {
    for policy in [
        SessionLimitPolicy::RejectNew,
        SessionLimitPolicy::EvictOldest,
    ] {
        let (rig, _notices) = Rig::new().await;
        rig.h
            .identity()
            .update_realm(
                &rig.realm,
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        max_concurrent_sessions: Some(1),
                        session_over_limit_policy: policy.clone(),
                        ..RealmConfig::default()
                    }),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("limit the sessions");
        let browser = rig.sign_in(&rig.user);
        let app = rig.open(&rig.clients[0], &browser);

        rig.sign_in_over(Some(&browser), &rig.user)
            .unwrap_or_else(|e| panic!("{policy:?}: {e}"));

        rig.refresh(&app)
            .unwrap_or_else(|e| panic!("{policy:?}: {e}"));
    }
}

const SECRET: [u8; 32] = [7u8; 32];
const PASSWORD: &str = "a-correct-horse-staple-9";
const ADA: &str = "ada@example.com";
const GRACE: &str = "grace@example.com";

impl Rig {
    fn pages(&self) -> axum::Router {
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
            self.h.identity_arc(),
            self.h.rbac_arc(),
            Arc::new(email),
            std::env::temp_dir(),
        );
        web::router(WebState::new(
            self.h.identity_arc(),
            self.h.rbac_arc(),
            self.h.audit_arc(),
            Arc::new(onboarding),
            CookieSecret::from_bytes(SECRET),
            None,
            self.h.clock_arc(),
        ))
    }

    fn set_password(&self, realm: &RealmId, user: &UserId) {
        let password = CleartextPassword::from_string(PASSWORD.to_string());
        self.h
            .identity()
            .set_password(realm, user, &password)
            .expect("set password");
    }

    fn browser(&self) -> Browser {
        self.set_password(&self.realm, &self.user);
        let grace = Self::add_user(&self.h, &self.realm, GRACE);
        self.set_password(&self.realm, &grace);
        Browser::new(self.pages())
    }

    fn update_realm(&self, config: RealmConfig) {
        let request = UpdateRealmRequest {
            config: Some(config),
            ..UpdateRealmRequest::default()
        };
        self.h
            .identity()
            .update_realm(&self.realm, &request)
            .expect("update realm");
    }
}

fn held(browser: &Browser) -> SessionId {
    let cookie = browser.cookie("hearth_ui_session").expect("signed in");
    let secret = CookieSecret::from_bytes(SECRET);
    let (session, _) = web::auth::parse_session_cookie(&secret, &cookie).expect("a session");
    session
}

async fn log_in(browser: &mut Browser, realm: &str, email: &str, password: &str) -> Option<String> {
    let path = format!("/ui/realms/{realm}/login");
    let page = body_text(browser.get(&path).await).await;
    let mut fields = hidden_fields(&page, &path);
    fields.push(("email".to_string(), email.to_string()));
    fields.push(("password".to_string(), password.to_string()));
    location(&browser.post_form(&path, &fields).await)
}

#[tokio::test]
async fn signing_in_again_on_the_login_page_keeps_the_apps_until_the_sign_out() {
    let (rig, mut notices) = Rig::new().await;
    let mut browser = rig.browser();
    log_in(&mut browser, "sign-out", ADA, PASSWORD).await;
    let old = held(&browser);
    let app = rig.open(&rig.clients[0], &old);

    log_in(&mut browser, "sign-out", ADA, "not-the-password-1").await;
    assert!(rig.is_live(&old), "a refused sign-in changes nothing");
    log_in(&mut browser, "sign-out", ADA, PASSWORD).await;

    assert_ne!(held(&browser), old);
    assert!(!rig.is_live(&old));
    rig.refresh(&app).expect("the app stays signed in");
    let last = held(&browser);
    rig.h
        .identity()
        .sign_out(&rig.realm, &last)
        .expect("sign out");
    assert!(!rig.is_live(&app.session));
    assert_eq!(told(&mut notices, 1).await, vec![app.session]);
}

#[tokio::test]
async fn another_user_on_the_login_page_ends_the_apps_also_after_a_limit() {
    for after_a_limit in [false, true] {
        let clock = Arc::new(FakeClock::new(SystemClock.now()));
        let (rig, _notices) = Rig::with_clock(Arc::clone(&clock) as _).await;
        rig.update_realm(RealmConfig {
            idle_timeout_secs: Some(60),
            ..RealmConfig::default()
        });
        let mut browser = rig.browser();
        log_in(&mut browser, "sign-out", ADA, PASSWORD).await;
        let old = held(&browser);
        clock.advance(40_000_000);
        let app = rig.open(&rig.clients[0], &old);
        if after_a_limit {
            clock.advance(40_000_000);
            assert!(!rig.is_live(&old));
        }
        assert!(rig.is_live(&app.session));

        log_in(&mut browser, "sign-out", GRACE, PASSWORD).await;

        assert_ne!(held(&browser), old);
        assert!(!rig.is_live(&app.session), "after a limit: {after_a_limit}");
    }
}

#[tokio::test]
async fn a_sign_in_to_another_realm_ends_the_old_one_with_its_apps() {
    for suspended in [false, true] {
        let (rig, _notices) = Rig::new().await;
        let identity = rig.h.identity();
        let other = CreateRealmRequest {
            name: "other".to_string(),
            config: None,
        };
        let other = identity.create_realm(&other).expect("realm").id().clone();
        rig.set_password(&other, &Rig::add_user(&rig.h, &other, ADA));
        let mut browser = rig.browser();
        log_in(&mut browser, "sign-out", ADA, PASSWORD).await;
        let old = held(&browser);
        let app = rig.open(&rig.clients[0], &old);
        if suspended {
            let suspend = UpdateRealmRequest {
                status: Some(RealmStatus::Suspended),
                ..UpdateRealmRequest::default()
            };
            identity
                .update_realm(&rig.realm, &suspend)
                .expect("suspend");
        }

        log_in(&mut browser, "other", ADA, PASSWORD).await;

        assert_ne!(held(&browser), old, "signed in, suspended: {suspended}");
        if !suspended {
            assert!(!rig.is_live(&old) && !rig.is_live(&app.session));
        }
    }
}

#[tokio::test]
async fn a_required_action_replaces_the_old_sign_in_only_when_it_is_done() {
    for email in [ADA, GRACE] {
        let (rig, _notices) = Rig::new().await;
        let mut browser = rig.browser();
        log_in(&mut browser, "sign-out", ADA, PASSWORD).await;
        let old = held(&browser);
        let app = rig.open(&rig.clients[0], &old);
        let identity = rig.h.identity();
        let user = identity
            .get_user_by_email(&rig.realm, email)
            .expect("read")
            .expect("user");
        let action = UpdateUserRequest {
            add_required_actions: vec![RequiredAction::VerifyEmail],
            ..UpdateUserRequest::default()
        };
        identity
            .update_user(&rig.realm, user.id(), &action)
            .expect("add the action");

        let action = log_in(&mut browser, "sign-out", email, PASSWORD).await;
        let action = action.expect("the required action");
        assert_eq!(action, "/required-action/VERIFY_EMAIL");
        assert!(rig.is_live(&old) && rig.is_live(&app.session));
        let link = identity
            .issue_email_verification_token(&rig.realm, user.id())
            .expect("mail a link");
        identity
            .verify_email_token(&rig.realm, &link)
            .expect("open the link");
        browser.get(&action).await;

        assert_ne!(held(&browser), old, "{email}");
        assert!(!rig.is_live(&old), "{email}");
        assert_eq!(rig.is_live(&app.session), email == ADA, "{email}");
    }
}

fn totp_code(secret_base32: &str) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("base32 secret");
    let step = SystemClock.now().as_micros() / 30_000_000;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let number = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
    format!("{:06}", number % 1_000_000)
}

#[tokio::test]
async fn an_app_that_needs_a_second_factor_does_not_sign_the_other_apps_out() {
    let (rig, _notices) = Rig::new().await;
    let mut browser = rig.browser();
    log_in(&mut browser, "sign-out", ADA, PASSWORD).await;
    let old = held(&browser);
    let app = rig.open(&rig.clients[0], &old);
    let identity = rig.h.identity();
    let strict = identity
        .register_client(
            &rig.realm,
            &RegisterClientRequest {
                client_name: "strict".to_string(),
                redirect_uris: vec![CALLBACK.to_string()],
                grant_types: vec!["authorization_code".into()],
                trust_level: ClientTrustLevel::FirstParty,
                mfa_required: Some(true),
                ..RegisterClientRequest::default()
            },
        )
        .expect("client");
    let enrolment = identity.enroll_totp(&rig.realm, &rig.user).expect("totp");
    let secret = enrolment.secret_base32;
    let code = totp_code(&secret);
    identity
        .verify_totp_enrollment(&rig.realm, &rig.user, &code)
        .expect("confirm totp");
    assert!(rig.is_live(&old), "setup: still signed in");

    let query: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &strict.client_id().as_uuid().to_string())
        .append_pair("redirect_uri", CALLBACK)
        .append_pair("response_type", "code")
        .append_pair("scope", "openid")
        .append_pair(
            "code_challenge",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )
        .append_pair("code_challenge_method", "S256")
        .finish();
    let answer = browser
        .get(&format!("/ui/realms/sign-out/oauth/authorize?{query}"))
        .await;

    let to = location(&answer).expect("sent on");
    assert!(to.contains("error=login_required"), "{to}");
    assert!(!rig.is_live(&old), "the app gets a new sign-in");
    rig.refresh(&app).expect("the other app stays signed in");
}

#[tokio::test]
async fn a_login_page_that_was_sent_twice_leaves_no_app_behind() {
    let (rig, _notices) = Rig::new().await;
    let mut browser = rig.browser();
    log_in(&mut browser, "sign-out", ADA, PASSWORD).await;
    let old = held(&browser);
    let app = rig.open(&rig.clients[0], &old);
    let first = rig
        .sign_in_over(Some(&old), &rig.user)
        .expect("first click");

    log_in(&mut browser, "sign-out", ADA, PASSWORD).await;

    assert!(!rig.is_live(&first), "the second click takes over");
    rig.refresh(&app).expect("the app stays signed in");
    let last = held(&browser);
    rig.h
        .identity()
        .sign_out(&rig.realm, &last)
        .expect("sign out");
    assert!(!rig.is_live(&app.session));
}

#[tokio::test]
async fn another_person_ends_the_sign_in_that_replaced_the_one_in_the_cookie() {
    let (rig, _notices) = Rig::new().await;
    let old = rig.sign_in_over(None, &rig.user).expect("sign in");
    let now = rig.sign_in_over(Some(&old), &rig.user).expect("again");
    let app = rig.open(&rig.clients[0], &now);
    let grace = Rig::add_user(&rig.h, &rig.realm, "grace.two@example.com");

    rig.sign_in_over(Some(&old), &grace).expect("Grace");

    assert!(!rig.is_live(&now) && !rig.is_live(&app.session));
}

#[tokio::test]
async fn an_app_that_outlives_its_sign_in_still_belongs_to_the_browser() {
    for (next, from_before_the_update) in [(ADA, false), (GRACE, false), (ADA, true)] {
        let clock = Arc::new(FakeClock::new(SystemClock.now()));
        let (rig, _notices) = Rig::with_clock(Arc::clone(&clock) as _).await;
        let identity = rig.h.identity();
        let mut browser = rig.browser();
        log_in(&mut browser, "sign-out", ADA, PASSWORD).await;
        let old = held(&browser);
        if from_before_the_update {
            let link = format!("oauth:session_child:{0}:{0}", old.as_uuid()).into_bytes();
            let storage = rig.h.storage();
            let written = storage.get(&rig.realm, &link).expect("read");
            assert!(written.is_some(), "a sign-in writes its link");
            storage.delete(&rig.realm, &link).expect("delete");
        }
        let expires = identity
            .get_session(&rig.realm, &old)
            .expect("read")
            .expect("session")
            .expires_at();
        clock.advance(expires.as_micros() - clock.now().as_micros() - 60_000_000);
        let app = rig.open(&rig.clients[0], &old);
        clock.advance(3_700_000_000);
        identity.sweep_expired(&rig.realm).expect("sweep");
        assert!(!rig.is_live(&old) && rig.is_live(&app.session));

        log_in(&mut browser, "sign-out", next, PASSWORD).await;
        if next == ADA {
            assert!(rig.is_live(&app.session));
            identity
                .sign_out(&rig.realm, &held(&browser))
                .expect("sign out");
        }

        assert!(!rig.is_live(&app.session), "{next} signed in next");
    }
}

#[tokio::test]
async fn a_new_sign_in_closes_the_required_action_open_in_another_tab() {
    let (rig, _notices) = Rig::new().await;
    let identity = rig.h.identity();
    let mut browser = rig.browser();
    let grace = identity
        .get_user_by_email(&rig.realm, GRACE)
        .expect("read")
        .expect("Grace");
    let owes = UpdateUserRequest {
        add_required_actions: vec![RequiredAction::VerifyEmail],
        ..UpdateUserRequest::default()
    };
    identity
        .update_user(&rig.realm, grace.id(), &owes)
        .expect("add the action");
    let step = log_in(&mut browser, "sign-out", GRACE, PASSWORD)
        .await
        .expect("a required action");
    log_in(&mut browser, "sign-out", ADA, PASSWORD).await;
    let ada = held(&browser);
    let link = identity
        .issue_email_verification_token(&rig.realm, grace.id())
        .expect("link");
    identity
        .verify_email_token(&rig.realm, &link)
        .expect("verify");

    browser.get(&step).await;

    assert_eq!(held(&browser), ada, "the browser stays Ada's");
    assert!(rig.is_live(&ada));
}
