use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{ClientId, Clock, FakeClock, RealmId, SessionId, Timestamp, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    AuthorizationRequest, CodeChallengeMethod, ConsentGrant, ConsentKey, ConsentSurface,
    CreateRealmRequest, CreateUserRequest, IdentityError, MfaProof, OidcTokenResponse, RealmConfig,
    RegisterClientRequest, SessionContext, SessionLimitPolicy, TokenExchangeRequest,
    UpdateRealmRequest,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::common::TestHarness;
use tower::ServiceExt as _;

const VERIFIER: &str = "session-lifetime-verifier-0123456789abcdefghijk";
const CALLBACK: &str = "https://app.example.com/callback";
const MINUTE: i64 = 60_000_000;
const COOKIE_SECRET: [u8; 32] = [7u8; 32];

struct Rig {
    h: TestHarness,
    clock: Arc<FakeClock>,
    realm: RealmId,
    user: UserId,
    client: ClientId,
}

impl Rig {
    async fn new(config: RealmConfig) -> Self {
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
            1_800_000_000_000_000,
        )));
        let h = TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
            .await
            .expect("harness");
        let id = h.identity();
        let realm = id
            .create_realm(&CreateRealmRequest {
                name: "lifetimes".to_string(),
                config: Some(config),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = id
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "ada@example.com".to_string(),
                    display_name: "Ada".to_string(),
                    ..CreateUserRequest::default()
                },
            )
            .expect("create user")
            .id()
            .clone();
        let client = id
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "app".to_string(),
                    redirect_uris: vec![CALLBACK.to_string()],
                    grant_types: vec![
                        "authorization_code".to_string(),
                        "refresh_token".to_string(),
                    ],
                    ..RegisterClientRequest::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone();
        id.grant_consent(
            &realm,
            &ConsentGrant {
                key: ConsentKey {
                    user_id: user.clone(),
                    client_id: client.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string(), "offline_access".to_string()],
                via: ConsentSurface::Web,
            },
        )
        .expect("grant consent");
        Self {
            h,
            clock,
            realm,
            user,
            client,
        }
    }

    fn pass(&self, minutes: i64) {
        self.clock.advance(minutes * MINUTE);
    }

    fn sign_in(&self) -> Result<SessionId, IdentityError> {
        self.h
            .identity()
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .map(|session| session.id().clone())
    }

    fn open_app(&self, browser: &SessionId) -> Result<OidcTokenResponse, IdentityError> {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VERIFIER.as_bytes());
        let code = self
            .h
            .identity()
            .authorize_from_session(
                &self.realm,
                &AuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: self.client.clone(),
                    redirect_uri: CALLBACK.to_string(),
                    scope: "openid offline_access".to_string(),
                    state: "state".to_string(),
                    response_type: "code".to_string(),
                    user_id: self.user.clone(),
                    code_challenge: Some(URL_SAFE_NO_PAD.encode(digest.as_ref())),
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
            )?
            .code()
            .to_string();
        self.h.identity().exchange_authorization_code(
            &self.realm,
            &TokenExchangeRequest {
                client_id: self.client.clone(),
                code,
                redirect_uri: CALLBACK.to_string(),
                code_verifier: Some(VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
    }

    fn refresh(&self, refresh_token: &str) -> Result<String, IdentityError> {
        self.h
            .identity()
            .refresh_tokens(&self.realm, refresh_token, None, None)
            .map(|pair| pair.refresh_token().to_string())
    }

    fn set_config(&self, config: RealmConfig) {
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    config: Some(config),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("change the realm's settings");
    }

    fn is_live(&self, session: &SessionId) -> bool {
        self.h
            .identity()
            .get_session(&self.realm, session)
            .expect("read session")
            .is_some()
    }

    fn web(&self) -> axum::Router {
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
            CookieSecret::from_bytes(COOKIE_SECRET),
            None,
            self.h.clock_arc(),
        ))
    }

    async fn page(&self, app: &axum::Router, browser: &SessionId) -> StatusCode {
        let issued = web::auth::issue_auth_cookies(
            &CookieSecret::from_bytes(COOKIE_SECRET),
            &self.realm,
            browser,
            false,
        );
        let cookie = issued
            .session_cookie
            .split(';')
            .next()
            .expect("cookie pair");
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/ui/account/sessions")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response")
            .status()
    }
}

#[tokio::test]
async fn a_refresh_keeps_the_realms_session_lifetime() {
    for (hours, idle_minutes, stays) in [(1, 61, false), (24 * 30, 60 * 25, true)] {
        let rig = Rig::new(RealmConfig {
            session_ttl_micros: Some(hours * 60 * MINUTE),
            ..RealmConfig::default()
        })
        .await;
        let browser = rig.sign_in().expect("sign in");
        let tokens = rig.open_app(&browser).expect("open the app");
        rig.pass(10);
        let refresh = rig.refresh(tokens.refresh_token()).expect("first refresh");
        rig.pass(idle_minutes);
        assert_eq!(
            rig.refresh(&refresh).is_ok(),
            stays,
            "session_ttl {hours} h, unused for {idle_minutes} min"
        );
    }
}

#[tokio::test]
async fn opening_pages_extends_the_idle_limit_of_the_browser_session() {
    let rig = Rig::new(RealmConfig {
        idle_timeout_secs: Some(30 * 60),
        ..RealmConfig::default()
    })
    .await;
    let app = rig.web();
    let browser = rig.sign_in().expect("sign in");
    for _ in 0..4 {
        rig.pass(20);
        assert_eq!(rig.page(&app, &browser).await, StatusCode::OK);
    }
    rig.pass(31);
    assert_eq!(rig.page(&app, &browser).await, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn opening_pages_does_not_extend_the_lifetime_of_the_browser_session() {
    let rig = Rig::new(RealmConfig {
        idle_timeout_secs: Some(30 * 60),
        session_ttl_micros: Some(60 * MINUTE),
        ..RealmConfig::default()
    })
    .await;
    let app = rig.web();
    let browser = rig.sign_in().expect("sign in");
    for _ in 0..2 {
        rig.pass(25);
        assert_eq!(rig.page(&app, &browser).await, StatusCode::OK);
    }
    rig.pass(11);
    assert_eq!(rig.page(&app, &browser).await, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn the_session_limit_counts_sign_ins_and_not_apps() {
    for policy in [
        SessionLimitPolicy::RejectNew,
        SessionLimitPolicy::EvictOldest,
    ] {
        let rig = Rig::new(RealmConfig {
            max_concurrent_sessions: Some(1),
            session_over_limit_policy: policy.clone(),
            ..RealmConfig::default()
        })
        .await;
        let first = rig.sign_in().expect("sign in");
        let apps = [(); 3].map(|()| rig.open_app(&first).expect("an app takes no place"));
        assert!(
            rig.is_live(&first),
            "{policy:?}: the browser stays signed in"
        );

        rig.pass(1);
        let second = rig.sign_in();
        match policy {
            SessionLimitPolicy::RejectNew => assert!(matches!(
                second,
                Err(IdentityError::SessionLimitExceeded {
                    limit: 1,
                    active: 1
                })
            )),
            SessionLimitPolicy::EvictOldest => {
                assert!(rig.is_live(&second.expect("the new sign-in is admitted")));
                assert!(!rig.is_live(&first), "the oldest sign-in ends");
                for app in apps {
                    assert!(
                        rig.refresh(app.refresh_token()).is_err(),
                        "the apps opened from it end too"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn an_apps_session_counts_from_the_sign_in() {
    let rig = Rig::new(RealmConfig {
        absolute_timeout_secs: Some(60 * 60),
        ..RealmConfig::default()
    })
    .await;
    let browser = rig.sign_in().expect("sign in");
    rig.pass(50);
    let tokens = rig.open_app(&browser).expect("open the app");
    rig.pass(5);
    let refresh = rig
        .refresh(tokens.refresh_token())
        .expect("55 minutes after the sign-in");
    rig.pass(6);
    assert!(
        rig.refresh(&refresh).is_err(),
        "61 minutes after the sign-in"
    );
}

#[tokio::test]
async fn a_lower_limit_applies_at_the_next_use() {
    let lower = [
        (
            "idle",
            RealmConfig {
                idle_timeout_secs: Some(10 * 60),
                ..RealmConfig::default()
            },
        ),
        (
            "absolute",
            RealmConfig {
                absolute_timeout_secs: Some(10 * 60),
                ..RealmConfig::default()
            },
        ),
        (
            "lifetime",
            RealmConfig {
                session_ttl_micros: Some(10 * MINUTE),
                ..RealmConfig::default()
            },
        ),
    ];
    for (name, config) in lower {
        let rig = Rig::new(RealmConfig::default()).await;
        let app = rig.web();
        let browser = rig.sign_in().expect("sign in");
        let tokens = rig.open_app(&browser).expect("open the app");
        rig.pass(11);
        assert_eq!(rig.page(&app, &browser).await, StatusCode::OK, "{name}");
        let refresh = rig.refresh(tokens.refresh_token()).expect("no limit yet");
        rig.pass(11);

        rig.set_config(config);

        let refused = rig.refresh(&refresh);
        assert!(
            matches!(refused, Err(IdentityError::InvalidGrant { .. })),
            "{name}: the app got {refused:?}"
        );
        assert_eq!(
            rig.page(&app, &browser).await,
            StatusCode::SEE_OTHER,
            "{name}: the browser"
        );
    }
}

#[tokio::test]
async fn a_token_does_not_outlast_a_limit_that_was_lowered() {
    let rig = Rig::new(RealmConfig::default()).await;
    let browser = rig.sign_in().expect("sign in");
    let tokens = rig.open_app(&browser).expect("open the app");
    rig.pass(10);
    rig.set_config(RealmConfig {
        absolute_timeout_secs: Some(15 * 60),
        ..RealmConfig::default()
    });

    let refreshed = rig
        .h
        .identity()
        .refresh_tokens(&rig.realm, tokens.refresh_token(), None, None)
        .expect("the session has five minutes left");

    let claims = hearth::identity::tokens::decode_claims_unverified(refreshed.access_token())
        .expect("claims");
    assert_eq!(claims.exp - claims.iat, 5 * 60);
}

#[tokio::test]
async fn signing_in_again_after_an_idle_limit_takes_the_apps_over_and_keeps_their_limits() {
    for swept in [false, true] {
        let rig = Rig::new(RealmConfig {
            idle_timeout_secs: Some(20 * 60),
            absolute_timeout_secs: Some(60 * 60),
            ..RealmConfig::default()
        })
        .await;
        let browser = rig.sign_in().expect("sign in");
        let tokens = rig.open_app(&browser).expect("open the app");
        rig.pass(15);
        let refresh = rig.refresh(tokens.refresh_token()).expect("use the app");
        rig.pass(10);
        assert!(!rig.is_live(&browser));
        if swept {
            rig.h.identity().sweep_expired(&rig.realm).expect("sweep");
        }

        let again = rig
            .h
            .identity()
            .create_session(
                &rig.realm,
                &rig.user,
                &SessionContext {
                    replaces: Some((browser, rig.realm.clone())),
                    ..SessionContext::default()
                },
            )
            .expect("sign in again")
            .id()
            .clone();
        let refresh = rig.refresh(&refresh).expect("the app stays signed in");
        rig.pass(15);
        let refresh = rig.refresh(&refresh).expect("its idle limit runs on");
        rig.pass(15);
        let refresh = rig.refresh(&refresh).expect("55 minutes after the sign-in");
        rig.pass(6);

        let refused = rig.refresh(&refresh);
        assert!(
            matches!(refused, Err(IdentityError::InvalidGrant { .. })),
            "swept {swept}: {refused:?}"
        );
        rig.h
            .identity()
            .sign_out(&rig.realm, &again)
            .expect("sign out");
    }
}
