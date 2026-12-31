use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use axum::http::StatusCode;
use axum::response::Response;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hearth::audit::{AuditAction, AuditEngine, AuditQuery};
use hearth::core::{Clock, FakeClock, IdpId, RealmId, SystemClock, Timestamp};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::federation::saml::{
    build_response_xml, sign_element, ResponseBuilder, SamlNameIdFormat,
};
use hearth::identity::federation::{
    FederationHttpTransport, FederationSecret, IdpConfig, IdpKind, StubFederationTransport,
};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::tokens::RsaSigningKey;
use hearth::identity::{
    CleartextPassword, ClientTrustLevel, CodeChallengeMethod, CreateRealmRequest,
    CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
    OAuthClient, OidcTokenResponse, PushedAuthorizationRequest, RealmConfig, RealmQuotaConfig,
    RegisterClientRequest, TokenExchangeRequest, UpdateClientRequest, UpdateRealmRequest,
    UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};

const COOKIE_SECRET: [u8; 32] = [41u8; 32];
const APP: &str = "https://app.example.com/cb";
const VERIFIER: &str = "Pb7mQ2vW5yT1kJ7pX0cN4bF9hL3sD6gA8eU2iO5qR1t";
const OIDC: &str = "https://idp.example";
const SAML: &str = "https://saml.example";
const SAML_SP: &str = "http://localhost:8420/ui/realms/demo";
const LOGIN: &str = "/ui/realms/demo/login";
const SESSION_COOKIE: &str = "hearth_ui_session";
const BROWSER_ACCEPTS: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

static KEY: LazyLock<RsaSigningKey> = LazyLock::new(|| {
    RsaSigningKey::generate("provider", 30, SystemClock.now()).expect("generate a key")
});

struct Rig {
    ui: axum::Router,
    clock: Arc<FakeClock>,
    identity: Arc<dyn IdentityEngine>,
    audit: Arc<dyn AuditEngine>,
    provider: Arc<StubFederationTransport>,
    realm: RealmId,
    client: OAuthClient,
}

fn rig() -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.keep();
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("open storage"),
    );
    let fake = Arc::new(FakeClock::new(SystemClock.now()));
    let clock = Arc::clone(&fake) as Arc<dyn Clock>;
    let audit = Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    ) as Arc<dyn IdentityEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        storage as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "demo".to_string(),
            config: Some(RealmConfig {
                mfa_required: Some(false).into(),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let client = identity
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "App".to_string(),
                redirect_uris: vec![APP.to_string()],
                require_consent: false,
                grant_types: vec!["authorization_code".to_string()],
                trust_level: ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register client");
    let mail = Arc::new(
        EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    );
    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        Arc::clone(&mail),
        data_dir,
    ));
    let provider = Arc::new(StubFederationTransport::new());
    let state = WebState::new(
        Arc::clone(&identity),
        rbac,
        Arc::clone(&audit),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        Some(mail),
        clock,
    )
    .with_dev_mode(true)
    .with_federation_http(Arc::clone(&provider) as Arc<dyn FederationHttpTransport>);
    let rig = Rig {
        ui: web::router(state),
        clock: fake,
        identity,
        audit,
        provider,
        realm,
        client,
    };
    rig.connector("corp", IdpKind::Oidc, OIDC, "secret".to_string());
    rig
}

impl Rig {
    fn connector(&self, name: &str, kind: IdpKind, issuer: &str, secret: String) {
        let mut claim_mappings = BTreeMap::new();
        if kind == IdpKind::Saml {
            claim_mappings.insert("email".to_string(), "NameID".to_string());
        }
        self.identity
            .register_idp(&IdpConfig {
                id: IdpId::generate(),
                realm_id: self.realm.clone(),
                name: name.to_string(),
                kind,
                display_name: name.to_string(),
                issuer: issuer.to_string(),
                authorization_endpoint: format!("{issuer}/authorize"),
                token_endpoint: format!("{issuer}/token"),
                userinfo_endpoint: None,
                jwks_uri: Some(format!("{issuer}/jwks")),
                scopes: vec!["openid".to_string(), "email".to_string()],
                client_id: "hearth".to_string(),
                client_secret: FederationSecret::new(secret),
                claim_mappings,
                leeway_seconds: 60,
                sign_authn_requests: false,
                portal_sign_in: false,
                want_assertions_signed: false,
                trust_asserted_email: true,
                disabled: false,
                allow_new_users: true,
                apple: None,
                created_at: Timestamp::from_micros(0),
                updated_at: Timestamp::from_micros(0),
            })
            .expect("register connector");
    }

    fn pushed(&self, prompt: &str) -> String {
        let challenge = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VERIFIER.as_bytes());
        let request = PushedAuthorizationRequest {
            login_hint: None,
            client_id: self.client.client_id().clone(),
            redirect_uri: APP.to_string(),
            scope: "openid".to_string(),
            state: "s".to_string(),
            response_type: "code".to_string(),
            code_challenge: Some(URL_SAFE_NO_PAD.encode(challenge)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("n".to_string()),
            prompt: Some(prompt.to_string()),
            dpop_jkt: None,
            organization: None,
            resource: None,
            request: None,
            response_mode: None,
            max_age: None,
            id_token_hint: None,
        };
        let pushed = self
            .identity
            .push_authorization_request(&self.realm, &request)
            .expect("push");
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &request.client_id.as_uuid().to_string())
            .append_pair("request_uri", &pushed.request_uri)
            .finish();
        format!("/ui/realms/demo/oauth/authorize?{query}")
    }

    fn app_requires_mfa(&self) {
        let request = UpdateClientRequest {
            mfa_required: Some(Some(true)),
            ..UpdateClientRequest::default()
        };
        self.identity
            .update_client(&self.realm, self.client.client_id(), &request)
            .expect("the app requires a second factor");
    }

    fn saml_connector(&self) {
        let certificate = STANDARD.encode(KEY.cert_der());
        self.connector(
            "saml",
            IdpKind::Saml,
            SAML,
            format!("-----BEGIN CERTIFICATE-----\n{certificate}\n-----END CERTIFICATE-----\n"),
        );
    }

    fn browser(&self) -> Browser {
        let mut browser = Browser::new(self.ui.clone());
        browser.set_header("accept", BROWSER_ACCEPTS);
        browser.set_header("host", "localhost:8420");
        browser
    }

    fn secs_ago(&self, seconds: i64) -> i64 {
        self.clock.now().as_secs() - seconds
    }

    fn authorize(&self, extra: &str) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            VERIFIER.as_bytes(),
        ));
        format!(
            "/ui/realms/demo/oauth/authorize?client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb\
             &response_type=code&scope=openid+email&state=s&nonce=n&code_challenge={challenge}\
             &code_challenge_method=S256{extra}",
            self.client.client_id().as_uuid(),
        )
    }

    fn answer_with(&self, begun: &Begun, extra: &serde_json::Value) {
        let mut claims = serde_json::json!({
            "iss": OIDC,
            "sub": "person-1",
            "aud": "hearth",
            "exp": self.clock.now().as_secs() + 600,
            "iat": self.clock.now().as_secs(),
            "nonce": begun.param("nonce"),
            "name": "Ann Person",
        });
        for (name, value) in extra.as_object().expect("claims") {
            claims[name] = value.clone();
        }
        let part = |json: &serde_json::Value| URL_SAFE_NO_PAD.encode(json.to_string());
        let head = part(&serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": "k" }));
        let signed = format!("{head}.{}", part(&claims));
        let signature = URL_SAFE_NO_PAD.encode(KEY.sign(signed.as_bytes()).expect("sign"));
        let jwk = KEY.to_jwk().expect("jwk");
        self.provider.stub(
            "POST",
            format!("{OIDC}/token"),
            200,
            serde_json::json!({ "id_token": format!("{signed}.{signature}") }).to_string(),
        );
        self.provider.stub(
            "GET",
            format!("{OIDC}/jwks"),
            200,
            serde_json::json!({ "keys": [
                { "kty": "RSA", "alg": "RS256", "kid": "k", "n": jwk.n, "e": jwk.e }
            ]})
            .to_string(),
        );
    }

    fn saml_answer(&self, begun: &Begun, authenticated: Option<i64>) -> Vec<(String, String)> {
        let now = self.clock.now();
        let request = begun.saml_request();
        let id = request
            .split(" ID=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("request ID");
        let assertion_id = format!("_a{}", uuid::Uuid::new_v4().simple());
        let xml = build_response_xml(&ResponseBuilder {
            response_id: "_response",
            in_response_to: Some(id),
            issue_instant: now,
            destination: &format!("{SAML_SP}/federation/saml/acs"),
            issuer: SAML,
            audience: SAML_SP,
            assertion_id: &assertion_id,
            subject_name_id: "ann@corp.example",
            subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
            session_index: "s",
            not_before: now.add_micros(-60_000_000),
            not_on_or_after: now.add_micros(600_000_000),
            attributes: &BTreeMap::new(),
        });
        let start = xml.find("AuthnInstant=\"").expect("AuthnInstant");
        let end = start + "AuthnInstant=\"".len();
        let end = end + xml[end..].find('"').expect("quote") + 1;
        let instant = authenticated.map_or_else(String::new, |secs| {
            let at = hearth::identity::federation::saml::authn_request::format_xsd_datetime(
                Timestamp::from_micros(secs * 1_000_000),
            );
            format!("AuthnInstant=\"{at}\"")
        });
        let xml = format!("{}{instant}{}", &xml[..start], &xml[end..]);
        let signed = sign_element(xml.as_bytes(), "_response", &KEY).expect("sign");
        vec![
            ("SAMLResponse".to_string(), STANDARD.encode(signed)),
            ("RelayState".to_string(), begun.param("RelayState")),
        ]
    }

    fn exchange(&self, callback: &str) -> OidcTokenResponse {
        assert!(callback.starts_with(APP), "the app's callback: {callback}");
        self.identity
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: self.client.client_id().clone(),
                    code: param(callback, "code").expect("a code"),
                    redirect_uri: APP.to_string(),
                    code_verifier: Some(VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("exchange")
    }
}

fn param(url: &str, name: &str) -> Option<String> {
    form_urlencoded::parse(url.split_once('?')?.1.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn id_claims(tokens: &OidcTokenResponse) -> serde_json::Value {
    let payload = tokens.id_token().split('.').nth(1).expect("payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("claims")
}

struct Begun {
    url: String,
}

impl Begun {
    fn param(&self, name: &str) -> String {
        param(&self.url, name).unwrap_or_else(|| panic!("{name} in {}", self.url))
    }

    fn has(&self, name: &str) -> bool {
        param(&self.url, name).is_some()
    }

    fn demands_a_new_sign_in(&self) -> bool {
        if self.has("SAMLRequest") {
            return self.saml_request().contains("ForceAuthn=\"true\"");
        }
        self.has("prompt")
    }

    fn callback(&self) -> String {
        format!(
            "/ui/realms/demo/federation/callback/corp?state={}&code=c",
            self.param("state")
        )
    }

    fn saml_request(&self) -> String {
        use std::io::Read as _;
        let deflated = STANDARD
            .decode(self.param("SAMLRequest"))
            .expect("base64 request");
        let mut xml = String::new();
        flate2::read::DeflateDecoder::new(&deflated[..])
            .read_to_string(&mut xml)
            .expect("inflate");
        xml
    }
}

async fn to(answer: Response) -> String {
    let next = location(&answer);
    let status = answer.status();
    match next {
        Some(next) => next,
        None => panic!("no redirect: {status} {}", body_text(answer).await),
    }
}

async fn press_button(browser: &mut Browser, login: &str, provider: &str) -> String {
    let page = body_text(browser.get(login).await).await;
    let marker = format!("federation/begin?idp={provider}");
    let at = page
        .find(&marker)
        .unwrap_or_else(|| panic!("no button for {provider}: {page}"));
    let start = page[..at].rfind('"').expect("href") + 1;
    let href = page[start..].split('"').next().expect("closing quote");
    to(browser
        .get(&href.replace("&amp;", "&").replace("&#38;", "&"))
        .await)
    .await
}

async fn begin_from_app(rig: &Rig, browser: &mut Browser, extra: &str, provider: &str) -> Begun {
    let login = to(browser.get(&rig.authorize(extra)).await).await;
    assert!(login.starts_with(LOGIN), "the sign-in page: {login}");
    Begun {
        url: press_button(browser, &login, provider).await,
    }
}

async fn acs(browser: &mut Browser, fields: &[(String, String)]) -> Response {
    browser
        .post_form("/ui/realms/demo/federation/saml/acs", fields)
        .await
}

fn returned_to_login(answer_to: &str, code: &str) -> String {
    assert!(
        answer_to.starts_with(LOGIN),
        "the sign-in page: {answer_to}"
    );
    assert_eq!(param(answer_to, "error").as_deref(), Some(code));
    let return_to = param(answer_to, "return_to").expect("the way back to the app");
    assert!(return_to.contains("/oauth/authorize?"), "{return_to}");
    return_to
}

#[tokio::test]
async fn a_demanded_fresh_sign_in_reaches_an_oidc_provider() {
    let rig = rig();
    let begun = begin_from_app(&rig, &mut rig.browser(), "&prompt=login", "corp").await;
    assert_eq!(begun.param("prompt"), "login");
    assert_eq!(begun.param("max_age"), "0");

    let mut browser = rig.browser();
    let login = to(browser.get(&rig.pushed("login")).await).await;
    let begun = Begun {
        url: press_button(&mut browser, &login, "corp").await,
    };
    assert_eq!(begun.param("prompt"), "login", "a pushed request");

    let begun = begin_from_app(&rig, &mut rig.browser(), "&max_age=3600", "corp").await;
    assert_eq!(begun.param("max_age"), "3600");
    assert!(!begun.has("prompt"), "{}", begun.url);

    let begun = begin_from_app(&rig, &mut rig.browser(), "", "corp").await;
    assert!(
        !begun.has("prompt") && !begun.has("max_age"),
        "{}",
        begun.url
    );
}

#[tokio::test]
async fn google_is_asked_in_the_way_that_it_knows() {
    let rig = rig();
    let google = "https://accounts.google.com";
    rig.connector("google", IdpKind::Oidc, google, "secret".to_string());
    let begun = begin_from_app(&rig, &mut rig.browser(), "&prompt=login", "google").await;
    assert_eq!(begun.param("prompt"), "select_account");
    assert!(begun.param("claims").contains("auth_time"));
}

#[tokio::test]
async fn an_old_or_unknown_sign_in_at_the_provider_does_not_meet_the_demand() {
    let old = serde_json::json!({ "auth_time": rig().secs_ago(7_200) });
    let unknown = serde_json::json!({});
    for (demand, answer) in [
        ("&prompt=login", &old),
        ("&max_age=3600", &old),
        ("&prompt=login", &unknown),
        ("&max_age=3600", &unknown),
    ] {
        let rig = rig();
        let mut browser = rig.browser();
        let begun = begin_from_app(&rig, &mut browser, demand, "corp").await;
        rig.answer_with(&begun, answer);
        let login = to(browser.get(&begun.callback()).await).await;
        returned_to_login(&login, "federation_not_fresh");
        assert!(!browser.has_cookie(SESSION_COOKIE), "{demand} {answer}");
        let page = body_text(browser.get(&login).await).await;
        assert!(page.contains("did not confirm a new sign-in"), "{page}");
        assert!(page.contains("federation/begin?idp=corp"), "another try");
    }
}

#[tokio::test]
async fn a_fresh_sign_in_at_the_provider_meets_the_demand_and_gives_its_own_time() {
    for (demand, seconds_ago) in [("&prompt=login", 0), ("&max_age=3600", 1_800)] {
        let rig = rig();
        let mut browser = rig.browser();
        let begun = begin_from_app(&rig, &mut browser, demand, "corp").await;
        rig.clock.advance(20_000_000);
        let at = rig.secs_ago(seconds_ago);
        rig.answer_with(&begun, &serde_json::json!({ "auth_time": at }));
        rig.clock.advance(5_000_000);
        let resume = to(browser.get(&begun.callback()).await).await;
        let callback = to(browser.get(&resume).await).await;
        assert_eq!(id_claims(&rig.exchange(&callback))["auth_time"], at);
    }
}

#[tokio::test]
async fn a_provider_clock_that_runs_a_little_slow_still_meets_the_demand() {
    let rig = rig();
    let mut browser = rig.browser();
    let begun = begin_from_app(&rig, &mut browser, "&prompt=login", "corp").await;
    let at = rig.secs_ago(45);
    rig.answer_with(&begun, &serde_json::json!({ "auth_time": at }));
    let resume = to(browser.get(&begun.callback()).await).await;
    let callback = to(browser.get(&resume).await).await;
    assert_eq!(id_claims(&rig.exchange(&callback))["auth_time"], at);
}

#[tokio::test]
async fn a_sign_in_that_leaves_the_demand_out_does_not_meet_it() {
    for claims in [
        serde_json::json!({}),
        serde_json::json!({ "auth_time": rig().secs_ago(7_200) }),
    ] {
        for demand in ["&prompt=login", "&max_age=3600"] {
            let rig = rig();
            let mut browser = rig.browser();
            let login = to(browser.get(&rig.authorize(demand)).await).await;
            let resume = param(&login, "return_to").expect("return_to");
            let begun = Begun {
                url: press_button(&mut browser, LOGIN, "corp").await,
            };
            assert!(!begun.has("max_age"), "{}", begun.url);
            rig.answer_with(&begun, &claims);
            to(browser.get(&begun.callback()).await).await;
            assert!(browser.has_cookie(SESSION_COOKIE), "signed in to Hearth");
            let next = to(browser.get(&resume).await).await;
            assert!(next.starts_with(LOGIN), "{demand} {claims}: {next}");
        }
    }
}

#[tokio::test]
async fn auth_time_is_never_newer_than_the_providers_sign_in() {
    let two_hours_ago = rig().secs_ago(7_200);
    for (claims, expected) in [
        (
            serde_json::json!({ "auth_time": two_hours_ago }),
            serde_json::json!(two_hours_ago),
        ),
        (serde_json::json!({}), serde_json::Value::Null),
    ] {
        let rig = rig();
        let mut browser = rig.browser();
        let begun = begin_from_app(&rig, &mut browser, "", "corp").await;
        rig.answer_with(&begun, &claims);
        let resume = to(browser.get(&begun.callback()).await).await;
        let callback = to(browser.get(&resume).await).await;
        assert_eq!(
            id_claims(&rig.exchange(&callback))["auth_time"],
            expected,
            "{claims}"
        );
    }
}

#[tokio::test]
async fn a_provider_that_cannot_confirm_a_sign_in_says_so_on_the_page() {
    let rig = rig();
    let github = "https://github.com";
    rig.connector("github", IdpKind::GitHub, github, "secret".to_string());
    let mut browser = rig.browser();
    let login = to(browser.get(&rig.authorize("&prompt=login")).await).await;
    let answer = press_button(&mut browser, &login, "github").await;
    returned_to_login(&answer, "federation_cannot_confirm");
    let page = body_text(browser.get(&answer).await).await;
    assert!(page.contains("cannot confirm a new sign-in"), "{page}");

    let begun = begin_from_app(&rig, &mut rig.browser(), "", "github").await;
    assert!(begun.url.starts_with(github), "{}", begun.url);
}

#[tokio::test]
async fn hearths_own_new_sign_in_reaches_the_provider() {
    let rig = rig();
    rig.saml_connector();
    let mut browser = rig.browser();
    let begun = Begun {
        url: press_button(&mut browser, LOGIN, "corp").await,
    };
    assert!(!begun.has("prompt"));
    rig.answer_with(&begun, &serde_json::json!({ "auth_time": rig.secs_ago(0) }));
    to(browser.get(&begun.callback()).await).await;
    rig.clock.advance(6 * 60 * 1_000_000);

    let again = format!("{LOGIN}?return_to=%2Fui%2Faccount%2Femail");
    let begun = Begun {
        url: press_button(&mut browser, &again, "corp").await,
    };
    assert_eq!(begun.param("prompt"), "login");
    let saml = Begun {
        url: press_button(&mut browser, &again, "saml").await,
    };
    assert!(saml.saml_request().contains("ForceAuthn=\"true\""));

    let plain = Begun {
        url: press_button(&mut browser, LOGIN, "corp").await,
    };
    assert!(!plain.has("prompt"), "a plain sign-in demands nothing");
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", &rig.authorize(""))
        .finish();
    let plain = Begun {
        url: press_button(&mut browser, &format!("{LOGIN}?{query}"), "corp").await,
    };
    assert!(!plain.has("prompt"), "nor does an app that did not ask");
}

async fn sign_in_at(rig: &Rig, browser: &mut Browser, begun: &Begun, at: i64) -> String {
    if begun.url.starts_with(SAML) {
        return to(acs(browser, &rig.saml_answer(begun, Some(at))).await).await;
    }
    rig.answer_with(begun, &serde_json::json!({ "auth_time": at }));
    to(browser.get(&begun.callback()).await).await
}

#[tokio::test]
async fn an_app_that_needs_a_second_factor_gets_one_new_sign_in_at_the_provider() {
    for (demand, provider) in [("", "corp"), ("&max_age=3600", "corp"), ("", "saml")] {
        let case = format!("{demand} {provider}");
        let rig = rig();
        rig.saml_connector();
        rig.app_requires_mfa();
        let mut browser = rig.browser();
        let begun = begin_from_app(&rig, &mut browser, demand, provider).await;
        assert!(!begun.demands_a_new_sign_in(), "{case}: {}", begun.url);
        let half_an_hour_ago = rig.secs_ago(1_800);
        let resume = sign_in_at(&rig, &mut browser, &begun, half_an_hour_ago).await;
        let login = to(browser.get(&resume).await).await;
        assert!(login.starts_with(LOGIN), "{case}: {login}");

        let begun = Begun {
            url: press_button(&mut browser, &login, provider).await,
        };
        assert!(begun.demands_a_new_sign_in(), "{case}: {}", begun.url);
        let refused = sign_in_at(&rig, &mut browser, &begun, half_an_hour_ago).await;
        returned_to_login(&refused, "federation_not_fresh");

        let begun = Begun {
            url: press_button(&mut browser, &refused, provider).await,
        };
        assert!(begun.demands_a_new_sign_in(), "{case}: {}", begun.url);
        let resume = sign_in_at(&rig, &mut browser, &begun, rig.secs_ago(0)).await;
        let set_up = to(browser.get(&resume).await).await;
        assert!(set_up.contains("/required-action/"), "{case}: {set_up}");
    }
}

async fn sign_in_at_a_set_up(rig: &Rig, answer: impl Fn(&Rig) -> serde_json::Value) -> String {
    let mut browser = rig.browser();
    let begun = begin_from_app(rig, &mut browser, "", "corp").await;
    let half_an_hour_ago = rig.secs_ago(1_800);
    let resume = sign_in_at(rig, &mut browser, &begun, half_an_hour_ago).await;
    let login = to(browser.get(&resume).await).await;
    let begun = Begun {
        url: press_button(&mut browser, &login, "corp").await,
    };
    assert!(begun.demands_a_new_sign_in(), "{}", begun.url);
    rig.answer_with(&begun, &answer(rig));
    rig.clock.advance(30_000_000);
    let resume = to(browser.get(&begun.callback()).await).await;
    to(browser.get(&resume).await).await
}

#[tokio::test]
async fn a_slow_provider_clock_and_a_missing_time_lead_to_the_set_up() {
    let rig = rig();
    rig.app_requires_mfa();
    let mut corp = rig
        .identity
        .get_idp_by_name(&rig.realm, "corp")
        .expect("lookup")
        .expect("corp");
    corp.leeway_seconds = 300;
    rig.identity.register_idp(&corp).expect("leeway");
    let slow = |rig: &Rig| serde_json::json!({ "auth_time": rig.secs_ago(290) });
    let next = sign_in_at_a_set_up(&rig, slow).await;
    assert!(next.contains("/required-action/"), "a slow clock: {next}");
    let next = sign_in_at_a_set_up(&rig, |_| serde_json::json!({})).await;
    assert!(next.contains("/required-action/"), "no time: {next}");
}

#[tokio::test]
async fn a_demanded_fresh_sign_in_reaches_a_saml_provider() {
    let rig = rig();
    rig.saml_connector();
    let begun = begin_from_app(&rig, &mut rig.browser(), "", "saml").await;
    assert!(begun.saml_request().contains("ForceAuthn=\"false\""));

    for authenticated in [Some(rig.secs_ago(7_200)), None] {
        let rig = crate::rig();
        rig.saml_connector();
        let mut browser = rig.browser();
        let begun = begin_from_app(&rig, &mut browser, "&prompt=login", "saml").await;
        assert!(begun.saml_request().contains("ForceAuthn=\"true\""));
        let answer = acs(&mut browser, &rig.saml_answer(&begun, authenticated)).await;
        returned_to_login(&to(answer).await, "federation_not_fresh");
        assert!(!browser.has_cookie(SESSION_COOKIE));
        assert_eq!(saml_failures(&rig), ["not_fresh"]);
    }

    let mut browser = rig.browser();
    let begun = begin_from_app(&rig, &mut browser, "&prompt=login", "saml").await;
    let answer = rig.saml_answer(&begun, Some(rig.secs_ago(-3_600)));
    let resume = to(acs(&mut browser, &answer).await).await;
    let callback = to(browser.get(&resume).await).await;
    let auth_time = &id_claims(&rig.exchange(&callback))["auth_time"];
    assert_eq!(*auth_time, rig.secs_ago(0), "never in the future");
}

fn saml_failures(rig: &Rig) -> Vec<String> {
    let query = AuditQuery {
        action: Some(AuditAction::SamlLoginFailed),
        ..AuditQuery::for_realm(rig.realm.clone())
    };
    let events = rig.audit.query(&query).expect("audit");
    events
        .iter()
        .map(|event| {
            let metadata = serde_json::to_value(&event.metadata).expect("metadata");
            metadata["reason"].as_str().expect("reason").to_string()
        })
        .collect()
}

#[tokio::test]
async fn a_failed_saml_sign_in_ends_on_the_sign_in_page() {
    let rig = rig();
    rig.saml_connector();
    let mut browser = rig.browser();
    let begun = begin_from_app(&rig, &mut browser, "", "saml").await;
    let mut fields = rig.saml_answer(&begun, Some(rig.secs_ago(0)));
    let signed = STANDARD.decode(&fields[0].1).expect("base64");
    let changed = String::from_utf8(signed).expect("XML");
    fields[0].1 = STANDARD.encode(changed.replace("ann@", "eve@"));
    let answer = to(acs(&mut browser, &fields).await).await;
    returned_to_login(&answer, "federation_failed");
    let page = body_text(browser.get(&answer).await).await;
    assert!(page.contains("did not finish. Try again."), "{page}");

    let again = to(acs(&mut browser, &fields).await).await;
    assert_eq!(again, format!("{LOGIN}?error=federation_failed"), "reload");
    fields[1].1 = "somebody-elses".to_string();
    let foreign = to(acs(&mut browser, &fields).await).await;
    assert_eq!(foreign, format!("{LOGIN}?error=federation_failed"));

    let unknown = "/ui/realms/demo/federation/saml/begin?idp=gone&return_to=%2Fui%2Faccount";
    assert_eq!(
        to(browser.get(unknown).await).await,
        format!("{LOGIN}?error=federation_failed&return_to=%2Fui%2Faccount")
    );

    browser.set_header("accept", "application/json");
    let answer = acs(&mut browser, &fields).await;
    assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
    assert!(body_text(answer).await.contains("HEARTH_SAML_INVALID"));
    assert_eq!(saml_failures(&rig).len(), 4, "each refusal is recorded");
}

#[tokio::test]
async fn a_provider_that_fails_does_not_lose_the_app() {
    let rig = rig();
    let mut browser = rig.browser();
    let begun = begin_from_app(&rig, &mut browser, "", "corp").await;
    rig.provider
        .stub("POST", format!("{OIDC}/token"), 503, "unavailable");
    let login = to(browser.get(&begun.callback()).await).await;
    returned_to_login(&login, "federation_failed");
}

#[tokio::test]
async fn a_mistyped_password_gets_a_second_try_at_the_link() {
    let rig = rig();
    let user = rig
        .identity
        .create_user(
            &rig.realm,
            &CreateUserRequest {
                email: "ann@corp.example".to_string(),
                display_name: "Ann".to_string(),
                ..Default::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    let password = ["right", "horse", "battery"].concat();
    rig.identity
        .set_password(
            &rig.realm,
            &user,
            &CleartextPassword::from_string(password.clone()),
        )
        .expect("password");
    rig.identity
        .update_user(
            &rig.realm,
            &user,
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    let mut browser = rig.browser();
    let begun = begin_from_app(&rig, &mut browser, "", "corp").await;
    rig.answer_with(
        &begun,
        &serde_json::json!({ "email": "ann@corp.example", "email_verified": true }),
    );
    let link = to(browser.get(&begun.callback()).await).await;
    let page = body_text(browser.get(&link).await).await;

    let mut fields = hidden_fields(&page, &link);
    fields.push(("password".to_string(), "a typo".to_string()));
    let answer = browser.post_form(&link, &fields).await;
    assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    let page = body_text(answer).await;
    assert!(page.contains("The password is not correct."), "{page}");

    let mut fields = hidden_fields(&page, &link);
    fields.push(("password".to_string(), password));
    let resume = to(browser.post_form(&link, &fields).await).await;
    let callback = to(browser.get(&resume).await).await;
    assert!(callback.starts_with(APP), "{callback}");
    assert_eq!(
        rig.identity
            .list_external_identities_for_user(&rig.realm, &user)
            .expect("links")
            .len(),
        1
    );
}

#[tokio::test]
async fn a_made_up_address_is_shown_to_nobody_as_the_persons_own() {
    let rig = rig();
    let mut browser = rig.browser();
    let begun = begin_from_app(&rig, &mut browser, "", "corp").await;
    rig.answer_with(&begun, &serde_json::json!({}));
    let resume = to(browser.get(&begun.callback()).await).await;
    let callback = to(browser.get(&resume).await).await;
    let tokens = rig.exchange(&callback);
    let claims = id_claims(&tokens);
    assert_eq!(claims["email"], serde_json::Value::Null, "{claims}");
    assert_eq!(claims["email_verified"], serde_json::Value::Null);
    let info = rig
        .identity
        .userinfo(&rig.realm, tokens.access_token())
        .expect("userinfo");
    assert_eq!((info.email, info.email_verified), (None, None));

    for path in ["/ui/account", "/ui/account/email"] {
        let page = body_text(browser.get(path).await).await;
        assert!(!page.contains("@fed."), "{path}: {page}");
        assert!(!page.contains("forgot-password"), "{path}: {page}");
        assert!(page.contains("Sign out"), "{path} keeps the sign-out");
    }
    let page = body_text(browser.get("/ui/account").await).await;
    assert!(page.contains("Add an email address"), "{page}");
}

#[tokio::test]
async fn a_full_realm_says_so_after_the_provider_too() {
    let rig = rig();
    rig.saml_connector();
    let sign_in_at_corp = async |browser: &mut Browser| {
        let begun = begin_from_app(&rig, browser, "", "corp").await;
        rig.answer_with(
            &begun,
            &serde_json::json!({ "email": "bob@example.com", "email_verified": true }),
        );
        browser.get(&begun.callback()).await
    };
    let first = sign_in_at_corp(&mut rig.browser()).await;
    assert!(first.status().is_redirection(), "{first:?}");
    let full = UpdateRealmRequest {
        config: Some(RealmConfig {
            quotas: Some(RealmQuotaConfig {
                max_sessions: Some(1),
                ..RealmQuotaConfig::default()
            }),
            ..RealmConfig::default()
        }),
        ..UpdateRealmRequest::default()
    };
    rig.identity.update_realm(&rig.realm, &full).expect("quota");

    let mut browser = rig.browser();
    let oidc = sign_in_at_corp(&mut browser).await;
    assert!(!browser.has_cookie(SESSION_COOKIE));

    let mut browser = rig.browser();
    let begun = begin_from_app(&rig, &mut browser, "", "saml").await;
    let answer = rig.saml_answer(&begun, Some(rig.secs_ago(0)));
    let saml = acs(&mut browser, &answer).await;
    assert!(!browser.has_cookie(SESSION_COOKIE));
    assert_eq!(saml_failures(&rig), ["session"]);

    for refused in [oidc, saml] {
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        let page = body_text(refused).await;
        assert!(page.contains("limit of sessions"), "{page}");
        assert!(page.contains(LOGIN), "the way back keeps the realm: {page}");
    }
}
