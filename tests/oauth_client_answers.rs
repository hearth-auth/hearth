use hearth_test_support::browser::{location, Browser};
use hearth_test_support::common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{ClaimValue, Clock, FakeClock, RealmId, SessionId, Timestamp, UserId};
use hearth::identity::claims_config::{ClaimMapping, ClaimProfile, ClaimSource};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::federation::{FederationHttpTransport, StubFederationTransport};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    ClientTrustLevel, CreateRealmRequest, CreateUserRequest, MfaProof, OAuthClient, RealmConfig,
    RegisterClientRequest, SessionContext, SignInMethod, UpdateClientRequest, UpdateUserRequest,
    UserStatus,
};
use hearth::protocol::http::{self, AppState, BackchannelLogoutDispatcher};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
use serde_json::{json, Value};
use tower::ServiceExt as _;

const COOKIE_SECRET: [u8; 32] = [91u8; 32];
const CALLBACK: &str = "https://app.example.com/cb";
const VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const MAGIC_LINK_GRANT: &str = "urn:hearth:grant-type:magic-link";
const TOKEN_LIFETIME_SECS: i64 = 300;

struct Rig {
    h: common::TestHarness,
    clock: Arc<FakeClock>,
    api: axum::Router,
    ui: axum::Router,
    realm: RealmId,
    realm_name: String,
    user: UserId,
    notices: tokio::sync::mpsc::UnboundedReceiver<(String, String)>,
    web: Arc<StubFederationTransport>,
}

fn realm_config() -> RealmConfig {
    RealmConfig {
        access_token_ttl_micros: Some(TOKEN_LIFETIME_SECS * 1_000_000),
        claim_profile: Some(ClaimProfile {
            mappings: vec![ClaimMapping {
                claim: "portal_tier".into(),
                source: ClaimSource::Constant {
                    value: ClaimValue::text("007"),
                },
                include_in_access_token: false,
                include_in_id_token: true,
                include_in_userinfo: true,
                first_party_only: false,
                required_scopes: None,
                allowed_clients: None,
            }],
            updated_at: None,
        }),
        ..RealmConfig::default()
    }
}

async fn rig() -> Rig {
    rig_with(realm_config()).await
}

async fn rig_with(config: RealmConfig) -> Rig {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_800_000_000 * 1_000_000,
    )));
    let (sent, notices) = tokio::sync::mpsc::unbounded_channel();
    let dispatcher =
        BackchannelLogoutDispatcher::with_delivery(Arc::new(move |uri: &str, token: &str| {
            sent.send((uri.to_owned(), token.to_owned()))
                .map_err(|e| e.to_string())
        }));
    let h = common::TestHarness::in_process_with_identity(
        |identity| identity.backchannel_logout = dispatcher,
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .await
    .expect("harness");
    let realm_name = format!("answers-{}", uuid::Uuid::new_v4().simple());
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: Some(config),
        })
        .expect("realm")
        .id()
        .clone();
    let user = add_user(&h, &realm);
    let email = Arc::new(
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
    let data = tempfile::tempdir().expect("tempdir").keep();
    let onboarding = Arc::new(OnboardingService::new(
        h.identity_arc(),
        h.rbac_arc(),
        Arc::clone(&email),
        data,
    ));
    let web = Arc::new(StubFederationTransport::new());
    let ui = web::router(
        WebState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            onboarding,
            CookieSecret::from_bytes(COOKIE_SECRET),
            Some(email),
            h.clock_arc(),
        )
        .with_dev_mode(false)
        .with_federation_http(Arc::clone(&web) as Arc<dyn FederationHttpTransport>),
    );
    let api = http::router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));
    Rig {
        h,
        clock,
        api,
        ui,
        realm,
        realm_name,
        user,
        notices,
        web,
    }
}

fn add_user(h: &common::TestHarness, realm: &RealmId) -> UserId {
    h.identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("u-{}@answers.test", uuid::Uuid::new_v4().simple()),
                display_name: "007".to_string(),
                first_name: "Ada".to_string(),
                last_name: "Lovelace".to_string(),
                attributes: BTreeMap::from([("contact".into(), "boss@corp.example".into())]),
            },
        )
        .expect("user")
        .id()
        .clone()
}

fn challenge() -> String {
    URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        VERIFIER.as_bytes(),
    ))
}

fn claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).expect("a JWT");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("claims")
}

fn query(params: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish()
}

fn query_param(uri: &str, name: &str) -> Option<String> {
    form_urlencoded::parse(uri.split_once('?')?.1.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

async fn body_json(resp: Response) -> Value {
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    serde_json::from_slice(&bytes).expect("a JSON body")
}

impl Rig {
    fn client(&self, name: &str) -> OAuthClient {
        self.client_with(RegisterClientRequest {
            client_name: name.to_string(),
            ..RegisterClientRequest::default()
        })
    }

    fn client_with(&self, request: RegisterClientRequest) -> OAuthClient {
        let client = self
            .h
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    redirect_uris: vec![CALLBACK.to_string()],
                    require_consent: false,
                    grant_types: vec![
                        "authorization_code".to_string(),
                        "refresh_token".to_string(),
                        DEVICE_GRANT.to_string(),
                    ],
                    trust_level: ClientTrustLevel::FirstParty,
                    ..request
                },
            )
            .expect("client");
        let name = client.client_name();
        self.h
            .identity()
            .update_client(
                &self.realm,
                client.client_id(),
                &UpdateClientRequest {
                    backchannel_logout_uri: Some(Some(format!("https://{name}.example.com/bcl"))),
                    frontchannel_logout_uri: Some(Some(format!("https://{name}.example.com/fcl"))),
                    ..UpdateClientRequest::default()
                },
            )
            .expect("logout addresses");
        client
    }

    fn turn_documents_off(&self) {
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &hearth::identity::UpdateRealmRequest {
                    config: Some(realm_config()),
                    ..Default::default()
                },
            )
            .expect("turn off");
    }

    fn plant_session(&self, browser: &mut Browser, realm: &RealmId, user: &UserId) -> SessionId {
        let session = self
            .h
            .identity()
            .create_session(realm, user, &SessionContext::default())
            .expect("session");
        let issued = web::auth::issue_auth_cookies(
            &CookieSecret::from_bytes(COOKIE_SECRET),
            realm,
            session.id(),
            false,
        );
        browser.accept_set_cookie(&issued.session_cookie, "/ui/login");
        browser.accept_set_cookie(&issued.csrf_cookie, "/ui/login");
        session.id().clone()
    }

    fn sign_in(&self, browser: &mut Browser) -> SessionId {
        self.plant_session(browser, &self.realm, &self.user)
    }

    fn authorize_uri(&self, client: &OAuthClient, extra: &[(&str, &str)]) -> String {
        let client_id = client.client_id().as_uuid().to_string();
        let challenge = challenge();
        let mut params = vec![
            ("client_id", client_id.as_str()),
            ("redirect_uri", CALLBACK),
            ("response_type", "code"),
            ("scope", "openid profile email"),
            ("state", "s"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        params.extend(extra);
        self.scoped(&query(&params))
    }

    fn scoped(&self, query: &str) -> String {
        format!("/ui/realms/{}/oauth/authorize?{query}", self.realm_name)
    }

    async fn post(&self, path: &str, params: &[(&str, &str)]) -> Response {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(query(params)))
            .expect("request");
        self.api.clone().oneshot(request).await.expect("response")
    }

    async fn token(&self, client: &OAuthClient, params: &[(&str, &str)]) -> (StatusCode, Value) {
        let client_id = client.client_id().as_uuid().to_string();
        let mut all = vec![("client_id", client_id.as_str())];
        all.extend(params);
        let resp = self.post("/token", &all).await;
        (resp.status(), body_json(resp).await)
    }

    async fn redeem(&self, client: &OAuthClient, callback: &str) -> Value {
        assert!(callback.starts_with(CALLBACK), "a code: {callback}");
        self.redeem_at(client, callback, CALLBACK).await
    }

    async fn redeem_at(&self, client: &OAuthClient, callback: &str, address: &str) -> Value {
        let code = query_param(callback, "code").expect("code");
        let (status, body) = self
            .token(
                client,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", address),
                    ("code_verifier", VERIFIER),
                ],
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn sign_in_to(&self, browser: &mut Browser, client: &OAuthClient) -> Value {
        let resp = browser.get(&self.authorize_uri(client, &[])).await;
        let callback = location(&resp).expect("a redirect");
        self.redeem(client, &callback).await
    }

    async fn push(&self, client: &OAuthClient, extra: &[(&str, &str)]) -> String {
        let client_id = client.client_id().as_uuid().to_string();
        let uri = self.authorize_uri(client, extra);
        let params: Vec<(String, String)> =
            form_urlencoded::parse(uri.split_once('?').expect("query").1.as_bytes())
                .into_owned()
                .collect::<BTreeMap<String, String>>()
                .into_iter()
                .collect();
        let borrowed: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let resp = self.post("/as/par", &borrowed).await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let pushed = body_json(resp).await;
        self.scoped(&query(&[
            ("client_id", &client_id),
            ("request_uri", pushed["request_uri"].as_str().expect("uri")),
        ]))
    }

    async fn userinfo(&self, access_token: &str) -> Value {
        let request = Request::builder()
            .uri("/userinfo")
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
            .body(Body::empty())
            .expect("request");
        let resp = self.api.clone().oneshot(request).await.expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        body_json(resp).await
    }

    async fn notified(&mut self, count: usize) -> Vec<(String, Value)> {
        let mut seen = Vec::new();
        for _ in 0..count {
            let (uri, token) = tokio::time::timeout(Duration::from_secs(10), self.notices.recv())
                .await
                .expect("a logout notice within 10 s")
                .expect("an open channel");
            seen.push((uri, claims(&token)));
        }
        seen.sort_by(|a, b| a.0.cmp(&b.0));
        seen
    }

    fn signing_client(&self) -> (OAuthClient, Ed25519KeyPair) {
        let pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).expect("key");
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key pair");
        let jwks = json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k",
            "x": URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
        }]});
        let client = self.client_with(RegisterClientRequest {
            client_name: "signing".to_string(),
            jwks: Some(jwks.to_string()),
            ..RegisterClientRequest::default()
        });
        (client, key)
    }

    fn signed_request(
        &self,
        client: &OAuthClient,
        key: &Ed25519KeyPair,
        lifetime_secs: i64,
        prompt: &str,
    ) -> String {
        let exp = self.clock.now().as_micros() / 1_000_000 + lifetime_secs;
        self.signed_request_with(
            client,
            key,
            &[("exp", exp.into()), ("prompt", prompt.into())],
        )
    }

    fn signed_request_with(
        &self,
        client: &OAuthClient,
        key: &Ed25519KeyPair,
        changes: &[(&str, Value)],
    ) -> String {
        let now = self.clock.now().as_micros() / 1_000_000;
        let issuer = self
            .h
            .identity()
            .realm_oidc_discovery(&self.realm)
            .expect("discovery")
            .issuer;
        let client_id = client.client_id().as_uuid().to_string();
        let mut body = json!({
            "iss": client_id, "aud": issuer, "iat": now, "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(), "client_id": client_id,
            "response_type": "code", "redirect_uri": CALLBACK, "scope": "openid",
            "state": "s", "code_challenge": challenge(),
            "code_challenge_method": "S256",
        });
        for (claim, value) in changes {
            body[*claim] = value.clone();
        }
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg": "EdDSA", "kid": "k"}).to_string()),
            URL_SAFE_NO_PAD.encode(body.to_string()),
        );
        let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).as_ref());
        self.scoped(&query(&[
            ("client_id", &client_id),
            ("request", &format!("{signed}.{signature}")),
        ]))
    }

    async fn sent_to_sign_in(&self, browser: &mut Browser, uri: &str) -> String {
        let resp = browser.get(uri).await;
        let to = location(&resp).expect("a redirect");
        assert!(
            to.starts_with(&format!("/ui/realms/{}/login?", self.realm_name)),
            "the sign-in page of the realm: {to}"
        );
        query_param(&to, "return_to").expect("return_to")
    }
}

fn totp_code(secret: &str, unix_secs: u64) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .expect("base32");
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let word = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
    format!("{:06}", word % 1_000_000)
}

fn assert_login_required(resp: &Response) {
    let to = location(resp).unwrap_or_default();
    assert!(to.starts_with(CALLBACK), "back to the client: {to}");
    assert_eq!(
        query_param(&to, "error").as_deref(),
        Some("login_required"),
        "{to}"
    );
}

fn assert_describes_its_token(body: &Value) {
    let access = claims(body["access_token"].as_str().expect("access token"));
    assert_eq!(
        access["exp"].as_i64().expect("exp") - access["iat"].as_i64().expect("iat"),
        TOKEN_LIFETIME_SECS
    );
    assert_eq!(body["expires_in"], TOKEN_LIFETIME_SECS, "{body}");
    assert_eq!(body.get("scope"), access.get("scope"), "{body}");
    assert_eq!(body["token_type"], "Bearer");
}

#[tokio::test]
async fn every_token_answer_states_the_lifetime_and_scope_of_its_token() {
    let rig = rig().await;
    let client = rig.client("app");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);

    let code = rig.sign_in_to(&mut browser, &client).await;
    assert_describes_its_token(&code);

    let refresh_token = code["refresh_token"].as_str().expect("refresh token");
    let (status, refreshed) = rig
        .token(
            &client,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_describes_its_token(&refreshed);

    let email = rig
        .h
        .identity()
        .get_user(&rig.realm, &rig.user)
        .expect("lookup")
        .expect("user")
        .email()
        .to_string();
    let link = rig
        .h
        .identity()
        .request_magic_link(&rig.realm, &email)
        .expect("magic link");
    let (status, by_link) = rig
        .token(
            &client,
            &[("grant_type", MAGIC_LINK_GRANT), ("token", link.token())],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{by_link}");
    assert_describes_its_token(&by_link);
}

#[tokio::test]
async fn a_refresh_can_ask_for_less_scope_but_not_more() {
    let rig = rig().await;
    let client = rig.client("app");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let first = rig.sign_in_to(&mut browser, &client).await;

    let refresh = |token: String, scope: Option<&'static str>| {
        let (rig, client) = (&rig, &client);
        async move {
            let mut params = vec![("grant_type", "refresh_token"), ("refresh_token", &token)];
            params.extend(scope.map(|s| ("scope", s)));
            rig.token(client, &params).await
        }
    };
    let token = |body: &Value| body["refresh_token"].as_str().expect("refresh").to_string();

    let (status, refused) = refresh(token(&first), Some("openid phone")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "invalid_scope", "{refused}");

    let (status, narrow) = refresh(token(&first), Some("openid")).await;
    assert_eq!(status, StatusCode::OK, "{narrow}");
    assert_eq!(narrow["scope"], "openid");
    assert_describes_its_token(&narrow);

    let (status, full) = refresh(token(&narrow), None).await;
    assert_eq!(status, StatusCode::OK, "{full}");
    assert_eq!(full["scope"], first["scope"], "the grant keeps its scope");
}

#[tokio::test]
async fn a_refresh_can_ask_for_a_scope_that_the_user_has_again() {
    let rig = rig().await;
    let client = rig.client("app");
    let role = rig
        .h
        .rbac()
        .create_role(
            &rig.realm,
            &CreateRoleRequest {
                name: "editor".to_string(),
                permissions: vec![Permission::new("docs.edit").expect("permission")],
                ..CreateRoleRequest::default()
            },
        )
        .expect("role");
    let assign = || {
        rig.h
            .rbac()
            .assign_role(
                &rig.realm,
                &AssignRoleRequest {
                    subject: Subject::User(rig.user.clone()),
                    role_id: role.id.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign")
    };
    let assignment = assign();
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let uri = rig
        .authorize_uri(&client, &[])
        .replace("scope=openid", "scope=docs.edit+openid");
    let callback = location(&browser.get(&uri).await).expect("a redirect");
    let mut last = rig.redeem(&client, &callback).await;
    let has_edit = |body: &Value| body["scope"].as_str().expect("scope").contains("docs.edit");
    assert!(has_edit(&last), "{last}");

    rig.h
        .rbac()
        .unassign_role(&rig.realm, &assignment.id)
        .expect("unassign");
    for (scope, held) in [(None, false), (Some("openid docs.edit"), true)] {
        if held {
            assign();
        }
        let refresh_token = last["refresh_token"].as_str().expect("refresh").to_string();
        let mut params = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
        ];
        params.extend(scope.map(|s| ("scope", s)));
        let (status, body) = rig.token(&client, &params).await;
        assert_eq!(status, StatusCode::OK, "{scope:?}: {body}");
        assert_eq!(has_edit(&body), held, "{scope:?}: {body}");
        last = body;
    }
}

#[tokio::test]
async fn userinfo_returns_every_claim_as_it_was_stored() {
    let rig = rig().await;
    let client = rig.client("app");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let tokens = rig.sign_in_to(&mut browser, &client).await;

    let info = rig
        .userinfo(tokens["access_token"].as_str().expect("access token"))
        .await;
    for (claim, value) in [
        ("name", "007"),
        ("given_name", "Ada"),
        ("family_name", "Lovelace"),
        ("portal_tier", "007"),
    ] {
        assert_eq!(info[claim], value, "{claim} in {info}");
    }
}

#[tokio::test]
async fn a_mapped_email_address_is_not_called_verified() {
    let mut config = realm_config();
    if let Some(profile) = config.claim_profile.as_mut() {
        profile.mappings[0].claim = "email".into();
        profile.mappings[0].source = ClaimSource::UserAttribute {
            attribute: "contact".into(),
        };
    }
    let rig = rig_with(config).await;
    let proof = rig
        .h
        .identity()
        .issue_email_verification_token(&rig.realm, &rig.user)
        .expect("verification token");
    rig.h
        .identity()
        .verify_email_token(&rig.realm, &proof)
        .expect("verify the user's own address");
    let client = rig.client("app");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let tokens = rig.sign_in_to(&mut browser, &client).await;

    let info = rig
        .userinfo(tokens["access_token"].as_str().expect("access token"))
        .await;
    assert_eq!(info["email"], "boss@corp.example", "{info}");
    assert_eq!(info["email_verified"], false, "{info}");
}

#[tokio::test]
async fn a_device_sign_in_gives_the_same_id_token_claims_as_a_browser_one() {
    let rig = rig().await;
    rig.h.declare_scopes(&rig.realm, &["docs:all"]);
    let client = rig.client("tv");
    let client_id = client.client_id().as_uuid().to_string();
    let resp = rig
        .post(
            "/device_authorization",
            &[
                ("client_id", &client_id),
                ("scope", "openid profile email docs:all"),
            ],
        )
        .await;
    let status = resp.status();
    let device = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{device}");

    let address = device["verification_uri"].as_str().expect("page");
    let user_code = device["user_code"].as_str().expect("user code");
    let complete = format!("{address}?user_code={user_code}");
    assert_eq!(device["verification_uri_complete"], complete, "{device}");
    let path = &complete[complete.find("/ui/").expect("a UI page")..];
    let mut browser = Browser::new(rig.ui.clone());
    let other = add_other_realm(&rig);
    let stranger = add_user(&rig.h, &other);
    rig.plant_session(&mut browser, &other, &stranger);
    let back = rig.sent_to_sign_in(&mut browser, path).await;
    rig.sign_in(&mut browser);
    let shown = browser.get(&back).await;
    assert_eq!(shown.status(), StatusCode::OK);
    let grouped = format!("{}-{}", &user_code[..4], &user_code[4..]);
    let shown = page(shown).await;
    assert!(shown.contains(&format!("value=\"{grouped}\"")), "{shown}");

    let approving = rig
        .h
        .identity()
        .create_session(
            &rig.realm,
            &rig.user,
            &SessionContext {
                mfa_proof: MfaProof::Proved,
                sign_in: SignInMethod::Password,
                ..SessionContext::default()
            },
        )
        .expect("session");
    let signed_in_at = rig.clock.now().as_micros() / 1_000_000;
    rig.clock.advance(5_000_000);
    rig.h
        .identity()
        .approve_device_from_session(
            &rig.realm,
            device["user_code"].as_str().expect("user code"),
            approving.id(),
            None,
        )
        .expect("approve");
    let (status, body) = rig
        .token(
            &client,
            &[
                ("grant_type", DEVICE_GRANT),
                ("device_code", device["device_code"].as_str().expect("code")),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_describes_its_token(&body);

    let id = claims(body["id_token"].as_str().expect("ID token"));
    let access = claims(body["access_token"].as_str().expect("access token"));
    assert_eq!(id["name"], "007", "{id}");
    assert_eq!(id["portal_tier"], "007", "{id}");
    assert_eq!(id["scope"], access["scope"], "{id}");
    assert_eq!(id["auth_time"], signed_in_at, "{id}");
    for token in [&id, &access] {
        let amr = token["amr"].as_array().expect("amr");
        for method in ["mfa", "pwd"] {
            assert!(amr.contains(&json!(method)), "{method}: {token}");
        }
    }
}

fn add_other_realm(rig: &Rig) -> RealmId {
    rig.h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("other-{}", uuid::Uuid::new_v4().simple()),
            config: None,
        })
        .expect("realm")
        .id()
        .clone()
}

#[tokio::test]
async fn a_silent_request_without_a_session_returns_to_the_client() {
    let rig = rig().await;
    let client = rig.client("app");
    let (signing, key) = rig.signing_client();
    let silent = [("prompt", "none")];
    let scoped = rig.authorize_uri(&client, &silent);
    let unscoped = scoped.replace(&format!("/realms/{}", rig.realm_name), "");
    for uri in [
        scoped,
        unscoped,
        rig.push(&client, &silent).await,
        rig.signed_request(&signing, &key, 60, "none"),
    ] {
        let mut browser = Browser::new(rig.ui.clone());
        assert_login_required(&browser.get(&uri).await);
    }
}

#[tokio::test]
async fn a_silent_request_for_another_user_gets_no_code() {
    let rig = rig().await;
    let client = rig.client("app");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let own = rig.sign_in_to(&mut browser, &client).await;
    let own = own["id_token"].as_str().expect("ID token");
    let other = add_user(&rig.h, &rig.realm);
    let mut other_browser = Browser::new(rig.ui.clone());
    rig.plant_session(&mut other_browser, &rig.realm, &other);

    for hint in [own, "not-a-token"] {
        let params = [("prompt", "none"), ("id_token_hint", hint)];
        for uri in [
            rig.authorize_uri(&client, &params),
            rig.push(&client, &params).await,
        ] {
            assert_login_required(&other_browser.get(&uri).await);
        }
    }
    let params = [("prompt", "none"), ("id_token_hint", own)];
    let callback = location(&browser.get(&rig.authorize_uri(&client, &params)).await);
    rig.redeem(&client, &callback.expect("a redirect")).await;
}

#[tokio::test]
async fn a_silent_request_cannot_also_ask_for_a_page() {
    let rig = rig().await;
    let client = rig.client("app");
    let mut browser = Browser::new(rig.ui.clone());
    for signed_in in [false, true] {
        if signed_in {
            rig.sign_in(&mut browser);
        }
        for prompt in ["none login", "consent none"] {
            let uri = rig.authorize_uri(&client, &[("prompt", prompt)]);
            let to = location(&browser.get(&uri).await).unwrap_or_default();
            assert!(to.starts_with(CALLBACK), "{prompt}: {to}");
            assert_eq!(
                query_param(&to, "error").as_deref(),
                Some("invalid_request")
            );
        }
    }
    let client_id = client.client_id().as_uuid().to_string();
    let challenge = challenge();
    let push = [
        ("client_id", client_id.as_str()),
        ("redirect_uri", CALLBACK),
        ("scope", "openid"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("prompt", "none login"),
    ];
    let resp = rig.post("/as/par", &push).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_silent_request_that_needs_a_second_factor_keeps_the_browser_signed_in() {
    let rig = rig().await;
    let client = rig.client("app");
    let strict = rig.client_with(RegisterClientRequest {
        client_name: "strict".to_string(),
        mfa_required: Some(true),
        ..RegisterClientRequest::default()
    });
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let id = rig.h.identity();
    let enrolment = id.enroll_totp(&rig.realm, &rig.user).expect("enrol");
    let code = totp_code(&enrolment.secret_base32, 1_800_000_000);
    id.verify_totp_enrollment(&rig.realm, &rig.user, &code)
        .expect("a second factor");

    let silent = rig.authorize_uri(&strict, &[("prompt", "none")]);
    assert_login_required(&browser.get(&silent).await);
    rig.sign_in_to(&mut browser, &client).await;
}

#[tokio::test]
async fn an_access_token_ends_no_later_than_its_session() {
    let rig = rig_with(RealmConfig {
        absolute_timeout_secs: Some(100),
        ..realm_config()
    })
    .await;
    let client = rig.client("app");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let first = rig.sign_in_to(&mut browser, &client).await;
    assert_eq!(first["expires_in"], 100, "{first}");

    rig.clock.advance(40 * 1_000_000);
    let refresh_token = first["refresh_token"].as_str().expect("refresh token");
    let params = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    let (status, second) = rig.token(&client, &params).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["expires_in"], 60, "{second}");
    let access = claims(second["access_token"].as_str().expect("access token"));
    assert_eq!(access["exp"].as_i64(), Some(1_800_000_100), "{access}");
}

#[tokio::test]
async fn a_session_of_another_realm_counts_as_signed_out() {
    let rig = rig().await;
    let client = rig.client("app");
    let other = add_other_realm(&rig);
    let stranger = add_user(&rig.h, &other);
    let mut browser = Browser::new(rig.ui.clone());
    rig.plant_session(&mut browser, &other, &stranger);

    let silent = rig.authorize_uri(&client, &[("prompt", "none")]);
    assert_login_required(&browser.get(&silent).await);
    rig.sent_to_sign_in(&mut browser, &rig.authorize_uri(&client, &[]))
        .await;
}

#[tokio::test]
async fn one_sign_in_satisfies_prompt_login() {
    let rig = rig().await;
    let client = rig.client("app");
    let pushed = rig.push(&client, &[("prompt", "login")]).await;
    let plain = rig.authorize_uri(&client, &[("prompt", "login")]);
    for uri in [plain, pushed] {
        let mut browser = Browser::new(rig.ui.clone());
        let back = rig.sent_to_sign_in(&mut browser, &uri).await;
        rig.clock.advance(5_000_000);
        rig.sign_in(&mut browser);
        let callback = location(&browser.get(&back).await).expect("a redirect");
        rig.redeem(&client, &callback).await;
    }
}

#[tokio::test]
async fn a_signed_in_user_can_sign_in_again_for_a_pushed_request() {
    let rig = rig().await;
    let client = rig.client("app");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    rig.clock.advance(5_000_000);
    let hinted = [("prompt", "login"), ("login_hint", "ada@example.com")];
    let pushed = rig.push(&client, &hinted).await;

    let back = rig.sent_to_sign_in(&mut browser, &pushed).await;
    let hint = query_param(&back, "login_hint");
    assert_eq!(hint.as_deref(), Some("ada@example.com"), "{back}");
    rig.clock.advance(5_000_000);
    rig.sign_in(&mut browser);
    let callback = location(&browser.get(&back).await).expect("a redirect");
    rig.redeem(&client, &callback).await;
}

#[tokio::test]
async fn a_request_shown_in_time_survives_a_slow_sign_in_once() {
    let rig = rig().await;
    let client = rig.client("app");
    let (signing, key) = rig.signing_client();
    let requests = [
        rig.push(&client, &[]).await,
        rig.signed_request(&signing, &key, 60, ""),
    ];
    for uri in requests {
        let mut browser = Browser::new(rig.ui.clone());
        let back = rig.sent_to_sign_in(&mut browser, &uri).await;
        assert_eq!(
            browser.get(&uri).await.status(),
            StatusCode::BAD_REQUEST,
            "a request is used once"
        );
        rig.clock.advance(300 * 1_000_000);
        rig.sign_in(&mut browser);

        assert_eq!(
            browser.get(&uri).await.status(),
            StatusCode::BAD_REQUEST,
            "the request itself has expired"
        );
        let callback = location(&browser.get(&back).await).expect("a redirect");
        assert!(query_param(&callback, "code").is_some(), "{callback}");
        rig.clock.advance(-300 * 1_000_000);
    }
}

#[tokio::test]
async fn logout_reaches_every_client_of_the_browser_session() {
    let mut rig = rig().await;
    let (a, b) = (rig.client("a"), rig.client("b"));
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let tokens_a = rig.sign_in_to(&mut browser, &a).await;
    let tokens_b = rig.sign_in_to(&mut browser, &b).await;
    let id_a = claims(tokens_a["id_token"].as_str().expect("ID token"));
    let id_b = claims(tokens_b["id_token"].as_str().expect("ID token"));

    let hint = tokens_a["id_token"].as_str().expect("ID token");
    let resp = rig.post("/end_session", &[("id_token_hint", hint)]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = to_bytes(resp.into_body(), 1 << 20).await.expect("page");
    let page = String::from_utf8_lossy(&page).into_owned();
    for (name, id) in [("a", &id_a), ("b", &id_b)] {
        let frame = page
            .split(&format!("https://{name}.example.com/fcl"))
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_default();
        let sid = id["sid"].as_str().expect("sid");
        assert!(frame.contains(sid), "client {name}, sid {sid}: {frame}");
    }

    let seen = rig.notified(2).await;
    for ((uri, notice), (name, id)) in seen.iter().zip([("a", &id_a), ("b", &id_b)]) {
        assert_eq!(uri, &format!("https://{name}.example.com/bcl"));
        assert_eq!(notice["sid"], id["sid"], "{notice}");
        assert_eq!(
            notice["exp"].as_i64().expect("exp") - notice["iat"].as_i64().expect("iat"),
            120
        );
    }
}

#[tokio::test]
async fn signing_out_in_the_browser_tells_the_clients() {
    let mut rig = rig().await;
    let (a, b) = (rig.client("a"), rig.client("b"));
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    rig.sign_in_to(&mut browser, &a).await;
    rig.sign_in_to(&mut browser, &b).await;

    let csrf = browser.cookie("hearth_ui_csrf").expect("CSRF cookie");
    let resp = browser
        .post_form("/ui/logout", &[("_csrf".to_string(), csrf)])
        .await;
    let csp = resp.headers()[header::CONTENT_SECURITY_POLICY].clone();
    assert!(csp.to_str().expect("text").contains("frame-src https:"));
    assert_eq!(
        resp.headers()["cross-origin-embedder-policy"],
        "unsafe-none"
    );
    assert!(browser.cookie("hearth_ui_session").is_none(), "signed out");
    let page = page(resp).await;
    for name in ["a", "b"] {
        let frame = format!("<iframe src=\"https://{name}.example.com/fcl?iss=");
        assert!(page.contains(&frame), "{name}: {page}");
    }
    assert!(
        page.contains("2;url=/ui/realms/"),
        "on to the sign-in page: {page}"
    );
    let uris: Vec<String> = rig.notified(2).await.into_iter().map(|(u, _)| u).collect();
    assert_eq!(
        uris,
        ["https://a.example.com/bcl", "https://b.example.com/bcl"]
    );
}

#[tokio::test]
async fn a_client_is_told_once_and_in_the_algorithm_of_its_id_tokens() {
    let mut rig = rig().await;
    let (a, b) = (rig.client("a"), rig.client("b"));
    rig.h
        .identity()
        .update_client(
            &rig.realm,
            a.client_id(),
            &UpdateClientRequest {
                id_token_signed_response_alg: Some("RS256".to_string()),
                ..UpdateClientRequest::default()
            },
        )
        .expect("RS256");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let tokens_a = rig.sign_in_to(&mut browser, &a).await;
    let tokens_b = rig.sign_in_to(&mut browser, &b).await;
    let hint = tokens_a["id_token"].as_str().expect("ID token");
    let form = [("id_token_hint", hint)];
    let end = || rig.post("/end_session", &form);
    assert!(page(end().await)
        .await
        .contains("https://b.example.com/fcl"));

    let header = |token: &str| {
        let part = token.split('.').next().expect("header");
        serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(part).expect("base64"))
            .expect("JSON")
    };
    let again = page(end().await).await;
    assert!(!again.contains("https://b.example.com/fcl"), "{again}");
    let session_b = claims(tokens_b["id_token"].as_str().expect("ID token"));
    let session_b = uuid::Uuid::parse_str(session_b["sid"].as_str().expect("sid")).expect("uuid");
    rig.h
        .identity()
        .revoke_session(&rig.realm, &SessionId::new(session_b))
        .expect("revoke");
    rig.sign_in(&mut browser);
    rig.sign_in_to(&mut browser, &b).await;
    let csrf = browser.cookie("hearth_ui_csrf").expect("CSRF cookie");
    browser
        .post_form("/ui/logout", &[("_csrf".to_string(), csrf)])
        .await;

    let mut seen = Vec::new();
    for _ in 0..3 {
        let (uri, notice) = tokio::time::timeout(Duration::from_secs(10), rig.notices.recv())
            .await
            .expect("a notice within 10 s")
            .expect("an open channel");
        let id_token = match uri.as_str() {
            "https://a.example.com/bcl" => &tokens_a["id_token"],
            _ => &tokens_b["id_token"],
        };
        let expected = header(id_token.as_str().expect("ID token"));
        let actual = header(&notice);
        assert_eq!(
            (&actual["alg"], &actual["kid"]),
            (&expected["alg"], &expected["kid"])
        );
        assert_eq!(actual["typ"], "logout+JWT");
        seen.push((uri, claims(&notice)["sid"].clone()));
    }
    seen.sort_by_key(|(uri, sid)| format!("{uri} {sid}"));
    seen.dedup();
    assert_eq!(seen.len(), 3, "each session is told once: {seen:?}");
}

#[tokio::test]
async fn an_administrator_ending_a_session_tells_its_client() {
    let mut rig = rig().await;
    let client = rig.client("a");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let session_of = |tokens: &Value| {
        let id = claims(tokens["id_token"].as_str().expect("ID token"));
        id["sid"].as_str().expect("sid").to_string()
    };

    let sid = session_of(&rig.sign_in_to(&mut browser, &client).await);
    let session = SessionId::new(uuid::Uuid::parse_str(&sid).expect("sid"));
    for _ in 0..2 {
        rig.h
            .identity()
            .revoke_session(&rig.realm, &session)
            .expect("revoke");
    }
    assert_eq!(rig.notified(1).await[0].1["sid"], sid.as_str());

    let sid = session_of(&rig.sign_in_to(&mut browser, &client).await);
    rig.h
        .identity()
        .update_user(
            &rig.realm,
            &rig.user,
            &UpdateUserRequest {
                status: Some(UserStatus::Disabled),
                ..UpdateUserRequest::default()
            },
        )
        .expect("disable");
    assert_eq!(
        rig.notified(1).await[0].1["sid"],
        sid.as_str(),
        "the second revocation of one session sends nothing"
    );
}

#[tokio::test]
async fn native_app_redirect_addresses_are_accepted() {
    let rig = rig().await;
    let client = rig.client_with(RegisterClientRequest {
        client_name: "native".to_string(),
        ..RegisterClientRequest::default()
    });
    rig.h
        .identity()
        .update_client(
            &rig.realm,
            client.client_id(),
            &UpdateClientRequest {
                redirect_uris: Some(vec![
                    "http://127.0.0.1/cb".to_string(),
                    "http://[::1]:8080/cb".to_string(),
                    "http://localhost/cb".to_string(),
                    "com.example.app:/oauth2redirect".to_string(),
                ]),
                ..UpdateClientRequest::default()
            },
        )
        .expect("native redirect addresses");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    for (address, accepted) in [
        ("http://127.0.0.1:51004/cb", true),
        ("http://[::1]:51004/cb", true),
        ("com.example.app:/oauth2redirect", true),
        ("http://localhost:51004/cb", false),
        ("http://127.0.0.1:51004/other", false),
        ("http://127.0.0.1.evil.example/cb", false),
        ("http://127.0.0.1:1@evil.example/cb", false),
    ] {
        let uri = rig.authorize_uri(&client, &[]).replace(
            &query(&[("redirect_uri", CALLBACK)]),
            &query(&[("redirect_uri", address)]),
        );
        let resp = browser.get(&uri).await;
        let callback = location(&resp).filter(|to| to.starts_with(&format!("{address}?code=")));
        assert_eq!(callback.is_some(), accepted, "{address}: {}", resp.status());
        if let Some(callback) = callback {
            rig.redeem_at(&client, &callback, address).await;
        }
    }
}

#[tokio::test]
async fn a_redirect_address_with_letters_outside_ascii_gets_its_code() {
    let rig = rig().await;
    let client = rig.client("letters");
    let address = "https://app.example.com/caf\u{e9}";
    rig.h
        .identity()
        .update_client(
            &rig.realm,
            client.client_id(),
            &UpdateClientRequest {
                redirect_uris: Some(vec![address.to_string()]),
                ..UpdateClientRequest::default()
            },
        )
        .expect("redirect address");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let uri = rig.authorize_uri(&client, &[]).replace(
        &query(&[("redirect_uri", CALLBACK)]),
        &query(&[("redirect_uri", address)]),
    );
    let resp = browser.get(&uri).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(resp.headers()[header::LOCATION]
        .as_bytes()
        .starts_with(format!("{address}?code=").as_bytes()));
}

#[tokio::test]
async fn a_request_with_pkce_does_not_need_state() {
    let rig = rig().await;
    let client = rig.client("app");
    let (signing, key) = rig.signing_client();
    let without_state = |uri: String| uri.replace("&state=s", "");
    let signed = rig.signed_request_with(&signing, &key, &[("state", Value::Null)]);
    for uri in [
        without_state(rig.authorize_uri(&client, &[])),
        rig.push(&client, &[("state", "")]).await,
        signed,
    ] {
        let mut browser = Browser::new(rig.ui.clone());
        rig.sign_in(&mut browser);
        let callback = location(&browser.get(&uri).await).expect("a redirect");
        assert_eq!(query_param(&callback, "state"), None, "{callback}");
        assert!(query_param(&callback, "code").is_some(), "{callback}");
    }
}

#[tokio::test]
async fn a_client_that_must_name_a_scope_is_told_so() {
    let rig = rig().await;
    let client = rig.client("app");
    rig.h
        .identity()
        .update_client(
            &rig.realm,
            client.client_id(),
            &UpdateClientRequest {
                trust_level: Some(ClientTrustLevel::ThirdParty),
                ..UpdateClientRequest::default()
            },
        )
        .expect("third-party client");
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let uri = rig
        .authorize_uri(&client, &[])
        .replace(&query(&[("scope", "openid profile email")]), "scope=");
    let to = location(&browser.get(&uri).await).expect("a redirect");
    assert_eq!(query_param(&to, "error").as_deref(), Some("invalid_scope"));
    assert_eq!(
        query_param(&to, "error_description").as_deref(),
        Some("the scope parameter is required")
    );
}

const DOCUMENT: &str = "https://editor.example.com/oauth/client.json";

fn with_metadata_documents() -> RealmConfig {
    RealmConfig {
        client_id_metadata_documents: true,
        ..realm_config()
    }
}

fn metadata_document(callback: &str) -> String {
    json!({
        "client_id": DOCUMENT,
        "client_name": "Editor",
        "redirect_uris": [callback],
        "token_endpoint_auth_method": "none",
    })
    .to_string()
}

fn editor_params<'a>(challenge: &'a str, callback: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("client_id", DOCUMENT),
        ("redirect_uri", callback),
        ("response_type", "code"),
        ("scope", "openid profile"),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ]
}

async fn page(resp: Response) -> String {
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("page");
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hidden(page: &str, name: &str) -> String {
    page.split(&format!("name=\"{name}\" value=\""))
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("a hidden field")
        .to_string()
}

async fn document_at(rig: &Rig, address: &str) -> Value {
    let path = &address[address.find("://").map_or(0, |i| i + 3)..];
    let request = Request::builder()
        .uri(&path[path.find('/').expect("a path")..])
        .body(Body::empty())
        .expect("request");
    let resp = rig.api.clone().oneshot(request).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "GET {address}");
    body_json(resp).await
}

#[tokio::test]
async fn a_client_signs_a_user_in_without_being_registered() {
    let rig = rig_with(with_metadata_documents()).await;
    rig.web
        .stub("GET", DOCUMENT, 200, metadata_document(CALLBACK));

    let resource = document_at(
        &rig,
        &format!(
            "https://h/.well-known/oauth-protected-resource/realms/{}",
            rig.realm_name
        ),
    )
    .await;
    let issuer = resource["authorization_servers"][0]
        .as_str()
        .expect("issuer");
    let (host, realm_path) = issuer.split_at(issuer.find("/realms/").expect("a realm issuer"));
    let server = document_at(
        &rig,
        &format!("{host}/.well-known/oauth-authorization-server{realm_path}"),
    )
    .await;
    assert_eq!(server["issuer"], issuer);
    assert_eq!(server["client_id_metadata_document_supported"], true);

    let mut browser = Browser::new(rig.ui.clone());
    let challenge = challenge();
    let uri = rig.scoped(&query(&editor_params(&challenge, CALLBACK)));
    let back = rig.sent_to_sign_in(&mut browser, &uri).await;
    assert!(rig.web.recorded().is_empty(), "read only for a user");
    rig.sign_in(&mut browser);
    let to = location(&browser.get(&back).await).expect("a redirect");
    assert_eq!(to, "/ui/oauth/consent");

    let consent = page(browser.get(&to).await).await;
    for shown in ["Editor", "editor.example.com", "app.example.com"] {
        assert!(consent.contains(shown), "{shown}: {consent}");
    }
    let form = [
        ("_csrf", hidden(&consent, "_csrf")),
        ("ticket", hidden(&consent, "ticket")),
        ("scope", "openid".to_string()),
        ("scope", "profile".to_string()),
        ("decision", "approve".to_string()),
    ]
    .map(|(name, value)| (name.to_string(), value));
    let callback =
        location(&browser.post_form("/ui/oauth/consent", &form).await).expect("a redirect");
    let code = query_param(&callback, "code").expect("code");
    assert_eq!(query_param(&callback, "iss").as_deref(), Some(issuer));

    let resp = rig
        .post(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", DOCUMENT),
                ("code", &code),
                ("redirect_uri", CALLBACK),
                ("code_verifier", VERIFIER),
            ],
        )
        .await;
    let status = resp.status();
    let tokens = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let id = claims(tokens["id_token"].as_str().expect("ID token"));
    assert_eq!(id["aud"], DOCUMENT, "{id}");
    assert_eq!(id["azp"], DOCUMENT, "{id}");
    let access = claims(tokens["access_token"].as_str().expect("access token"));
    assert_eq!(access["client_id"], DOCUMENT, "{access}");

    let refresh = tokens["refresh_token"].as_str().expect("refresh token");
    let resp = rig
        .post(
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", DOCUMENT),
                ("refresh_token", refresh),
            ],
        )
        .await;
    let status = resp.status();
    let renewed = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    let access = claims(renewed["access_token"].as_str().expect("access token"));
    assert_eq!(access["client_id"], DOCUMENT, "{access}");

    let hint = tokens["id_token"].as_str().expect("ID token");
    let resp = rig
        .post(
            "/end_session",
            &[("id_token_hint", hint), ("client_id", DOCUMENT)],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", page(resp).await);
}

#[tokio::test]
async fn a_metadata_document_is_read_again_after_an_hour() {
    let rig = rig_with(with_metadata_documents()).await;
    rig.web
        .stub("GET", DOCUMENT, 200, metadata_document(CALLBACK));
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let challenge = challenge();
    let uri = rig.scoped(&query(&editor_params(&challenge, CALLBACK)));
    let stranger = rig.scoped(&query(&editor_params(
        &challenge,
        "https://other.example.com/cb",
    )));
    for _ in 0..2 {
        assert!(browser.get(&uri).await.status().is_redirection());
        assert_eq!(
            browser.get(&stranger).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(rig.web.recorded().len(), 1);
    rig.clock.advance(3_600 * 1_000_000);
    rig.sign_in(&mut browser);
    for _ in 0..2 {
        assert!(browser.get(&uri).await.status().is_redirection());
        assert_eq!(rig.web.recorded().len(), 2);
    }
}

#[tokio::test]
async fn an_archived_metadata_client_stays_archived() {
    let rig = rig_with(with_metadata_documents()).await;
    rig.web
        .stub("GET", DOCUMENT, 200, metadata_document(CALLBACK));
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let challenge = challenge();
    let uri = rig.scoped(&query(&editor_params(&challenge, CALLBACK)));
    assert_eq!(
        location(&browser.get(&uri).await).as_deref(),
        Some("/ui/oauth/consent")
    );
    let client = hearth::identity::client_metadata::parse_client_id(DOCUMENT).expect("client");
    rig.h
        .identity()
        .update_client(
            &rig.realm,
            &client,
            &UpdateClientRequest {
                status: Some(hearth::identity::ApplicationStatus::Archived),
                ..UpdateClientRequest::default()
            },
        )
        .expect("archive");
    for _ in 0..2 {
        let to = location(&browser.get(&uri).await).unwrap_or_default();
        assert_ne!(to, "/ui/oauth/consent");
        assert_eq!(query_param(&to, "code"), None, "{to}");
        rig.clock.advance(3_600 * 1_000_000);
        rig.sign_in(&mut browser);
    }
}

#[tokio::test]
async fn a_realm_reads_no_metadata_document_unless_it_is_allowed() {
    let rig = rig().await;
    rig.web
        .stub("GET", DOCUMENT, 200, metadata_document(CALLBACK));
    let challenge = challenge();
    let uri = rig.scoped(&query(&editor_params(&challenge, CALLBACK)));
    let mut browser = Browser::new(rig.ui.clone());
    assert_eq!(browser.get(&uri).await.status(), StatusCode::BAD_REQUEST);
    rig.sign_in(&mut browser);
    assert_eq!(browser.get(&uri).await.status(), StatusCode::BAD_REQUEST);
    assert!(rig.web.recorded().is_empty());
}

#[tokio::test]
async fn one_user_cannot_make_hearth_read_many_documents() {
    let rig = rig_with(with_metadata_documents()).await;
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let challenge = challenge();
    for n in 0..15 {
        let mut params = editor_params(&challenge, CALLBACK);
        let address = format!("https://n{n}.example.com/c");
        params[0].1 = &address;
        let uri = rig.scoped(&query(&params));
        assert_eq!(browser.get(&uri).await.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(rig.web.recorded().len(), 10);
}

fn editor_at(name: &str, callback: &str) -> String {
    metadata_document(callback).replace("Editor", name)
}

fn editor_uuid() -> String {
    hearth::identity::client_metadata::parse_client_id(DOCUMENT)
        .expect("client")
        .as_uuid()
        .to_string()
}

impl Rig {
    fn editor_uri(&self, client_id: &str, callback: &str) -> String {
        let challenge = challenge();
        let mut params = editor_params(&challenge, callback);
        params[0].1 = client_id;
        self.scoped(&query(&params))
    }

    async fn editor_pushed(&self) -> Result<String, StatusCode> {
        let challenge = challenge();
        let resp = self
            .post("/as/par", &editor_params(&challenge, CALLBACK))
            .await;
        if resp.status() != StatusCode::CREATED {
            return Err(resp.status());
        }
        let pushed = body_json(resp).await;
        let request_uri = pushed["request_uri"].as_str().expect("request_uri");
        Ok(self.scoped(&query(&[
            ("client_id", DOCUMENT),
            ("request_uri", request_uri),
        ])))
    }
}

async fn rig_with_a_known_editor() -> (Rig, Browser) {
    let rig = rig_with(with_metadata_documents()).await;
    rig.web
        .stub("GET", DOCUMENT, 200, metadata_document(CALLBACK));
    let mut browser = Browser::new(rig.ui.clone());
    rig.sign_in(&mut browser);
    let to = location(&browser.get(&rig.editor_uri(DOCUMENT, CALLBACK)).await);
    assert_eq!(to.as_deref(), Some("/ui/oauth/consent"));
    (rig, browser)
}

async fn approval(browser: &mut Browser) -> [(String, String); 5] {
    let consent = page(browser.get("/ui/oauth/consent").await).await;
    [
        ("_csrf", hidden(&consent, "_csrf")),
        ("ticket", hidden(&consent, "ticket")),
        ("scope", "openid".to_string()),
        ("scope", "profile".to_string()),
        ("decision", "approve".to_string()),
    ]
    .map(|(name, value)| (name.to_string(), value))
}

#[tokio::test]
async fn an_open_consent_page_is_refused_after_the_setting_is_off() {
    let (rig, mut browser) = rig_with_a_known_editor().await;
    let form = approval(&mut browser).await;
    rig.turn_documents_off();
    let answer = browser.post_form("/ui/oauth/consent", &form).await;
    assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn turning_the_setting_off_stops_a_known_document_client_every_way() {
    let (rig, mut browser) = rig_with_a_known_editor().await;
    let pushed = rig.editor_pushed().await.expect("pushed");
    rig.turn_documents_off();
    for uri in [
        rig.editor_uri(DOCUMENT, CALLBACK),
        rig.editor_uri(&editor_uuid(), CALLBACK),
        pushed,
    ] {
        assert_eq!(
            browser.get(&uri).await.status(),
            StatusCode::BAD_REQUEST,
            "{uri}"
        );
    }
    let signed_out = Browser::new(rig.ui.clone())
        .get(&rig.editor_uri(&editor_uuid(), CALLBACK))
        .await;
    assert_eq!(signed_out.status(), StatusCode::BAD_REQUEST);
    assert_eq!(rig.editor_pushed().await, Err(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn a_redirect_address_the_document_dropped_is_refused_every_way() {
    let (rig, mut browser) = rig_with_a_known_editor().await;
    rig.web.stub(
        "GET",
        DOCUMENT,
        200,
        metadata_document("https://new.example.com/cb"),
    );
    rig.clock.advance(3_600 * 1_000_000);
    rig.sign_in(&mut browser);
    let pushed = rig.editor_pushed().await.expect("pushed");
    for uri in [
        pushed,
        rig.editor_uri(&editor_uuid(), CALLBACK),
        rig.editor_uri(DOCUMENT, CALLBACK),
    ] {
        assert_eq!(
            browser.get(&uri).await.status(),
            StatusCode::BAD_REQUEST,
            "{uri}"
        );
    }
}

#[tokio::test]
async fn a_name_is_limited_each_time_the_document_is_read() {
    let (rig, mut browser) = rig_with_a_known_editor().await;
    rig.web
        .stub("GET", DOCUMENT, 200, editor_at(&"n".repeat(257), CALLBACK));
    rig.clock.advance(3_600 * 1_000_000);
    rig.sign_in(&mut browser);
    let resp = browser.get(&rig.editor_uri(DOCUMENT, CALLBACK)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_document_client_asks_for_consent_at_every_sign_in() {
    let (rig, mut browser) = rig_with_a_known_editor().await;
    let form = approval(&mut browser).await;
    let callback =
        location(&browser.post_form("/ui/oauth/consent", &form).await).expect("a redirect");
    assert!(query_param(&callback, "code").is_some(), "{callback}");

    let uri = rig.editor_uri(DOCUMENT, CALLBACK);
    let again = location(&browser.get(&uri).await);
    assert_eq!(again.as_deref(), Some("/ui/oauth/consent"));
    let silent = location(&browser.get(&format!("{uri}&prompt=none")).await).expect("a redirect");
    assert_eq!(
        query_param(&silent, "error").as_deref(),
        Some("consent_required")
    );
}

#[tokio::test]
async fn a_scope_that_the_client_did_not_declare_is_an_invalid_scope() {
    const SECRET: &str = "undeclared-scope-secret-0123456789";
    let rig = rig().await;
    rig.h
        .declare_scopes(&rig.realm, &["read:docs", "write:docs"]);
    let client = rig
        .h
        .identity()
        .register_client(
            &rig.realm,
            &RegisterClientRequest {
                client_name: "declares".to_string(),
                client_secret: Some(SECRET.to_string()),
                grant_types: vec!["client_credentials".to_string(), DEVICE_GRANT.to_string()],
                declared_scopes: vec!["read:docs".to_string()],
                trust_level: ClientTrustLevel::FirstParty,
                require_consent: false,
                ..RegisterClientRequest::default()
            },
        )
        .expect("client")
        .client_id()
        .as_uuid()
        .to_string();
    for path in ["/token", "/device_authorization"] {
        let ask = |scope: &'static str| {
            let params = [
                ("grant_type", "client_credentials"),
                ("client_id", client.as_str()),
                ("client_secret", SECRET),
                ("scope", scope),
            ];
            let form = params[usize::from(path != "/token")..].to_vec();
            let rig = &rig;
            async move {
                let resp = rig.post(path, &form).await;
                (resp.status(), body_json(resp).await)
            }
        };
        let (status, body) = ask("read:docs").await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let (status, body) = ask("write:docs").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"], "invalid_scope", "{path}: {body}");
    }
}
