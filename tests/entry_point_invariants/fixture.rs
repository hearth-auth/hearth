use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use axum::response::Response;
use hearth::audit::{Actor, AuditContext};
use hearth::core::{ClientId, OrganizationId, RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::federation::{FederationHttpTransport, StubFederationTransport};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::pre_token_webhook::{
    PreTokenWebhookError, PreTokenWebhookResponse, PreTokenWebhookTransport,
};
use hearth::identity::{
    ApplicationStatus, CleartextPassword, ClientTrustLevel, CreateOrganizationRequest,
    CreateRealmRequest, CreateUserRequest, OAuthClient, OrganizationRole, OrganizationStatus,
    PreTokenWebhookConfig, PreTokenWebhookErrorPolicy, RealmConfig, RegisterClientRequest,
    SessionContext, SigningKey, UpdateClientRequest, UpdateOrganizationRequest, UpdateRealmRequest,
    UpdateUserRequest, User, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

use super::browser::Browser;
use super::common;
use hearth::core::{Clock, SystemClock};

pub const PASSWORD: &str = "invariant-registry-password-1";
pub const CALLBACK: &str = "https://app.example.com/cb";
pub const CLIENT_SECRET: &str = "invariant-client-secret-value-1";
pub const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
pub const RP_ID: &str = "example.com";
pub const ORIGIN: &str = "http://example.com";
pub const ORG_SLUG: &str = "acme";

pub const COOKIE_SECRET: [u8; 32] = [77u8; 32];
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    RealmSuspended,
    OrgSuspended,
    UserDisabled,
    UserLocked,
    ClientArchived,
    MfaRequired,
    WebhookDenies,
}

#[derive(Default)]
pub struct SwitchHook {
    fail: AtomicBool,
}

impl PreTokenWebhookTransport for SwitchHook {
    fn fire(
        &self,
        _url: &str,
        _timeout_ms: u64,
        _body: &[u8],
        _hmac_sig: Option<&str>,
    ) -> Result<PreTokenWebhookResponse, PreTokenWebhookError> {
        if self.fail.load(Ordering::SeqCst) {
            Err(PreTokenWebhookError::TransportError {
                reason: "the test webhook denies".to_string(),
            })
        } else {
            Ok(PreTokenWebhookResponse {
                extra_claims: hearth::core::CustomClaims::new(),
            })
        }
    }
}

#[derive(Default)]
pub struct Outbox {
    mail: Mutex<Vec<String>>,
}

impl Outbox {
    pub fn last(&self) -> String {
        self.mail
            .lock()
            .expect("outbox lock")
            .last()
            .cloned()
            .expect("a mail was sent")
    }
}

struct CapturingMail(Arc<Outbox>);

impl EmailSender for CapturingMail {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0
            .mail
            .lock()
            .expect("outbox lock")
            .push(format!("{}\n{}", message.text_body, message.html_body));
        Ok(())
    }
}

pub struct Fx {
    pub h: common::TestHarness,
    pub realm: RealmId,
    pub realm_name: String,
    pub user: User,
    pub app: OAuthClient,
    pub consent: OAuthClient,
    pub jwt_client: ClientId,
    pub jwt_key: SigningKey,
    pub org: OrganizationId,
    pub secret: CookieSecret,
    pub web: axum::Router,
    pub rest: axum::Router,
    pub outbox: Arc<Outbox>,
    pub hook: Arc<SwitchHook>,
    pub upstream: Arc<StubFederationTransport>,
}

#[allow(clippy::too_many_lines)]
pub async fn fixture() -> Fx {
    let hook = Arc::new(SwitchHook::default());
    let h = common::TestHarness::in_process_with_pre_token_transport(
        Arc::clone(&hook) as Arc<dyn PreTokenWebhookTransport>
    )
    .await
    .expect("harness");
    let realm_name = format!("inv-{}", uuid::Uuid::new_v4().simple());
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: Some(RealmConfig {
                mfa_required: Some(false).into(),
                max_failed_logins: Some(3),
                pre_token_webhook: Some(PreTokenWebhookConfig {
                    url: "https://hooks.example.com/pre-token".to_string(),
                    timeout_ms: 1000,
                    on_error: PreTokenWebhookErrorPolicy::FailClosed,
                    hmac_secret: Some("invariant-webhook-secret".to_string()),
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    h.declare_scopes(&realm, &["read"]);
    let user = create_user(
        &h,
        &realm,
        &format!("u-{}@inv.test", uuid::Uuid::new_v4().simple()),
    );

    let app = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Invariant App".to_string(),
                redirect_uris: vec![CALLBACK.to_string()],
                client_secret: Some(CLIENT_SECRET.to_string()),
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                    "client_credentials".to_string(),
                    DEVICE_GRANT.to_string(),
                    TOKEN_EXCHANGE_GRANT.to_string(),
                ],
                require_consent: false,
                trust_level: ClientTrustLevel::FirstParty,
                declared_scopes: vec!["openid".to_string(), "profile".to_string()],
                ..Default::default()
            },
        )
        .expect("register the app client");
    let consent = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Invariant Third Party".to_string(),
                redirect_uris: vec![CALLBACK.to_string()],
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                trust_level: ClientTrustLevel::ThirdParty,
                declared_scopes: vec!["openid".to_string(), "profile".to_string()],
                ..Default::default()
            },
        )
        .expect("register the consent client");
    let jwt_key = SigningKey::generate().expect("assertion key");
    let jwt_client = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Invariant Assertion Client".to_string(),
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register the assertion client")
        .client_id()
        .clone();
    {
        use base64::Engine as _;
        h.identity()
            .update_client(
                &realm,
                &jwt_client,
                &UpdateClientRequest {
                    assertion_public_key: Some(Some(
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(jwt_key.public_key_bytes()),
                    )),
                    ..Default::default()
                },
            )
            .expect("set the assertion key");
    }

    let org = h
        .identity()
        .create_organization(
            &realm,
            &CreateOrganizationRequest {
                name: ORG_SLUG.to_string(),
                slug: ORG_SLUG.to_string(),
                description: None,
                config: None,
                attributes: BTreeMap::new(),
            },
        )
        .expect("create organization")
        .id()
        .clone();
    h.identity()
        .add_member(&realm, &org, user.id(), OrganizationRole::Member)
        .expect("add member");

    let outbox = Arc::new(Outbox::default());
    let email = Arc::new(
        EmailService::new(
            Arc::new(CapturingMail(Arc::clone(&outbox))),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    );
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();
    let onboarding = Arc::new(OnboardingService::new(
        h.identity_arc(),
        h.rbac_arc(),
        Arc::clone(&email),
        data_dir,
    ));
    let secret = CookieSecret::from_bytes(COOKIE_SECRET);
    let upstream = Arc::new(StubFederationTransport::new());
    let web = web::router(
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
        .with_federation_http(Arc::clone(&upstream) as Arc<dyn FederationHttpTransport>),
    );
    let rest = hearth::protocol::http::router(Arc::new(
        hearth::protocol::http::AppState::new_dev(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            h.clock_arc(),
        )
        .with_agent_identity(true)
        .with_agent_approval(true)
        .with_agent_advanced(true),
    ));
    Fx {
        h,
        realm,
        realm_name,
        user,
        app,
        consent,
        jwt_client,
        jwt_key,
        org,
        secret,
        web,
        rest,
        outbox,
        hook,
        upstream,
    }
}

pub fn create_user(h: &common::TestHarness, realm: &RealmId, email: &str) -> User {
    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Invariant User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    h.identity()
        .set_password(
            realm,
            user.id(),
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("set password");
    h.identity()
        .update_user(
            realm,
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate user");
    h.identity()
        .get_user(realm, user.id())
        .expect("get user")
        .expect("user exists")
}

pub fn system_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

impl Fx {
    pub fn operator(&self) -> User {
        let sys = system_realm();
        self.h
            .rbac()
            .seed_realm(&sys)
            .expect("seed the system realm");
        self.h
            .identity()
            .apply_system_realm_mfa_required(true)
            .expect("the system realm requires MFA");
        let id = self.h.identity();
        let user = id
            .create_admin_user(&CreateUserRequest {
                email: format!("ops-{}@inv.test", uuid::Uuid::new_v4().simple()),
                display_name: "Invariant Operator".to_string(),
                ..Default::default()
            })
            .expect("create operator");
        id.set_password(
            &sys,
            user.id(),
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("operator password");
        id.update_user(
            &sys,
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate operator");
        let role = self
            .h
            .rbac()
            .get_role_by_name(&sys, "realm.admin")
            .expect("role lookup")
            .expect("the system realm has realm.admin");
        self.h
            .rbac()
            .assign_role(
                &sys,
                &AssignRoleRequest {
                    subject: Subject::User(user.id().clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("grant realm.admin");
        id.get_user(&sys, user.id())
            .expect("get operator")
            .expect("operator exists")
    }

    pub fn uid(&self) -> &UserId {
        self.user.id()
    }

    pub fn app_id(&self) -> &ClientId {
        self.app.client_id()
    }

    pub fn edit_realm(&self, edit: impl FnOnce(&mut RealmConfig)) {
        let mut config = self
            .h
            .identity()
            .get_realm(&self.realm)
            .expect("get realm")
            .expect("realm exists")
            .config()
            .clone();
        edit(&mut config);
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    config: Some(config),
                    ..Default::default()
                },
            )
            .expect("update realm config");
    }

    pub fn violate(&self, v: Option<Violation>, client: Option<&ClientId>, user: &UserId) {
        self.violate_in(&self.realm, v, client, user);
    }

    pub fn violate_in(
        &self,
        realm: &RealmId,
        v: Option<Violation>,
        client: Option<&ClientId>,
        user: &UserId,
    ) {
        let Some(v) = v else { return };
        let id = self.h.identity();
        match v {
            Violation::RealmSuspended => {
                id.set_realm_suspended(
                    realm,
                    true,
                    &AuditContext {
                        actor: Actor::System,
                        metadata: None,
                    },
                )
                .expect("suspend realm");
            }
            Violation::OrgSuspended => {
                id.update_organization(
                    realm,
                    &self.org,
                    &UpdateOrganizationRequest {
                        status: Some(OrganizationStatus::Suspended),
                        ..Default::default()
                    },
                )
                .expect("suspend organization");
            }
            Violation::UserDisabled => {
                id.update_user(
                    realm,
                    user,
                    &UpdateUserRequest {
                        status: Some(UserStatus::Disabled),
                        ..Default::default()
                    },
                )
                .expect("disable user");
            }
            Violation::UserLocked => {
                let wrong = CleartextPassword::from_string("not-the-password-0".to_string());
                for _ in 0..20 {
                    if id.login_lockout_remaining(realm, user).is_some() {
                        break;
                    }
                    let _ = id.verify_password(realm, user, &wrong);
                }
                assert!(
                    id.login_lockout_remaining(realm, user).is_some(),
                    "failed attempts must lock the login"
                );
            }
            Violation::ClientArchived => {
                id.update_client(
                    realm,
                    client.expect("a client-status violation needs the entry point's client"),
                    &UpdateClientRequest {
                        status: Some(ApplicationStatus::Archived),
                        ..Default::default()
                    },
                )
                .expect("archive client");
            }
            Violation::MfaRequired => self.edit_realm(|c| c.mfa_required = Some(true).into()),
            Violation::WebhookDenies => self.hook.fail.store(true, Ordering::SeqCst),
        }
    }

    pub fn signed_in(&self, user: &UserId, host: Option<&str>) -> Browser {
        self.signed_in_with(&self.realm, user, &SessionContext::default(), host)
    }

    pub fn signed_in_with(
        &self,
        realm: &RealmId,
        user: &UserId,
        context: &SessionContext,
        host: Option<&str>,
    ) -> Browser {
        let session = self
            .h
            .identity()
            .create_session(realm, user, context)
            .expect("create session");
        let cookies = web::auth::issue_auth_cookies(&self.secret, realm, session.id(), false);
        let mut browser = self.browser(host);
        browser.accept_set_cookie(&cookies.session_cookie, "/ui/login");
        browser.accept_set_cookie(&cookies.csrf_cookie, "/ui/login");
        browser
    }

    pub fn browser(&self, host: Option<&str>) -> Browser {
        let mut browser = Browser::new(self.web.clone());
        if let Some(host) = host {
            browser.set_header("host", host);
        }
        browser
    }

    pub async fn send(
        app: &axum::Router,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Body,
    ) -> Response {
        let mut req = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        app.clone()
            .oneshot(req.body(body).expect("build request"))
            .await
            .expect("oneshot")
    }

    pub async fn rest_json(
        &self,
        uri: &str,
        bearer: Option<&str>,
        body: &serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let realm = self.realm.as_uuid().to_string();
        let auth = bearer.map(|t| format!("Bearer {t}"));
        let mut headers = vec![
            ("X-Realm-ID", realm.as_str()),
            (header::CONTENT_TYPE.as_str(), "application/json"),
        ];
        if let Some(a) = auth.as_deref() {
            headers.push(("authorization", a));
        }
        let resp = Self::send(
            &self.rest,
            "POST",
            uri,
            &headers,
            Body::from(body.to_string()),
        )
        .await;
        let status = resp.status().as_u16();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }
}

pub fn sets_session(resp: &Response) -> bool {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|c| c.starts_with("hearth_ui_session=") && !c.contains("Max-Age=0"))
}

pub fn totp(secret_base32: &str, unix_secs: u64) -> String {
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("decode base32");
    let step = unix_secs / 30;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret_bytes);
    let tag = ring::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    format!("{:06}", binary % 1_000_000)
}

pub fn now_secs() -> u64 {
    u64::try_from(SystemClock.now().as_secs()).unwrap_or_default()
}

pub fn six_digit_code(text: &str) -> String {
    let bytes = text.as_bytes();
    (0..bytes.len().saturating_sub(5))
        .find(|&i| {
            bytes[i..i + 6].iter().all(u8::is_ascii_digit)
                && (i == 0 || !bytes[i - 1].is_ascii_digit())
                && bytes.get(i + 6).is_none_or(|b| !b.is_ascii_digit())
        })
        .map(|i| text[i..i + 6].to_string())
        .expect("a six-digit code in the mail")
}
