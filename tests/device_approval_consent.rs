use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{ClientId, RealmId, UserId};
use hearth::core::{Clock, SystemClock};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    ClientTrustLevel, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    DeviceAuthorizationRequest, EmbeddedIdentityEngine, IdentityConfig, IdentityError, MfaProof,
    RegisterClientRequest, SessionContext,
};
use hearth::protocol::web::auth::{issue_auth_cookies, CookieSecret, CSRF_COOKIE};
use hearth::protocol::web::{self, WebState};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig};
use tower::ServiceExt;

const CSRF: &str = "device-consent-csrf-token";
const CLIENT_NAME: &str = "Living Room TV";
const LOGO: &str = "https://tv.example.com/logo.png";

struct Rig {
    state: WebState,
    realm: RealmId,
    user: UserId,
    cookies: String,
}

fn rig() -> Rig {
    rig_with_proof(MfaProof::None)
}

fn rig_with_proof(mfa_proof: MfaProof) -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
    );
    let clock = Arc::new(hearth::core::SystemClock) as Arc<dyn hearth::core::Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn hearth::storage::StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::audit::AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as Arc<dyn hearth::storage::StorageEngine>,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit),
        )
        .expect("identity"),
    ) as Arc<dyn hearth::identity::IdentityEngine>;
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn hearth::storage::StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::rbac::RbacEngine>;

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "default".to_string(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let user = identity
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "device-consent@hearth.test".into(),
                display_name: "Device".into(),
                ..Default::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    let session = identity
        .create_session(
            &realm,
            &user,
            &SessionContext {
                mfa_proof,
                ..SessionContext::default()
            },
        )
        .expect("session");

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
    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        email,
        data_dir,
    ));
    let secret = CookieSecret::random();
    let cookies = issue_auth_cookies(&secret, &realm, session.id(), false);
    let session_pair = cookies.session_cookie.split(';').next().unwrap_or("");
    let cookies = format!("{session_pair}; {CSRF_COOKIE}={CSRF}");
    let state = WebState::new(
        identity,
        authz,
        audit,
        onboarding,
        secret,
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(false);
    Rig {
        state,
        realm,
        user,
        cookies,
    }
}

impl Rig {
    async fn start(&self) -> (ClientId, String, String) {
        self.start_for(None).await
    }

    async fn start_for(&self, mfa_required: Option<bool>) -> (ClientId, String, String) {
        let client = self
            .state
            .identity
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: CLIENT_NAME.into(),
                    redirect_uris: vec![],
                    grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".into()],
                    require_consent: true,
                    trust_level: ClientTrustLevel::ThirdParty,
                    declared_scopes: vec!["openid".into(), "profile".into()],
                    client_logo_url: Some(LOGO.into()),
                    mfa_required,
                    ..Default::default()
                },
            )
            .await
            .expect("register device client");
        let started = self
            .state
            .identity
            .device_authorize(
                &self.realm,
                &DeviceAuthorizationRequest {
                    client_id: client.client_id().clone(),
                    scope: Some("openid profile".into()),
                    resource: None,
                },
            )
            .await
            .expect("device authorize");
        (
            client.client_id().clone(),
            started.device_code,
            started.user_code,
        )
    }

    async fn post(&self, form: &str) -> (StatusCode, Option<String>, String) {
        let resp = web::router(self.state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ui/device")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, &self.cookies)
                    .body(Body::from(format!("{form}&csrf_token={CSRF}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let location = resp
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_string());
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, location, String::from_utf8_lossy(&body).to_string())
    }

    async fn open(&self, uri: &str) -> (StatusCode, String) {
        let resp = web::router(self.state.clone())
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, &self.cookies)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&body).to_string())
    }

    async fn location_of(&self, uri: &str) -> Option<String> {
        let resp = web::router(self.state.clone())
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, &self.cookies)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let to = resp.headers().get(header::LOCATION)?;
        Some(to.to_str().unwrap().to_string())
    }

    async fn poll(&self, client: &ClientId, device_code: &str) -> Result<(), IdentityError> {
        self.state
            .identity
            .poll_device_token(&self.realm, device_code, client, None, None)
            .await
            .map(|_| ())
    }
}

#[tokio::test]
async fn entering_a_device_code_shows_the_client_and_scopes_and_approves_nothing() {
    let rig = rig();
    let (client, device_code, user_code) = rig.start().await;

    let (status, _, html) = rig.post(&format!("user_code={user_code}")).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "entering a code must render a confirmation page, not approve at once"
    );
    for (what, needle) in [
        ("client name", CLIENT_NAME),
        ("client logo", LOGO),
        ("openid scope", "openid"),
        ("profile scope", "profile"),
        ("user code carried to the decision", user_code.as_str()),
    ] {
        assert!(
            html.contains(needle),
            "the confirmation page must show the {what} (`{needle}`)"
        );
    }
    assert!(
        matches!(
            rig.poll(&client, &device_code).await,
            Err(IdentityError::AuthorizationPending)
        ),
        "the device must not be approved before the user confirms"
    );
}

#[tokio::test]
async fn approving_a_device_records_consent_for_a_client_that_requires_it() {
    let rig = rig();
    let (client, device_code, user_code) = rig.start().await;

    let (status, location, _) = rig
        .post(&format!("user_code={user_code}&decision=approve"))
        .await;
    assert!(status.is_redirection(), "approve redirects; got {status}");
    assert_eq!(location.as_deref(), Some("/ui/device?flash=approved"));
    rig.poll(&client, &device_code)
        .await
        .expect("the approved device collects its tokens");

    let consent = rig
        .state
        .identity
        .get_consent(
            &rig.realm,
            &hearth::identity::ConsentKey {
                user_id: rig.user.clone(),
                client_id: client.clone(),
                org_id: None,
                resource: None,
            },
        )
        .await
        .expect("consent lookup")
        .expect("approving a consent-requiring client must record the user's consent");
    assert!(
        ["openid", "profile"]
            .iter()
            .all(|s| consent.granted_scopes.iter().any(|g| g == s)),
        "the consent must cover the scopes the device requested; got {:?}",
        consent.granted_scopes
    );
}

#[tokio::test]
async fn denying_a_device_approves_nothing() {
    let rig = rig();
    let (client, device_code, user_code) = rig.start().await;

    let (status, _, _) = rig
        .post(&format!("user_code={user_code}&decision=deny"))
        .await;
    assert!(status.is_redirection(), "deny redirects; got {status}");
    assert!(
        rig.poll(&client, &device_code).await.is_err(),
        "a denied device must not receive tokens"
    );
    assert!(
        rig.state
            .identity
            .get_consent(
                &rig.realm,
                &hearth::identity::ConsentKey {
                    user_id: rig.user.clone(),
                    client_id: client.clone(),
                    org_id: None,
                    resource: None
                }
            )
            .await
            .expect("consent lookup")
            .is_none(),
        "deny records no consent"
    );
}

fn compute_totp_code(secret_base32: &str, unix_secs: u64) -> String {
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("decode base32");
    let key = aws_lc_rs::hmac::Key::new(
        aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        &secret_bytes,
    );
    let tag = aws_lc_rs::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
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

async fn enrol_totp_after_sign_in(rig: &Rig) {
    let enrollment = rig
        .state
        .identity
        .enroll_totp(&rig.realm, &rig.user)
        .await
        .expect("enroll_totp");
    let now = u64::try_from(SystemClock.now().as_secs()).unwrap_or_default();
    rig.state
        .identity
        .verify_totp_enrollment(
            &rig.realm,
            &rig.user,
            &compute_totp_code(&enrollment.secret_base32, now),
        )
        .await
        .expect("verify_totp_enrollment");
}

#[tokio::test]
async fn an_mfa_required_device_client_is_not_approved_from_an_unproved_session() {
    let rig = rig_with_proof(MfaProof::None);
    enrol_totp_after_sign_in(&rig).await;
    let (client, device_code, user_code) = rig.start_for(Some(true)).await;

    let (status, location, _) = rig
        .post(&format!("user_code={user_code}&decision=approve"))
        .await;
    assert!(status.is_redirection(), "refusal redirects; got {status}");
    assert_eq!(
        location,
        Some(format!("/ui/device?user_code={user_code}")),
        "an unproved session must not approve an MFA-required client, and the code stays"
    );
    assert!(
        rig.poll(&client, &device_code).await.is_err(),
        "the device must not receive tokens"
    );
}

#[tokio::test]
async fn an_mfa_required_device_client_is_approved_from_a_proved_session() {
    let rig = rig_with_proof(MfaProof::Proved);
    enrol_totp_after_sign_in(&rig).await;
    let (client, device_code, user_code) = rig.start_for(Some(true)).await;

    let (_, location, _) = rig
        .post(&format!("user_code={user_code}&decision=approve"))
        .await;
    assert_eq!(location.as_deref(), Some("/ui/device?flash=approved"));
    rig.poll(&client, &device_code)
        .await
        .expect("a proved session approves the MFA-required client");
}

impl Rig {
    async fn approved_device_session_proof(
        &self,
        client: &ClientId,
        device_code: &str,
        user_code: &str,
    ) -> MfaProof {
        let (_, location, _) = self
            .post(&format!("user_code={user_code}&decision=approve"))
            .await;
        assert_eq!(location.as_deref(), Some("/ui/device?flash=approved"));
        let tokens = self
            .state
            .identity
            .poll_device_token(&self.realm, device_code, client, None, None)
            .await
            .expect("the device collects its tokens");
        let claims = self
            .state
            .identity
            .validate_token(&self.realm, tokens.access_token())
            .expect("valid token");
        let sid = claims.sid.strip_prefix("session_").unwrap_or(&claims.sid);
        self.state
            .identity
            .get_session(
                &self.realm,
                &hearth::core::SessionId::new(sid.parse().expect("session uuid")),
            )
            .expect("lookup")
            .expect("token session")
            .mfa_proof()
    }
}

#[tokio::test]
async fn a_device_token_session_records_the_approving_sessions_proof() {
    let rig = rig_with_proof(MfaProof::Proved);
    let (client, device_code, user_code) = rig.start().await;
    assert_eq!(
        rig.approved_device_session_proof(&client, &device_code, &user_code)
            .await,
        MfaProof::Proved
    );
}

#[tokio::test]
async fn a_device_approved_from_an_unproved_session_gets_an_unproved_session() {
    let rig = rig();
    let (client, device_code, user_code) = rig.start().await;
    assert_eq!(
        rig.approved_device_session_proof(&client, &device_code, &user_code)
            .await,
        MfaProof::None,
        "the device proved nothing the approving session did not"
    );
}

#[tokio::test]
async fn approving_wrong_codes_counts_like_any_other_wrong_code() {
    use hearth::abuse::device_approval::{DeviceApprovalConfig, DeviceApprovalGuard};
    use hearth::abuse::shaper::ShaperConfig;
    let mut rig = rig();
    rig.state = rig
        .state
        .with_device_approval_guard(Arc::new(DeviceApprovalGuard::with_config(
            DeviceApprovalConfig {
                shaper: ShaperConfig {
                    ip_rps: None,
                    realm_rps: None,
                },
                ..DeviceApprovalConfig::default()
            },
        )));
    let mut answers = Vec::new();
    for n in 0..6 {
        let (status, _, _) = rig
            .post(&format!("user_code=WRNGCD{n}{n}&decision=approve"))
            .await;
        answers.push(status);
    }
    assert_eq!(
        answers.last(),
        Some(&StatusCode::TOO_MANY_REQUESTS),
        "{answers:?}"
    );
}

#[tokio::test]
async fn a_link_with_the_code_fills_the_form_and_approves_nothing() {
    let rig = rig();
    let (client, device_code, user_code) = rig.start().await;
    let grouped = format!("{}-{}", &user_code[..4], &user_code[4..]);
    for page in ["/ui/device", "/ui/realms/default/device"] {
        let (status, html) = rig.open(&format!("{page}?user_code={user_code}")).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(html.contains(&format!("value=\"{grouped}\"")), "{html}");
        assert!(!html.contains(CLIENT_NAME), "the person goes on: {html}");
    }
    assert!(
        matches!(
            rig.poll(&client, &device_code).await,
            Err(IdentityError::AuthorizationPending)
        ),
        "opening the link must not approve the device"
    );
}

#[tokio::test]
async fn a_code_in_a_link_is_shown_as_text() {
    let rig = rig();
    let (status, html) = rig
        .open("/ui/device?user_code=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("value=\"SCRI-PTAL\""), "{html}");
}

#[tokio::test]
async fn a_typed_code_may_have_other_case_spaces_and_dashes() {
    let rig = rig();
    let (client, device_code, user_code) = rig.start().await;
    let (head, tail) = user_code.split_at(4);
    for typed in [
        format!("{head}-{tail}"),
        format!("+{}+{}+", head.to_lowercase(), tail.to_lowercase()),
        format!("{head}%E2%80%93{tail}"),
    ] {
        let (status, _, html) = rig.post(&format!("user_code={typed}")).await;
        assert_eq!(status, StatusCode::OK, "{typed}");
        assert!(html.contains(CLIENT_NAME), "{typed}");
        assert!(html.contains(&format!("{head}-{tail}")), "{typed}: {html}");
    }
    let (_, location, _) = rig
        .post(&format!("user_code={head}-{tail}&decision=approve"))
        .await;
    assert_eq!(location.as_deref(), Some("/ui/device?flash=approved"));
    rig.poll(&client, &device_code)
        .await
        .expect("the approved device collects its tokens");
}

#[tokio::test]
async fn the_device_page_of_another_realm_keeps_the_code_through_the_sign_in() {
    let rig = rig();
    rig.state
        .identity
        .create_realm(&CreateRealmRequest {
            name: "other".to_string(),
            config: None,
        })
        .await
        .expect("realm");
    let to = rig
        .location_of("/ui/realms/other/device?user_code=ABCD-EFGH")
        .await
        .expect("to the sign-in page");
    let (page, query) = to.split_once('?').expect("a query");
    assert_eq!(page, "/ui/realms/other/login");
    let back = form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "return_to")
        .map(|(_, value)| value.into_owned());
    assert_eq!(
        back.as_deref(),
        Some("/ui/realms/other/device?user_code=ABCDEFGH")
    );
}
