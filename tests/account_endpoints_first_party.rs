use hearth::identity::ClientExtensionResults;
use hearth_test_support::common::{self, ListedExchange};

use hearth_test_support::webauthn_helper;

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{ClientId, RealmId, UserId};
use hearth::identity::claims_config::{ClaimMapping, ClaimProfile, ClaimSource};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::{
    CleartextPassword, ClientTrustLevel, CreateRealmRequest, CreateUserRequest, DcrPolicy,
    MfaProof, RealmConfig, RegisterClientRequest, RegistrationOptions, Rfc8693Request,
    SessionContext, TokenIssuanceContext, UpdateUserRequest, UserStatus,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

const PASSWORD: &str = "correct-horse-battery-staple";
const RP_ID: &str = "example.com";
const ORIGIN: &str = "http://example.com";

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    user: UserId,
    first_party: String,
    third_party_client: ClientId,
    third_party: String,
    mail: Arc<Mailbox>,
}

#[derive(Default)]
struct Mailbox(Mutex<Vec<String>>);

impl EmailSender for Mailbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0
            .lock()
            .expect("mailbox")
            .push(message.text_body.clone());
        Ok(())
    }
}

impl Mailbox {
    async fn wait_for(&self, needle: &str) {
        let arrived = async {
            while !self
                .0
                .lock()
                .expect("mailbox")
                .iter()
                .any(|m| m.contains(needle))
            {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), arrived)
            .await
            .unwrap_or_else(|_| panic!("no mail says {needle:?}"));
    }
}

async fn setup() -> Fixture {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("acct-fp-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                dcr_policy: Some(DcrPolicy::Authenticated),
                claim_profile: Some(ClaimProfile {
                    mappings: vec![ClaimMapping {
                        claim: "permissions".into(),
                        source: ClaimSource::EffectivePermissions,
                        include_in_access_token: true,
                        include_in_id_token: false,
                        include_in_userinfo: false,
                        first_party_only: false,
                        required_scopes: None,
                        allowed_clients: None,
                    }],
                    updated_at: None,
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("acct-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Account".into(),
                ..CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    h.identity()
        .set_password(
            &realm,
            &user,
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("password");
    h.identity()
        .update_user(
            &realm,
            &user,
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    h.rbac().seed_realm(&realm).expect("seed realm");
    let admin = h
        .rbac()
        .get_role_by_name(&realm, "realm.admin")
        .expect("role lookup")
        .expect("seeded realm.admin role");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: admin.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
    let third_party_client = register(&h, &realm, ClientTrustLevel::ThirdParty);

    let mut f = Fixture {
        h,
        realm,
        user,
        first_party: String::new(),
        third_party_client,
        third_party: String::new(),
        mail: Arc::default(),
    };
    f.first_party = f.token(None);
    f.third_party = f.token(Some(&f.third_party_client.clone()));
    f
}

fn register(h: &common::TestHarness, realm: &RealmId, trust_level: ClientTrustLevel) -> ClientId {
    h.identity()
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("app-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec!["https://app.example.com/cb".into()],
                grant_types: vec!["authorization_code".into()],
                require_consent: trust_level == ClientTrustLevel::ThirdParty,
                trust_level,
                declared_scopes: vec!["openid".into()],
                ..RegisterClientRequest::default()
            },
        )
        .expect("register client")
        .client_id()
        .clone()
}

impl Fixture {
    fn token(&self, client: Option<&ClientId>) -> String {
        self.token_after(client, MfaProof::None)
    }

    fn token_after(&self, client: Option<&ClientId>, mfa_proof: MfaProof) -> String {
        let context = SessionContext {
            mfa_proof,
            ..SessionContext::default()
        };
        let session = self
            .h
            .identity()
            .create_session(&self.realm, &self.user, &context)
            .expect("session");
        self.h
            .identity()
            .issue_tokens_with_context(
                &self.realm,
                &self.user,
                session.id(),
                &TokenIssuanceContext {
                    client_id: client.cloned(),
                    granted_scopes: std::iter::once("openid".to_string()).collect(),
                    ..TokenIssuanceContext::default()
                },
            )
            .expect("tokens")
            .access_token()
            .to_string()
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let email = EmailService::new(
            Arc::clone(&self.mail) as _,
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service");
        let app = router(Arc::new(
            AppState::new(
                self.h.identity_arc(),
                self.h.rbac_arc(),
                self.h.audit_arc(),
                self.h.clock_arc(),
            )
            .with_email(Some(Arc::new(email))),
        ));
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("x-realm-id", self.realm.as_uuid().to_string());
        let body = match body {
            Some(json) => {
                req = req.header("content-type", "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let resp = app.oneshot(req.body(body).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    fn enrol_passkey(&self) -> String {
        let authenticator = webauthn_helper::TestAuthenticator::new(RP_ID);
        let challenge = self
            .h
            .identity()
            .start_webauthn_registration(
                &self.realm,
                &self.user,
                &RegistrationOptions {
                    rp_id: RP_ID.to_string(),
                    discoverable: true,
                },
            )
            .expect("start registration");
        let (cdj, att) = authenticator.build_registration_response(&challenge, ORIGIN);
        self.h
            .identity()
            .complete_webauthn_registration(
                &self.realm,
                &self.user,
                &cdj,
                &att,
                ORIGIN,
                true,
                &ClientExtensionResults::default(),
            )
            .expect("complete registration");
        URL_SAFE_NO_PAD.encode(&authenticator.credential_id)
    }

    fn passkey_count(&self) -> usize {
        self.h
            .identity()
            .list_webauthn_credentials(&self.realm, &self.user)
            .expect("list")
            .len()
    }

    fn has_consent(&self, client: &ClientId) -> bool {
        self.h
            .identity()
            .get_consent(
                &self.realm,
                &hearth::identity::ConsentKey {
                    user_id: self.user.clone(),
                    client_id: client.clone(),
                    org_id: None,
                    resource: None,
                },
            )
            .expect("get consent")
            .is_some()
    }
}

fn delegated_token(
    h: &common::TestHarness,
    realm: &RealmId,
    subject_token: &str,
    scope: &str,
) -> String {
    let exchanger = h
        .identity()
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("exchanger-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec!["https://exchange.example.com/callback".into()],
                client_secret: Some("exchanger-secret-0123456789".into()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".into()],
                declared_scopes: vec!["openid".into()],
                ..RegisterClientRequest::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone();
    h.identity()
        .listed_exchange(
            realm,
            &Rfc8693Request {
                client_id: exchanger,
                subject_token: subject_token.to_string(),
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: None,
                scope: Some(scope.to_string()),
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect("token exchange")
        .access_token
}

fn assert_forbidden(status: StatusCode, body: &serde_json::Value, what: &str) {
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{what}: a third-party client's token must be refused; body {body}"
    );
}

#[tokio::test]
async fn consent_listing_refuses_a_third_party_clients_token() {
    let f = setup().await;
    let (status, body) = f.call("GET", "/oauth/consents", &f.first_party, None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "control: first-party token; body {body}"
    );

    let (status, body) = f.call("GET", "/oauth/consents", &f.third_party, None).await;
    assert_forbidden(status, &body, "GET /oauth/consents");
}

#[tokio::test]
async fn a_third_party_client_cannot_revoke_the_users_consent_to_another_app() {
    let f = setup().await;
    let other = register(&f.h, &f.realm, ClientTrustLevel::ThirdParty);
    f.h.identity()
        .grant_consent(
            &f.realm,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: f.user.clone(),
                    client_id: other.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("consent");

    let uri = format!("/oauth/consents/{}", other.as_uuid());
    let (status, body) = f.call("DELETE", &uri, &f.third_party, None).await;
    assert_forbidden(status, &body, "DELETE /oauth/consents/{other}");
    assert!(
        f.has_consent(&other),
        "the other app's consent must survive"
    );

    let (status, body) = f.call("DELETE", &uri, &f.first_party, None).await;
    assert!(
        status.is_success(),
        "control: first-party revoke; {status} {body}"
    );
    assert!(!f.has_consent(&other));
}

#[tokio::test]
async fn a_third_party_client_may_revoke_its_own_consent() {
    let f = setup().await;
    f.h.identity()
        .grant_consent(
            &f.realm,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: f.user.clone(),
                    client_id: f.third_party_client.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("consent");
    let uri = format!("/oauth/consents/{}", f.third_party_client.as_uuid());
    let (status, body) = f.call("DELETE", &uri, &f.third_party, None).await;
    assert!(status.is_success(), "own revoke: {status} {body}");
    assert!(!f.has_consent(&f.third_party_client));
}

#[tokio::test]
async fn passkey_listing_refuses_a_third_party_clients_token() {
    let f = setup().await;
    f.enrol_passkey();
    let (status, body) = f
        .call("GET", "/webauthn/credentials", &f.first_party, None)
        .await;
    assert_eq!(status, StatusCode::OK, "control; body {body}");
    assert_eq!(body["credentials"].as_array().map(Vec::len), Some(1));

    let (status, body) = f
        .call("GET", "/webauthn/credentials", &f.third_party, None)
        .await;
    assert_forbidden(status, &body, "GET /webauthn/credentials");
}

#[tokio::test]
async fn passkey_removal_requires_a_step_up() {
    let f = setup().await;
    let id = f.enrol_passkey();
    let uri = format!("/webauthn/credentials/{id}");

    let (status, body) = f.call("DELETE", &uri, &f.first_party, None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an access token alone must not remove a passkey; body {body}"
    );
    assert_eq!(body["error"], "step_up_required", "body {body}");
    let (status, body) = f
        .call(
            "DELETE",
            &uri,
            &f.first_party,
            Some(serde_json::json!({"password": "not-the-password-at-all-1234"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wrong password; body {body}");
    assert_eq!(
        f.passkey_count(),
        1,
        "the passkey must survive both attempts"
    );

    let (status, body) = f
        .call(
            "DELETE",
            &uri,
            &f.first_party,
            Some(serde_json::json!({"password": PASSWORD})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the password does not stand in for the passkey; body {body}"
    );
    assert_eq!(f.passkey_count(), 1);

    let proved = f.token_after(None, MfaProof::ProvedWebAuthn);
    let (status, body) = f.call("DELETE", &uri, &proved, None).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "a sign-in that just proved the passkey removes it; body {body}"
    );
    assert_eq!(f.passkey_count(), 0);
    f.mail.wait_for("A passkey was removed from").await;
}

#[tokio::test]
async fn passkey_removal_refuses_a_third_party_clients_token() {
    let f = setup().await;
    let id = f.enrol_passkey();
    let (status, body) = f
        .call(
            "DELETE",
            &format!("/webauthn/credentials/{id}"),
            &f.third_party,
            Some(serde_json::json!({"password": PASSWORD})),
        )
        .await;
    assert_forbidden(status, &body, "DELETE /webauthn/credentials/{id}");
    assert_eq!(f.passkey_count(), 1);
}

#[tokio::test]
async fn dcr_initial_access_refuses_a_third_party_clients_token() {
    let f = setup().await;
    let registration = serde_json::json!({
        "client_name": "registered-by-dcr",
        "redirect_uris": ["https://dcr.example.com/cb"],
    });
    let (status, body) = f
        .call(
            "POST",
            "/register",
            &f.third_party,
            Some(registration.clone()),
        )
        .await;
    assert_forbidden(status, &body, "POST /register");

    let (status, body) = f
        .call("POST", "/register", &f.first_party, Some(registration))
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "control: first-party admin; body {body}"
    );
}

#[tokio::test]
async fn passkey_enrolment_refuses_a_third_party_clients_token() {
    let f = setup().await;
    let first_party = f.token_after(None, MfaProof::EmailOtp);
    let third_party = f.token_after(Some(&f.third_party_client), MfaProof::EmailOtp);
    let proof = serde_json::json!({"password": PASSWORD});

    let (status, body) = f
        .call(
            "POST",
            "/webauthn/register/begin",
            &first_party,
            Some(proof.clone()),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "control: first-party enrolment; body {body}"
    );

    let (status, body) = f
        .call(
            "POST",
            "/webauthn/register/begin",
            &third_party,
            Some(proof),
        )
        .await;
    assert_forbidden(status, &body, "POST /webauthn/register/begin");

    let (status, body) = f
        .call(
            "POST",
            "/webauthn/register/complete",
            &third_party,
            Some(serde_json::json!({
                "client_data_json": "e30",
                "attestation_object": "oA",
                "origin": ORIGIN,
            })),
        )
        .await;
    assert_forbidden(status, &body, "POST /webauthn/register/complete");
    assert_eq!(f.passkey_count(), 0, "no credential may be added");
}

#[tokio::test]
async fn a_delegated_token_cannot_use_the_consent_and_passkey_endpoints() {
    let f = setup().await;
    let own = register(&f.h, &f.realm, ClientTrustLevel::FirstParty);
    f.h.identity()
        .grant_consent(
            &f.realm,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: f.user.clone(),
                    client_id: own.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("consent");
    let own_token = f.token(Some(&own));
    let app = common::issuing_app(f.h.identity(), &f.realm);
    let app_token = f.token(Some(&app));
    let own_consent = format!("/oauth/consents/{}", own.as_uuid());

    for subject in [&app_token, &own_token] {
        let delegated = delegated_token(&f.h, &f.realm, subject, "openid");
        for (method, uri) in [
            ("GET", "/oauth/consents"),
            ("GET", "/webauthn/credentials"),
            ("DELETE", own_consent.as_str()),
        ] {
            let (status, body) = f.call(method, uri, &delegated, None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
            assert_eq!(
                body["error_description"], "a delegated token cannot use this endpoint",
                "{method} {uri}"
            );
        }
    }
    assert!(f.has_consent(&own), "the consent must survive");
}

#[tokio::test]
async fn the_last_passkey_of_a_user_without_a_password_stays() {
    let mut f = setup().await;
    let user =
        f.h.identity()
            .create_user(
                &f.realm,
                &CreateUserRequest {
                    email: "passkey-only@example.com".to_string(),
                    display_name: "Passkey Only".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");
    f.user = user.id().clone();
    let activate = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..Default::default()
    };
    f.h.identity()
        .update_user(&f.realm, &f.user, &activate)
        .expect("activate");
    let uri = format!("/webauthn/credentials/{}", f.enrol_passkey());
    let token = f.token_after(None, MfaProof::ProvedWebAuthn);
    let (status, body) = f.call("DELETE", &uri, &token, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "body {body}");
    assert_eq!(body["error_code"], "HEARTH_LAST_SIGN_IN_METHOD", "{body}");
    assert_eq!(f.passkey_count(), 1);
}
