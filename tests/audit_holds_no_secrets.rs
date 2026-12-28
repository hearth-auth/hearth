use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::audit::{AuditAction, AuditEngine, AuditEvent, AuditQuery, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    AuthorizationRequest, CleartextPassword, ClientCredentialsRequest, CodeChallengeMethod,
    ConsentGrant, ConsentKey, ConsentSurface, CreateInvitationRequest, CreateOrganizationRequest,
    CreateRealmRequest, CredentialConfig, DeviceAuthorizationRequest, EmbeddedIdentityEngine,
    IdentityConfig, OAuthClient, OrganizationRole, RealmConfig, RegisterClientRequest,
    RegisterUserRequest, RegistrationPolicy, SessionContext, TokenExchangeRequest,
    TokenRevocationRequest,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth::webhook::dispatcher::{audit_event_channel, AuditEventReceiver};
use hearth::webhook::NotifyingAuditEngine;

const VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";
const REDIRECT: &str = "https://app.example.com/callback";
const CLIENT_SECRET: &str = "a-confidential-client-secret-of-32-chars";
const PASSWORDS: [&str; 3] = [
    "first-correct-horse-battery-1",
    "second-correct-horse-battery-2",
    "third-correct-horse-battery-3",
];

struct Rig {
    _dir: tempfile::TempDir,
    identity: EmbeddedIdentityEngine,
    audit: Arc<dyn AuditEngine>,
    webhook_events: AuditEventReceiver,
    realm: RealmId,
    secrets: Vec<(&'static str, String)>,
}

fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("temp dir");
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (sender, webhook_events) = audit_event_channel();
    let audit: Arc<dyn AuditEngine> = Arc::new(NotifyingAuditEngine::new(
        Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )),
        sender,
    ));
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let scopes = Arc::clone(&rbac);
    let identity = EmbeddedIdentityEngine::with_rbac(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        rbac,
        Arc::clone(&audit),
    )
    .expect("identity engine");
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "secrets".to_string(),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                ..RealmConfig::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    hearth_test_support::common::declare_scopes(scopes.as_ref(), &realm, &["read"]);
    Rig {
        _dir: dir,
        identity,
        audit,
        webhook_events,
        realm,
        secrets: PASSWORDS
            .iter()
            .map(|p| ("password", (*p).to_string()))
            .chain([("client secret", CLIENT_SECRET.to_string())])
            .collect(),
    }
}

impl Rig {
    fn issued(&mut self, kind: &'static str, value: &str) {
        assert!(value.len() >= 6, "{kind} is a real value: {value}");
        self.secrets.push((kind, value.to_string()));
    }

    fn client(&self, secret: Option<&str>, grants: &[&str]) -> OAuthClient {
        self.identity
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: "App".to_string(),
                    redirect_uris: vec![REDIRECT.to_string()],
                    client_secret: secret.map(str::to_string),
                    grant_types: grants.iter().map(|g| (*g).to_string()).collect(),
                    require_consent: false,
                    ..Default::default()
                },
            )
            .expect("client")
    }

    fn account(&mut self) -> UserId {
        let password = |n: usize| CleartextPassword::new(PASSWORDS[n].as_bytes().to_vec());
        let registered = self
            .identity
            .register_user(
                &self.realm,
                &RegisterUserRequest {
                    email: "person@example.com".to_string(),
                    display_name: "Person".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    password: password(0),
                    client_ip: None,
                    invitation_token: None,
                },
            )
            .expect("register");
        let user = registered.user_id;
        self.issued(
            "e-mail verification token",
            registered.verification_token.as_deref().expect("token"),
        );
        self.identity
            .verify_email_token_from(
                &self.realm,
                registered.verification_token.as_deref().expect("token"),
                hearth::identity::VerificationOrigin::SameBrowser,
            )
            .expect("verify e-mail");
        self.identity
            .change_password(&self.realm, &user, &password(0), &password(1))
            .expect("change password");
        assert!(!self
            .identity
            .verify_password(&self.realm, &user, &password(2))
            .expect("a wrong password is an answer"));

        let reset = self
            .identity
            .request_password_reset(&self.realm, "person@example.com")
            .expect("reset")
            .expect("a reset token");
        self.issued("password reset token", &reset);
        self.identity
            .reset_password_with_token(&self.realm, &reset, &password(2))
            .expect("reset password");

        let link = self
            .identity
            .request_magic_link(&self.realm, "person@example.com")
            .expect("sign-in link");
        self.issued("sign-in link token", link.token());
        self.identity
            .validate_magic_link(&self.realm, link.token())
            .expect("redeem link");

        let change = self
            .identity
            .initiate_email_change(
                &self.realm,
                &user,
                "new@example.com",
                self.identity
                    .access_generation(&self.realm, &user)
                    .expect("read"),
            )
            .expect("e-mail change");
        self.issued("e-mail change token", &change);
        self.identity
            .confirm_email_change(&self.realm, &change)
            .expect("confirm e-mail");
        user
    }

    fn code_flow(&mut self, user: &UserId) {
        let client = self.client(None, &["authorization_code", "refresh_token"]);
        self.identity
            .grant_consent(
                &self.realm,
                &ConsentGrant {
                    key: ConsentKey {
                        user_id: user.clone(),
                        client_id: client.client_id().clone(),
                        org_id: None,
                        resource: None,
                    },
                    scopes: vec!["openid".to_string()],
                    via: ConsentSurface::Web,
                },
            )
            .expect("consent");
        let challenge = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VERIFIER.as_bytes());
        let answer = self
            .identity
            .authorize(
                &self.realm,
                &AuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: REDIRECT.to_string(),
                    scope: "openid".to_string(),
                    state: "state-of-the-client".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.clone(),
                    code_challenge: Some(URL_SAFE_NO_PAD.encode(challenge.as_ref())),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize");
        self.issued("authorization code", answer.code());
        self.issued("code verifier", VERIFIER);
        let tokens = self
            .identity
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: client.client_id().clone(),
                    code: answer.code().to_string(),
                    redirect_uri: REDIRECT.to_string(),
                    code_verifier: Some(VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("exchange");
        self.issued("access token", tokens.access_token());
        self.issued("refresh token", tokens.refresh_token());
        self.issued("ID token", tokens.id_token());
        let rotated = self
            .identity
            .refresh_tokens(&self.realm, tokens.refresh_token(), None, None)
            .expect("refresh");
        self.issued("access token", rotated.access_token());
        self.issued("refresh token", rotated.refresh_token());
        self.identity
            .revoke_token(
                &self.realm,
                &TokenRevocationRequest {
                    token: rotated.refresh_token().to_string(),
                    token_type_hint: None,
                    revoking_client_id: None,
                },
            )
            .expect("revoke");
    }

    fn device_flow(&mut self, user: &UserId) {
        let client = self.client(None, &["urn:ietf:params:oauth:grant-type:device_code"]);
        for approve in [true, false] {
            let codes = self
                .identity
                .device_authorize(
                    &self.realm,
                    &DeviceAuthorizationRequest {
                        client_id: client.client_id().clone(),
                        scope: Some("openid".to_string()),
                        resource: None,
                    },
                )
                .expect("device codes");
            self.issued("device code", &codes.device_code);
            self.issued("user code", &codes.user_code);
            if !approve {
                self.identity
                    .deny_device(&self.realm, &codes.user_code, user)
                    .expect("deny");
                continue;
            }
            self.identity
                .approve_device(&self.realm, &codes.user_code, user)
                .expect("approve");
            let tokens = self
                .identity
                .poll_device_token(
                    &self.realm,
                    &codes.device_code,
                    client.client_id(),
                    None,
                    None,
                )
                .expect("device tokens");
            self.issued("access token", tokens.access_token());
        }
    }

    fn other_flows(&mut self, user: &UserId) {
        let session = self
            .identity
            .create_session(&self.realm, user, &SessionContext::default())
            .expect("session");
        let pair = self
            .identity
            .issue_tokens(&self.realm, user, session.id())
            .expect("tokens");
        self.issued("access token", pair.access_token());

        let service = self.client(Some(CLIENT_SECRET), &["client_credentials"]);
        let token = self
            .identity
            .client_credentials_token(
                &self.realm,
                &ClientCredentialsRequest {
                    client_id: service.client_id().clone(),
                    client_secret: Some(CLIENT_SECRET.to_string()),
                    scope: Some("read".to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("client credentials");
        self.issued("access token", token.access_token());

        let org = self
            .identity
            .create_organization(
                &self.realm,
                &CreateOrganizationRequest {
                    name: "Org".to_string(),
                    slug: "org".to_string(),
                    ..Default::default()
                },
            )
            .expect("organization");
        let (_, invitation) = self
            .identity
            .create_invitation(
                &self.realm,
                &CreateInvitationRequest {
                    org_id: org.id().clone(),
                    email: "invited@example.com".to_string(),
                    role: OrganizationRole::Member,
                    invited_by: user.clone(),
                },
            )
            .expect("invitation");
        self.issued("invitation token", &invitation);
        self.identity
            .accept_invitation(
                &self.realm,
                &invitation,
                &hearth_test_support::common::new_member(),
            )
            .expect("accept");
    }

    fn assert_free_of_secrets(&self, place: &str, events: &[AuditEvent]) {
        let leaks: Vec<_> = events
            .iter()
            .flat_map(|event| {
                let row = serde_json::to_string(event).expect("event as JSON");
                self.secrets
                    .iter()
                    .filter(move |(_, secret)| row.contains(secret.as_str()))
                    .map(move |(kind, _)| format!("{kind} in {}", event.action))
            })
            .collect();
        assert_eq!(leaks, [] as [String; 0], "{place} holds a usable secret");
    }
}

#[test]
fn no_issued_secret_reaches_the_audit_log_or_a_webhook() {
    let mut rig = rig();
    let user = rig.account();
    rig.code_flow(&user);
    rig.device_flow(&user);
    rig.other_flows(&user);

    let rows = rig
        .audit
        .query(&AuditQuery {
            limit: None,
            ..AuditQuery::for_realm(rig.realm.clone())
        })
        .expect("audit rows");
    let mut sent = Vec::new();
    while let Ok(event) = rig.webhook_events.try_recv() {
        sent.push(event);
    }
    for action in [
        AuditAction::AuthorizationCodeExchanged,
        AuditAction::ConsentDenied,
        AuditAction::TokenRefreshed,
        AuditAction::InvitationAccepted,
    ] {
        assert!(rows.iter().any(|e| e.action == action), "{action} ran");
        assert!(sent.iter().any(|e| e.action == action), "{action} was sent");
    }
    rig.assert_free_of_secrets("the audit log", &rows);
    rig.assert_free_of_secrets("a webhook delivery", &sent);

    let mut references: Vec<_> = rows
        .iter()
        .filter(|e| e.resource_type == "authz_code" || e.resource_type == "device")
        .map(|e| e.resource_id.clone())
        .collect();
    assert_eq!(references.len(), 3);
    references.sort();
    references.dedup();
    assert_eq!(references.len(), 3, "each code keeps its own reference");
    assert!(references.iter().all(|r| r.starts_with("sha256:")));
}
