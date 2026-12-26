use hearth_test_support::common;

use hearth::core::{ClientId, RealmId, UserId};
use hearth::identity::{
    decode_claims_unverified, AuthorizationRequest, ClientTrustLevel, CodeChallengeMethod,
    CreateRealmRequest, CreateUserRequest, DeviceAuthorizationRequest, RealmConfig,
    RegisterClientRequest, TokenExchangeRequest,
};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, ScopeSpec, Subject};

const REDIRECT_URI: &str = "https://app.example.com/callback";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    user: UserId,
    client: ClientId,
}

async fn setup() -> Fixture {
    setup_on(common::TestHarness::in_process().await.expect("harness"))
}

fn mail_tool_group() -> RealmConfig {
    let mut config = RealmConfig::default();
    config
        .tool_groups
        .insert("mail".into(), vec!["send_email".into()]);
    config
}

fn setup_on(h: common::TestHarness) -> Fixture {
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("narrow-{}", uuid::Uuid::new_v4()),
            config: Some(mail_tool_group()),
        })
        .expect("realm")
        .id()
        .clone();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("narrow-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Narrow".into(),
                ..CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    let role = h
        .rbac()
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "docs.owner".into(),
                description: None,
                permissions: ["docs.view", "docs.delete", "reports.export"]
                    .iter()
                    .map(|p| Permission::new(*p).unwrap())
                    .collect(),
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("role");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
    h.rbac()
        .reconcile_scopes(
            &realm,
            &[
                ScopeSpec {
                    name: "docs:read".into(),
                    permissions: Some(vec!["docs.view".into()]),
                },
                ScopeSpec {
                    name: "mail:send".into(),
                    permissions: Some(vec!["tool.send_email.invoke".into()]),
                },
            ],
        )
        .expect("scope bundle");
    let client = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "narrowing-app".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                grant_types: vec![
                    "authorization_code".into(),
                    "refresh_token".into(),
                    DEVICE_GRANT.into(),
                ],
                require_consent: false,
                trust_level: ClientTrustLevel::FirstParty,
                declared_scopes: vec![
                    "openid".into(),
                    "profile".into(),
                    "offline_access".into(),
                    "docs:read".into(),
                    "mail:send".into(),
                    "tool.send_email.invoke".into(),
                ],
                ..RegisterClientRequest::default()
            },
        )
        .expect("client")
        .client_id()
        .clone();
    Fixture {
        h,
        realm,
        user,
        client,
    }
}

impl Fixture {
    fn code_flow(&self, scope: &str) -> (String, String) {
        let code = self
            .h
            .identity()
            .authorize(
                &self.realm,
                &AuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: self.client.clone(),
                    redirect_uri: REDIRECT_URI.into(),
                    response_type: "code".into(),
                    scope: scope.into(),
                    state: "s".into(),
                    nonce: None,
                    code_challenge: Some(PKCE_CHALLENGE.into()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    resource: None,
                    user_id: self.user.clone(),
                    amr_values: vec![],
                    response_mode: None,
                    request: None,
                },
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
                    client_id: self.client.clone(),
                    code,
                    redirect_uri: REDIRECT_URI.into(),
                    code_verifier: Some(PKCE_VERIFIER.into()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("exchange");
        (
            tokens.access_token().to_string(),
            tokens.refresh_token().to_string(),
        )
    }

    fn grant(&self, permissions: &[&str]) {
        let role = self
            .h
            .rbac()
            .create_role(
                &self.realm,
                &CreateRoleRequest {
                    name: format!("role-{}", uuid::Uuid::new_v4()),
                    permissions: permissions
                        .iter()
                        .map(|p| Permission::new(*p).unwrap())
                        .collect(),
                    ..Default::default()
                },
            )
            .expect("role");
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject: Subject::User(self.user.clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");
    }

    async fn invoke_send_email(&self, access_token: &str) -> u16 {
        let base = self.h.base_url().expect("server mode");
        reqwest::Client::new()
            .post(format!("{base}/v1/tools/invoke"))
            .bearer_auth(access_token)
            .header("X-Realm-ID", self.realm.as_uuid().to_string())
            .json(&serde_json::json!({"tool": "send_email", "action": "invoke"}))
            .send()
            .await
            .expect("tool call")
            .status()
            .as_u16()
    }
}

fn permissions(access_token: &str) -> Vec<String> {
    let mut perms = decode_claims_unverified(access_token)
        .expect("decode")
        .permissions;
    perms.sort();
    perms
}

#[tokio::test]
async fn a_token_narrowed_to_a_bundle_stays_narrowed_after_refresh() {
    let f = setup().await;
    let (access, refresh) = f.code_flow("docs:read");
    assert_eq!(
        permissions(&access),
        vec!["docs.view".to_string()],
        "the code exchange narrows to the bundle"
    );

    let rotated =
        f.h.identity()
            .refresh_tokens(&f.realm, &refresh, None, None)
            .expect("refresh");
    assert_eq!(
        permissions(rotated.access_token()),
        vec!["docs.view".to_string()],
        "a refresh must keep the grant's narrowing"
    );
}

#[tokio::test]
async fn the_code_exchange_narrows_by_every_permission_scope() {
    let f = setup().await;
    let (access, refresh) = f.code_flow("openid docs:read");
    assert_eq!(
        permissions(&access),
        vec!["docs.view".to_string()],
        "`openid docs:read` must be narrowed exactly as `docs:read`"
    );
    let rotated =
        f.h.identity()
            .refresh_tokens(&f.realm, &refresh, None, None)
            .expect("refresh");
    assert_eq!(
        permissions(rotated.access_token()),
        vec!["docs.view".to_string()]
    );

    let (access, _) = f.code_flow("openid profile");
    assert_eq!(
        permissions(&access),
        vec![
            "docs.delete".to_string(),
            "docs.view".to_string(),
            "reports.export".to_string()
        ]
    );
}

#[tokio::test]
async fn the_device_grant_narrows_to_its_scope() {
    let f = setup().await;
    let started =
        f.h.identity()
            .device_authorize(
                &f.realm,
                &DeviceAuthorizationRequest {
                    client_id: f.client.clone(),
                    scope: Some("openid docs:read".into()),
                    resource: None,
                },
            )
            .expect("device authorize");
    f.h.identity()
        .approve_device(&f.realm, &started.user_code, &f.user)
        .expect("approve");
    let tokens =
        f.h.identity()
            .poll_device_token(&f.realm, &started.device_code, &f.client, None, None)
            .expect("poll");

    let claims = decode_claims_unverified(tokens.access_token()).expect("decode");
    assert_eq!(
        claims.scope.as_deref(),
        Some("docs:read openid"),
        "the device token carries its granted scope"
    );
    assert_eq!(
        permissions(tokens.access_token()),
        vec!["docs.view".to_string()],
        "the device grant narrows to its scope"
    );
    let rotated =
        f.h.identity()
            .refresh_tokens(&f.realm, tokens.refresh_token(), None, None)
            .expect("refresh");
    assert_eq!(
        permissions(rotated.access_token()),
        vec!["docs.view".to_string()]
    );
}

#[tokio::test]
async fn a_tool_deny_survives_every_narrowing_scope() {
    for deny in ["tool.send_email.deny", "toolgroup.mail.deny"] {
        let f = setup_on(
            common::TestHarness::server_with_agent_approval()
                .await
                .expect("harness"),
        );
        f.grant(&["tool.send_email.invoke", deny]);
        for scope in ["tool.send_email.invoke", "mail:send", "openid mail:send"] {
            let (access, _) = f.code_flow(scope);
            assert_eq!(
                permissions(&access),
                [deny],
                "{scope} keeps {deny} and nothing that it denies"
            );
            assert_eq!(f.invoke_send_email(&access).await, 403, "{scope}, {deny}");
        }
    }
}

#[tokio::test]
async fn a_tool_deny_added_later_reaches_a_narrowed_grant_at_refresh() {
    let f = setup_on(
        common::TestHarness::server_with_agent_approval()
            .await
            .expect("harness"),
    );
    f.grant(&["tool.send_email.invoke"]);
    let (access, refresh) = f.code_flow("mail:send");
    assert_eq!(f.invoke_send_email(&access).await, 200);

    f.grant(&["tool.send_email.deny"]);
    let rotated =
        f.h.identity()
            .refresh_tokens(&f.realm, &refresh, None, None)
            .expect("refresh");
    assert_eq!(f.invoke_send_email(rotated.access_token()).await, 403);
}

#[tokio::test]
async fn a_refresh_for_fewer_scopes_gives_only_the_rights_of_those() {
    let f = setup().await;
    f.grant(&["tool.send_email.invoke"]);
    let (_, refresh) = f.code_flow("openid docs:read mail:send");
    let refreshed = |token: &str, scope: Option<&str>| {
        f.h.identity()
            .refresh_tokens_for_resource(&f.realm, token, None, None, None, scope)
            .expect("refresh")
    };
    let narrow = refreshed(&refresh, Some("docs:read"));
    let claims = decode_claims_unverified(narrow.access_token()).expect("decode");
    assert_eq!(claims.scope.as_deref(), Some("docs:read"));
    assert_eq!(permissions(narrow.access_token()), ["docs.view"]);

    let whole = refreshed(narrow.refresh_token(), None);
    assert_eq!(
        permissions(whole.access_token()),
        ["docs.view", "tool.send_email.invoke"],
        "the grant itself keeps its scopes"
    );
}
