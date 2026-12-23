use std::sync::Arc;

use axum::http::StatusCode;
use hearth::config::reconcile::{deterministic_client_id, reconcile_realms};
use hearth::config::Config;
use hearth::core::{RealmId, Uri, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    ConsentGrant, ConsentKey, ConsentSurface, CreateUserRequest, DeviceAuthorizationRequest,
    SessionContext,
};
use hearth::protocol::web::auth::issue_auth_cookies;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::TestHarness;

const REALM: &str = "acme";
const MCP: &str = "https://mcp.acme.com";
const FOR_RESOURCE: &str = ">for <bdi>Acme &lt;Tools&gt;</bdi><";
const EMAIL_TEXT: &str = "Your email address";
const READ_DOCS: [&str; 3] = [
    "read:docs",
    "Read your documents",
    "Titles &amp; text, &lt;b&gt;not&lt;/b&gt; the history",
];
const INVOKE: [&str; 3] = [
    "mcp:tools:invoke",
    "Run tools for you",
    "Only the tools you allowed",
];

const BUNDLE: &str = r#"
      - name: "read:docs"
        display_name: Read your documents
        description: "Titles & text, <b>not</b> the history"
        permissions: [docs.read, tool.read_docs.invoke]"#;
const TOOL: &str = "<bdi>Use the tool read_docs</bdi>";

fn yaml(bundle: &str, app: &str) -> String {
    format!(
        r#"
auth:
  mfa_required: false
realms:
  {REALM}:
    permissions:
      - name: docs.read
        display_name: Read
      - name: tool.read_docs.invoke
        display_name: Read documents with a tool
    scopes:
      - name: "view:docs"
        display_name: View
        permissions: [docs.read]{bundle}
    protected_resources:
      - resource_uri: "{MCP}"
        display_name: "Acme <Tools>"
        scopes:
          - name: "mcp:tools:invoke"
            display_name: Run tools for you
            description: Only the tools you allowed
            permissions: [docs.read]
    oauth_clients:
      notes:
        name: "{app}"
        redirect_uris: ["https://app.example.com/cb"]
        grant_types: [authorization_code, "urn:ietf:params:oauth:grant-type:device_code"]
        trust_level: third_party
        declared_scopes: [openid, email, "read:docs", "mcp:tools:invoke"]
"#
    )
}

struct Rig {
    h: TestHarness,
    realm: RealmId,
    user: UserId,
    browser: Browser,
}

fn reconcile(h: &TestHarness, bundle: &str, app: &str) {
    let mut config = Config::from_yaml_str_unchecked(&yaml(bundle, app)).expect("yaml");
    config.dev_mode = true;
    reconcile_realms(h.identity(), h.authz(), &config).expect("reconcile");
}

async fn rig() -> Rig {
    let h = TestHarness::in_process().await.expect("harness");
    reconcile(&h, BUNDLE, "Acme Notes");
    let id = h.identity();
    let realm = id.get_realm_by_name(REALM).expect("read").expect("realm");
    let realm = realm.id().clone();
    let request = CreateUserRequest {
        email: "ann@example.com".to_string(),
        display_name: "Ann".to_string(),
        ..Default::default()
    };
    let user = id.create_user(&realm, &request).expect("user").id().clone();
    let role = CreateRoleRequest {
        name: "docs.reader".to_string(),
        permissions: ["docs.read", "tool.read_docs.invoke"]
            .map(|name| Permission::new(name).expect("permission"))
            .to_vec(),
        ..Default::default()
    };
    let role = h.rbac().create_role(&realm, &role).expect("role");
    let assignment = AssignRoleRequest {
        subject: Subject::User(user.clone()),
        role_id: role.id,
        scope: Scope::Realm,
        assigned_by: None,
    };
    h.rbac().assign_role(&realm, &assignment).expect("assign");
    let session = id
        .create_session(&realm, &user, &SessionContext::default())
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
        h.identity_arc(),
        h.rbac_arc(),
        email,
        tempfile::tempdir().expect("tempdir").keep(),
    ));
    let secret = CookieSecret::from_bytes([61u8; 32]);
    let cookies = issue_auth_cookies(&secret, &realm, session.id(), false);
    let mut browser = Browser::new(web::router(WebState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        onboarding,
        secret,
        None,
        h.clock_arc(),
    )));
    browser.accept_set_cookie(&cookies.session_cookie, "/ui");
    browser.accept_set_cookie(&cookies.csrf_cookie, "/ui");
    Rig {
        h,
        realm,
        user,
        browser,
    }
}

impl Rig {
    async fn page(&mut self, path: &str) -> String {
        let answer = self.browser.get(path).await;
        assert_eq!(answer.status(), StatusCode::OK, "{path}");
        body_text(answer).await
    }

    async fn consent_page(&mut self, scope: &str, resource: &str) -> String {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair(
                "client_id",
                &deterministic_client_id(REALM, "notes")
                    .as_uuid()
                    .to_string(),
            )
            .append_pair("redirect_uri", "https://app.example.com/cb")
            .append_pair("scope", scope)
            .append_pair("state", "s1")
            .append_pair(
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            )
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", resource)
            .finish();
        let answer = self
            .browser
            .get(&format!("/ui/oauth/authorize?{query}"))
            .await;
        assert_eq!(location(&answer).as_deref(), Some("/ui/oauth/consent"));
        self.page("/ui/oauth/consent").await
    }

    async fn device_page(&mut self, scope: &str, resource: Option<&str>) -> String {
        let request = DeviceAuthorizationRequest {
            client_id: deterministic_client_id(REALM, "notes"),
            scope: Some(scope.to_string()),
            resource: resource.map(str::to_string),
        };
        let code = self.h.identity().device_authorize(&self.realm, &request);
        let code = code.expect("device code").user_code;
        let form = self.page("/ui/device").await;
        let mut fields = hidden_fields(&form, "/ui/device");
        fields.push(("user_code".to_string(), code));
        let answer = self.browser.post_form("/ui/device", &fields).await;
        assert_eq!(answer.status(), StatusCode::OK);
        body_text(answer).await
    }

    fn consent(&self, scope: &str, resource: Option<&str>) {
        let grant = ConsentGrant {
            key: ConsentKey {
                user_id: self.user.clone(),
                client_id: deterministic_client_id(REALM, "notes"),
                org_id: None,
                resource: resource.map(|r| Uri::try_from(r.to_string()).expect("uri")),
            },
            scopes: scope.split_whitespace().map(str::to_string).collect(),
            via: ConsentSurface::Web,
        };
        self.h
            .identity()
            .grant_consent(&self.realm, &grant)
            .expect("consent");
    }
}

fn assert_shows(page: &str, place: &str, texts: &[&str]) {
    for text in texts {
        assert!(page.contains(text), "{place} does not show {text:?}");
    }
}

#[tokio::test]
async fn the_consent_page_says_what_each_scope_means() {
    let mut rig = rig().await;
    let page = rig.consent_page("email read:docs", "").await;
    assert_shows(&page, "consent page", &READ_DOCS);
    assert_shows(&page, "consent page", &[">email<", EMAIL_TEXT, TOOL]);
    assert!(!page.contains("<b>not</b>"));
    assert!(!page.contains("data-testid=\"resource\""));

    let page = rig.consent_page("mcp:tools:invoke", MCP).await;
    assert_shows(&page, "consent page of a resource", &INVOKE);
    assert_shows(&page, "consent page of a resource", &[FOR_RESOURCE]);
}

#[tokio::test]
async fn the_device_page_says_what_each_scope_means() {
    let mut rig = rig().await;
    let page = rig.device_page("email read:docs", None).await;
    assert_shows(&page, "device page", &READ_DOCS);
    assert_shows(&page, "device page", &[">email<", EMAIL_TEXT, TOOL]);

    let page = rig.device_page("mcp:tools:invoke", Some(MCP)).await;
    assert_shows(&page, "device page of a resource", &INVOKE);
    assert_shows(&page, "device page of a resource", &[FOR_RESOURCE]);
}

#[tokio::test]
async fn the_lists_of_applications_say_what_each_scope_means() {
    let mut rig = rig().await;
    rig.consent("email read:docs", None);
    rig.consent("mcp:tools:invoke", Some(MCP));
    for path in ["/ui/account/applications", "/ui/account/consents"] {
        let page = rig.page(path).await;
        assert_shows(&page, path, &READ_DOCS);
        assert_shows(&page, path, &INVOKE);
        assert_shows(&page, path, &[">email<", EMAIL_TEXT]);
        assert!(
            !page.contains(TOOL),
            "{path} names tools beyond the consent"
        );
    }

    reconcile(&rig.h, "", "Acme Notes");
    let page = rig.page("/ui/account/applications").await;
    assert_shows(&page, "a scope no longer declared", &[">read:docs<"]);
    assert!(!page.contains(READ_DOCS[1]));
}

#[tokio::test]
async fn text_from_outside_cannot_turn_the_text_beside_it_around() {
    let mut rig = rig().await;
    let app = "Acme \u{202e}setoN";
    let turned = BUNDLE
        .replace("Read your", "Read \u{202e}your")
        .replace("Titles", "\u{202e}Titles");
    reconcile(&rig.h, &turned, app);
    let app = format!("<bdi>{app}</bdi>");
    let texts = [
        "<bdi>Read \u{202e}your documents</bdi>",
        "<bdi>\u{202e}Titles &amp; text",
        ">read:docs</code>",
        &app,
    ];

    let page = rig.consent_page("read:docs", "").await;
    assert_shows(&page, "consent page", &texts);
    let page = rig.device_page("read:docs", None).await;
    assert_shows(&page, "device page", &texts);
    rig.consent("read:docs", None);
    for path in ["/ui/account/applications", "/ui/account/consents"] {
        let page = rig.page(path).await;
        assert_shows(&page, path, &texts);
    }
}
