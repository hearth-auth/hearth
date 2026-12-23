use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{RealmId, SessionId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, EmbeddedRbacEngine, RbacEngine, Scope, Subject};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [88u8; 32];
const CSRF: &str = "config-editor-csrf-token";

const LITERAL_SECRET: &str = "literal-connector-secret";

const ON_DISK: &str = r#"# a comment that stays
server:
  port: 8420
realms:
  alpha:
    federation:
      providers:
        corp:
          type: oidc
          issuer: "https://idp.example.com"
          client_id: hearth
          client_secret: literal-connector-secret # set by hand
  bravo:
    federation:
      providers:
        corp:
          type: oidc
          issuer: "https://idp.example.com"
          client_id: hearth
          client_secret: ${BRAVO_SECRET}
"#;

struct Rig {
    app: axum::Router,
    admin_session_id: SessionId,
    system_realm_id: RealmId,
    config_path: std::path::PathBuf,
}

fn null_email_service() -> Arc<EmailService> {
    Arc::new(
        EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    )
}

fn signed_in_admin(
    identity: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    system_realm_id: &RealmId,
) -> SessionId {
    let admin_user = identity
        .create_admin_user(&CreateUserRequest {
            email: "cfg-admin@test.example".to_string(),
            display_name: "CfgAdmin".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create admin");
    identity
        .set_password(
            system_realm_id,
            admin_user.id(),
            &CleartextPassword::from_string("s3cr3t1!-p@ss".to_string()),
        )
        .expect("password");
    identity
        .update_user(
            system_realm_id,
            admin_user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    let admin_role = rbac
        .get_role_by_name(system_realm_id, "realm.admin")
        .expect("lookup")
        .expect("seeded");
    rbac.assign_role(
        system_realm_id,
        &AssignRoleRequest {
            subject: Subject::User(admin_user.id().clone()),
            role_id: admin_role.id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("assign");
    identity
        .create_session(
            system_realm_id,
            admin_user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("session")
        .id()
        .clone()
}

fn build_rig() -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let config_path = data_dir.join("hearth.yaml");
    std::fs::write(&config_path, ON_DISK).expect("seed config");

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
    );
    let clock = Arc::new(hearth::core::SystemClock) as Arc<dyn hearth::core::Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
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
        .expect("identity"),
    ) as Arc<dyn IdentityEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;

    let system_realm_id = RealmId::new(uuid::Uuid::nil());
    rbac.seed_realm(&system_realm_id).expect("seed system");

    let admin_session_id = signed_in_admin(identity.as_ref(), rbac.as_ref(), &system_realm_id);

    for name in ["alpha", "bravo"] {
        identity
            .create_realm(&CreateRealmRequest {
                name: name.to_string(),
                config: None,
            })
            .expect("realm");
    }

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        Arc::clone(&audit),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true)
    .with_config_path(config_path.clone());

    Rig {
        app: web::router(state),
        admin_session_id,
        system_realm_id,
        config_path,
    }
}

fn admin_cookie(rig: &Rig) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET).expect("key");
    mac.update(rig.admin_session_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(rig.system_realm_id.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={CSRF}",
        rig.admin_session_id.as_uuid(),
        rig.system_realm_id.as_uuid(),
        tag,
    )
}

async fn send(
    rig: &Rig,
    method: &str,
    path: &str,
    content_type: &str,
    body: String,
) -> (StatusCode, String) {
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(format!("/ui/admin/settings/editor{path}"))
                .header(header::COOKIE, admin_cookie(rig))
                .header(header::CONTENT_TYPE, content_type)
                .header("x-csrf-token", CSRF)
                .body(Body::from(body))
                .expect("request"),
        )
        .await
        .expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 << 20).await.expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn form(yaml: &str) -> String {
    serde_urlencoded::to_string([("_csrf", CSRF), ("yaml", yaml)]).expect("form")
}

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

#[tokio::test]
async fn the_console_has_no_route_that_writes_the_file() {
    let rig = build_rig();
    let new = "server:\n  port: 9000\n";

    for (path, kind, body) in [
        ("/apply", FORM, form(new)),
        ("/visual/apply", JSON, r#"{"server":{"port":9000}}"#.into()),
        (
            "/visual/apply?confirm_archive=true",
            JSON,
            r#"{"server":{"port":9000}}"#.into(),
        ),
    ] {
        let (status, _) = send(&rig, "POST", path, kind, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let stored = std::fs::read_to_string(&rig.config_path).expect("read");
    assert_eq!(stored, ON_DISK);

    let (_, page) = send(&rig, "GET", "", FORM, String::new()).await;
    assert!(!page.contains("Apply Changes"), "the page offers no apply");
    assert!(page.contains("a comment that stays"), "the file is shown");
}

#[tokio::test]
async fn the_page_and_the_download_hide_a_literal_secret() {
    let rig = build_rig();
    for path in ["", "/export"] {
        let (status, body) = send(&rig, "GET", path, FORM, String::new()).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(!body.contains(LITERAL_SECRET), "{path} shows the secret");
        assert!(body.contains("hidden-secret"), "{path} marks the place");
        assert!(body.contains("${BRAVO_SECRET}"), "{path} keeps a reference");
    }

    let (_, download) = send(&rig, "GET", "/export", FORM, String::new()).await;
    assert!(download.starts_with("# a comment that stays\n"));
    let (_, diff) = send(&rig, "POST", "/preview", FORM, form(&download)).await;
    assert!(!diff.contains(LITERAL_SECRET), "{diff}");
    let refused = hearth::config::Config::from_yaml_str(&download).expect_err("hidden secret");
    assert!(
        refused
            .to_string()
            .contains("realms.alpha.federation.providers.corp.client_secret"),
        "{refused}"
    );
}

#[tokio::test]
async fn a_check_never_answers_with_a_value_from_the_environment() {
    let rig = build_rig();
    let value = std::env::var("PATH").expect("PATH is set");
    let part = value
        .split([':', '/'])
        .max_by_key(|p| p.len())
        .expect("a part")
        .to_string();
    assert!(part.len() >= 3, "a part long enough to search for: {part}");

    for document in [
        r#"{"server":{"trusted_proxies":["${PATH}"]}}"#,
        r#"{"server":{"port":"${PATH}"}}"#,
        r#"{"server":{"${PATH}":1}}"#,
        r#"{"realms":{"${PATH}":{"auth":{"mfa_methods":["x"]}}}}"#,
        r#"{"realms":{"alpha":{"auth":{"mfa_methods":["${PATH}"]}}}}"#,
    ] {
        let (status, body) = send(&rig, "POST", "/visual/validate", JSON, document.into()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(r#""valid":false"#), "{document}: {body}");
        assert!(!body.contains(&value), "{document}: {body}");
        assert!(!body.contains(&part), "{document}: {body}");

        let (_, body) = send(&rig, "POST", "/preview", FORM, form(document)).await;
        assert!(!body.contains(&part), "{document}: {body}");
        let (_, body) = send(&rig, "POST", "/visual/preview", JSON, document.into()).await;
        assert!(!body.contains(&part), "{document}: {body}");
    }

    let plain = r#"{"realms":{"alpha":{"auth":{"mfa_methods":["pigeon"]}}}}"#;
    let (_, body) = send(&rig, "POST", "/visual/validate", JSON, plain.into()).await;
    assert!(
        body.contains("unknown MFA method 'pigeon'"),
        "an error that the document explains keeps its reason: {body}"
    );
}

#[tokio::test]
async fn a_check_names_the_realms_that_the_file_would_archive() {
    let rig = build_rig();
    let archives = |body: &str| {
        let json: serde_json::Value = serde_json::from_str(body).expect("json");
        json["archives"].clone()
    };
    for (document, expected) in [
        (r#"{"realms":{"alpha":{}}}"#, serde_json::json!(["bravo"])),
        (
            r#"{"realms":{"alpha":{},"bravo":{}}}"#,
            serde_json::json!([]),
        ),
        (r#"{"server":{"port":9000}}"#, serde_json::json!([])),
    ] {
        let (_, body) = send(&rig, "POST", "/visual/validate", JSON, document.into()).await;
        assert_eq!(archives(&body), expected, "{document}: {body}");
        for (path, kind, body) in [
            ("/preview", FORM, form(document)),
            ("/visual/preview", JSON, document.to_string()),
        ] {
            let (_, page) = send(&rig, "POST", path, kind, body).await;
            let warned = page.contains("<strong>bravo</strong>");
            assert_eq!(warned, expected == serde_json::json!(["bravo"]), "{page}");
        }
    }
}

#[test]
fn every_field_of_the_visual_editor_is_a_key_of_the_file() {
    let page = include_str!("../templates/ui/admin/settings/_editor_sections.html");
    let mut checked = 0;
    for chunk in page.split("data-bind").skip(1) {
        let Some((attribute, rest)) = chunk.split_once("=\"") else {
            continue;
        };
        let path = rest.split('"').next().expect("a path");
        if attribute.len() > 12 || !path.contains('.') {
            continue;
        }
        let mut yaml = String::new();
        for (depth, key) in path.split('.').enumerate() {
            yaml += &"  ".repeat(depth);
            yaml += key;
            yaml += ":\n";
        }
        if let Err(e) = hearth::config::Config::from_yaml_str_unchecked(&yaml) {
            assert!(!e.to_string().contains("unknown field"), "{path}: {e}");
        }
        checked += 1;
    }
    assert!(checked > 20, "found only {checked} fields");
}
