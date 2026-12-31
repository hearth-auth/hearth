use hearth_test_support::common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::audit::{Actor, AuditAction, AuditContext, AuditQuery};
use hearth::config::reconcile::{
    apply_diff, deterministic_client_id, reconcile_realms, AppReconcileAction, ReconcileReport,
};
use hearth::config::{compute_diff, Config, ConfigSnapshot};
use hearth::core::{ClientId, RealmId};
use hearth::identity::{
    ApplicationStatus, AuthorizationRequest, ClientTrustLevel, CodeChallengeMethod,
    CreateUserRequest, IdentityError, ImportClientRequest, OAuthClient, SessionContext,
    TokenExchangeRequest, UpdateClientRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

const JWKS_YAML: &str = r"        jwks:
          keys:
            - kty: OKP
              crv: Ed25519
              kid: k1
              alg: EdDSA
              use: sig
              x: 11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

const JWKS_JSON: &str = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k2","alg":"EdDSA","use":"sig","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;

fn config(app_lines: &str) -> Config {
    let yaml = format!(
        r#"
auth:
  mfa_required: false
realms:
  yamlcreds:
    applications:
      svc:
        name: "Service"
        redirect_uris:
          - "https://svc.example.com/callback"
        grant_types:
          - authorization_code
{app_lines}
"#
    );
    let mut config = Config::from_yaml_str_unchecked(&yaml).expect("parse yaml");
    config.dev_mode = true;
    config
}

fn reconcile(h: &common::TestHarness, config: &Config) -> Result<ReconcileReport, IdentityError> {
    reconcile_realms(h.identity(), h.authz(), config)
}

fn realm(h: &common::TestHarness) -> RealmId {
    h.identity()
        .get_realm_by_name("yamlcreds")
        .expect("lookup realm")
        .expect("realm exists")
        .id()
        .clone()
}

fn find_client(h: &common::TestHarness) -> Option<OAuthClient> {
    h.identity()
        .list_clients(&realm(h), &hearth::core::PageRequest::new(0, 10))
        .expect("list clients")
        .items
        .into_iter()
        .find(|c| c.client_name() == "Service" || c.client_name() == "Renamed")
}

fn refused(report: &ReconcileReport) -> Option<&str> {
    let refused = report.applications.iter().find_map(|e| match &e.action {
        AppReconcileAction::Refused { reason } => Some((e.app_key.as_str(), reason.as_str())),
        _ => None,
    });
    let (app, reason) = refused?;
    let part = report.left_out.iter().find(|part| part.contains(reason));
    let part = part.expect("the file does not count as applied");
    let app = format!("applications.{app}: ");
    assert!(part.contains(&app), "{part}");
    Some(reason)
}

fn admin_token(h: &common::TestHarness, realm: &RealmId) -> String {
    let _ = h.rbac().seed_realm(realm);
    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: "yaml-admin@example.com".into(),
                display_name: "Admin".into(),
                ..Default::default()
            },
        )
        .expect("create user");
    let role = h
        .rbac()
        .get_role_by_name(realm, "realm.admin")
        .expect("lookup")
        .expect("seeded");
    h.rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign admin");
    let session = h
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    h.identity()
        .issue_tokens(realm, user.id(), session.id())
        .expect("issue")
        .access_token()
        .to_string()
}

async fn patch(
    h: &common::TestHarness,
    token: &str,
    realm: &RealmId,
    client: &ClientId,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    send(
        h,
        token,
        realm,
        "PATCH",
        &client.as_uuid().to_string(),
        body,
    )
    .await
}

async fn send(
    h: &common::TestHarness,
    token: &str,
    realm: &RealmId,
    method: &str,
    path: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let app = router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));
    let req = Request::builder()
        .method(method)
        .uri(format!("/admin/applications/{path}"))
        .header("authorization", format!("Bearer {token}"))
        .header("x-realm-id", realm.as_uuid().to_string())
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn rest_refuses_every_change_of_a_yaml_managed_application() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config("")).expect("reconcile");
    let realm = realm(&h);
    let client = find_client(&h).expect("client");
    assert!(client.is_yaml_managed() && client.is_public());
    let token = admin_token(&h, &realm);

    for body in [
        serde_json::json!({ "jwks": JWKS_JSON }),
        serde_json::json!({ "assertion_public_key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc" }),
        serde_json::json!({ "dpop_bound_access_tokens": true }),
        serde_json::json!({ "client_name": "Renamed" }),
        serde_json::json!({ "redirect_uris": ["https://other.example.com/callback"] }),
        serde_json::json!({ "trust_level": "first_party" }),
        serde_json::json!({ "backchannel_logout_uri": "https://other.example.com/logout" }),
    ] {
        let (status, resp) = patch(&h, &token, &realm, client.client_id(), body.clone()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}: {resp}");
        assert!(
            resp.to_string().contains("hearth.yaml"),
            "{body}: the refusal must say the application is managed by hearth.yaml: {resp}"
        );
    }
    assert_eq!(find_client(&h).expect("client"), client);
}

#[tokio::test]
async fn the_engine_refuses_every_change_of_a_yaml_managed_application() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config("")).expect("reconcile");
    let realm = realm(&h);
    let client = find_client(&h).expect("client");
    for request in [
        UpdateClientRequest {
            jwks: Some(Some(JWKS_JSON.to_string())),
            ..Default::default()
        },
        UpdateClientRequest {
            dpop_bound_access_tokens: Some(true),
            ..Default::default()
        },
        UpdateClientRequest {
            mfa_required: Some(Some(true)),
            ..Default::default()
        },
        UpdateClientRequest {
            redirect_uris: Some(vec!["https://other.example.com/callback".to_string()]),
            ..Default::default()
        },
    ] {
        let err = h
            .identity()
            .update_client(&realm, client.client_id(), &request)
            .expect_err("a change of a YAML-managed application must be refused");
        assert!(
            matches!(err, IdentityError::YamlManagedResource { .. }),
            "{err:?}"
        );
    }
}

#[tokio::test]
async fn reconcile_refuses_to_remove_the_last_credential() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config(JWKS_YAML)).expect("reconcile v1");
    let before = find_client(&h).expect("client");
    assert!(before.jwks().is_some() && !before.is_public());

    let report = reconcile(&h, &config("")).expect("reconcile v2 must not abort startup");
    let after = find_client(&h).expect("client");
    assert_eq!(after.jwks(), before.jwks(), "the JWKS must be kept");
    assert!(
        !after.is_public(),
        "reconcile must never make a client public"
    );
    let reason = refused(&report).expect("the refusal must be in the reconcile report");
    assert!(reason.contains("public"), "{reason}");
}

#[tokio::test]
async fn reconcile_still_removes_a_jwks_that_is_not_the_last_credential() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let secret =
        "        confidential: true\n        client_secret: \"yaml-secret-0123456789abcdef\"";
    reconcile(&h, &config(&format!("{secret}\n{JWKS_YAML}"))).expect("v1");
    let report = reconcile(&h, &config(secret)).expect("v2");
    let after = find_client(&h).expect("client");
    assert_eq!(after.jwks(), None, "YAML stays authoritative");
    assert!(after.is_confidential());
    assert!(refused(&report).is_none());
}

#[tokio::test]
async fn reconcile_creates_an_application_in_one_write_or_not_at_all() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let bad_jwks =
        format!("{JWKS_YAML}\n              d: 11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
    let err = reconcile(&h, &config(&bad_jwks)).expect_err("an invalid JWKS must be refused");
    assert!(err.to_string().contains("jwks"), "{err}");
    assert!(
        find_client(&h).is_none(),
        "a failed creation must not leave a (public) client behind"
    );
}

#[tokio::test]
async fn a_declared_application_can_change_to_the_device_code_grant_only() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config("")).expect("create the application");
    let mut device_only = Config::from_yaml_str_unchecked(
        "auth: { mfa_required: false }\n\
         realms:\n  yamlcreds:\n    applications:\n      svc:\n        name: Service\n        \
         grant_types: ['urn:ietf:params:oauth:grant-type:device_code']\n",
    )
    .expect("parse yaml");
    device_only.dev_mode = true;
    let issues = device_only.validate_all();
    assert!(issues.is_empty(), "{issues:?}");

    reconcile(&h, &device_only).expect("a file that passes the check is applied");

    let client = find_client(&h).expect("the application exists");
    assert_eq!(client.redirect_uris(), &[] as &[String]);
}

#[tokio::test]
async fn every_key_of_a_declared_application_follows_the_file() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config("")).expect("v1");
    let v1 = find_client(&h).expect("client");
    assert_eq!(v1.backchannel_logout_uri(), None);

    let lines = [
        ("slug", "portal"),
        ("declared_scopes", "[profile]"),
        ("consent_spans_orgs", "true"),
        ("backchannel_logout_uri", "https://svc.example.com/bc"),
        ("frontchannel_logout_uri", "https://svc.example.com/fc"),
        ("mfa_required", "true"),
        ("cors_origins", "[\"https://svc.example.com\"]"),
    ];
    for (key, value) in lines {
        reconcile(&h, &config("")).expect("reset");
        let before = find_client(&h).expect("client");
        reconcile(&h, &config(&format!("        {key}: {value}"))).expect(key);
        assert_ne!(find_client(&h).expect("client"), before, "{key} alone");
    }

    let all: Vec<String> = lines
        .iter()
        .map(|(k, v)| format!("        {k}: {v}"))
        .collect();
    let all = config(&all.join("\n"));
    reconcile(&h, &all).expect("all");
    let client = find_client(&h).expect("client");
    assert_eq!(client.slug(), "portal");
    assert_eq!(client.declared_scopes(), ["profile"]);
    assert_eq!(
        client.backchannel_logout_uri(),
        Some("https://svc.example.com/bc")
    );
    assert_eq!(
        client.frontchannel_logout_uri(),
        Some("https://svc.example.com/fc")
    );
    assert_eq!(client.mfa_required(), Some(true).into());
    assert_eq!(client.cors_origins(), ["https://svc.example.com"]);

    let again = reconcile(&h, &all).expect("again");
    assert!(again.applications.is_empty(), "nothing changed: {again:?}");
}

#[test]
fn an_invalid_logout_uri_or_origin_fails_the_check() {
    for (key, value) in [
        ("backchannel_logout_uri", "\"javascript:alert(1)\""),
        ("frontchannel_logout_uri", "\"http://svc.example.com/fc\""),
        ("post_logout_redirect_uris", "[\"javascript:alert(1)\"]"),
        (
            "post_logout_redirect_uris",
            "[\"https://svc.example.com/lo#x\"]",
        ),
        (
            "post_logout_redirect_uris",
            "[\"http://svc.example.com/lo\"]",
        ),
        ("cors_origins", "[\"svc.example.com\"]"),
        ("cors_origins", "[\"*\"]"),
        ("cors_origins", "[\"https://*.example.com\"]"),
        ("cors_origins", "[\"https://App.example.com\"]"),
        ("cors_origins", "[\"https://app.example.com:443\"]"),
        ("cors_origins", "[\"http://localhost:80\"]"),
        ("cors_origins", "[\"https://app.example.com/\"]"),
    ] {
        let issues = config(&format!("        {key}: {value}")).validate_all();
        assert!(
            issues
                .iter()
                .any(|i| i.field == format!("realms.yamlcreds.applications.svc.{key}")),
            "{key}: {value}: {issues:?}"
        );
    }
}

const SECRET_A: &str =
    "        confidential: true\n        client_secret: \"first-secret-0123456789\"";
const SECRET_B: &str =
    "        confidential: true\n        client_secret: \"second-secret-0123456789\"";

fn accepts(h: &common::TestHarness, secret: &str) -> bool {
    let id = deterministic_client_id("yamlcreds", "svc");
    h.identity()
        .authenticate_confidential_client(&realm(h), &id, Some(secret))
        .is_ok()
}

fn without_applications() -> Config {
    let yaml = "auth: { mfa_required: false }\nrealms: { yamlcreds: {} }\n";
    let mut config = Config::from_yaml_str_unchecked(yaml).expect("parse yaml");
    config.dev_mode = true;
    config
}

#[tokio::test]
async fn the_secret_of_a_declared_application_follows_the_file() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config(SECRET_A)).expect("v1");
    assert!(accepts(&h, "first-secret-0123456789"));

    let again = reconcile(&h, &config(SECRET_A)).expect("same secret");
    assert!(again.applications.is_empty(), "nothing changed: {again:?}");

    reconcile(&h, &config(SECRET_B)).expect("v2");
    assert!(accepts(&h, "second-secret-0123456789"));
    assert!(!accepts(&h, "first-secret-0123456789"));

    reconcile(&h, &config("        confidential: false")).expect("public");
    assert!(find_client(&h).expect("client").is_public());
    reconcile(&h, &config(SECRET_A)).expect("confidential again");
    assert!(accepts(&h, "first-secret-0123456789"));
}

#[tokio::test]
async fn a_new_secret_for_a_declared_application_comes_from_the_file_only() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config(SECRET_A)).expect("reconcile");
    let realm = realm(&h);
    let token = admin_token(&h, &realm);
    let id = deterministic_client_id("yamlcreds", "svc");
    let path = format!("{}/regenerate-secret", id.as_uuid());

    let (status, body) = send(&h, &token, &realm, "POST", &path, serde_json::json!({})).await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.to_string().contains("hearth.yaml"), "{body}");
    assert!(accepts(&h, "first-secret-0123456789"));
}

#[tokio::test]
async fn a_suspended_realm_takes_the_settings_of_the_file() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config("")).expect("v1");
    h.identity()
        .set_realm_suspended(
            &realm(&h),
            true,
            &AuditContext {
                actor: Actor::System,
                metadata: None,
            },
        )
        .expect("suspend");
    reconcile(&h, &config("        slug: portal")).expect("a suspended realm stops nothing");
    assert_eq!(find_client(&h).expect("client").slug(), "portal");
}

#[tokio::test]
async fn a_declared_application_is_switched_off_when_the_whole_block_is_removed() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config(SECRET_A)).expect("declare");
    let realm = realm(&h);

    reconcile(&h, &without_applications()).expect("remove the block");
    let removed = find_client(&h).expect("the record stays");
    assert_eq!(removed.status(), ApplicationStatus::Archived);
    assert!(!accepts(&h, "first-secret-0123456789"));

    h.identity()
        .regenerate_client_secret(&realm, removed.client_id())
        .expect("the file no longer declares it");
    reconcile(&h, &config(SECRET_B)).expect("declare again");
    assert!(accepts(&h, "second-secret-0123456789"));
}

fn import(h: &common::TestHarness, id: ClientId, name: &str) {
    let request = ImportClientRequest {
        id: Some(id),
        client_name: name.to_string(),
        redirect_uris: vec!["https://svc.example.com/callback".to_string()],
        ..Default::default()
    };
    h.identity()
        .import_client(&realm(h), &request)
        .expect("import");
}

#[tokio::test]
async fn an_imported_application_is_not_declared_because_of_its_id() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &without_applications()).expect("realm");
    let id = deterministic_client_id("elsewhere", "other");
    import(&h, id.clone(), "Service");

    reconcile(&h, &without_applications()).expect("reconcile");

    let client = find_client(&h).expect("client");
    assert_eq!(client.status(), ApplicationStatus::Active);
    let rename = UpdateClientRequest {
        client_name: Some("Renamed".to_string()),
        ..Default::default()
    };
    h.identity()
        .update_client(&realm(&h), &id, &rename)
        .expect("an ordinary application");
}

#[tokio::test]
async fn an_application_that_an_older_version_declared_is_switched_off_when_it_leaves_the_file() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let before = config("");
    reconcile(&h, &without_applications()).expect("realm");
    let id = deterministic_client_id("yamlcreds", "svc");
    import(&h, id, "Service");
    let snapshot = ConfigSnapshot::from_config(&before, h.clock_arc().now());

    let now = without_applications();
    let diffs = compute_diff(&snapshot, &now);
    apply_diff(&diffs, &now, h.identity(), h.authz()).expect("apply");

    let client = find_client(&h).expect("client");
    assert_eq!(client.status(), ApplicationStatus::Archived);
}

#[tokio::test]
async fn an_application_without_a_trust_level_asks_for_consent() {
    let h = common::TestHarness::in_process().await.expect("harness");
    for (lines, trust, asks) in [
        ("", ClientTrustLevel::ThirdParty, true),
        (
            "        require_consent: true",
            ClientTrustLevel::ThirdParty,
            true,
        ),
        (
            "        require_consent: false",
            ClientTrustLevel::FirstParty,
            false,
        ),
        (
            "        trust_level: first_party",
            ClientTrustLevel::FirstParty,
            false,
        ),
        (
            "        trust_level: third_party",
            ClientTrustLevel::ThirdParty,
            true,
        ),
    ] {
        reconcile(&h, &config(lines)).expect(lines);
        let client = find_client(&h).expect("client");
        assert_eq!(client.trust_level(), trust, "{lines}");
        assert_eq!(client.has_consent_step(), asks, "{lines}");
        let again = reconcile(&h, &config(lines)).expect(lines);
        assert!(again.applications.is_empty(), "{lines}: {again:?}");
    }
    for lines in [
        "        trust_level: third_party\n        require_consent: false",
        "        trust_level: first_party\n        require_consent: true",
    ] {
        let issues = config(lines).validate_all();
        assert!(
            issues
                .iter()
                .any(|i| i.field.ends_with("svc.require_consent")),
            "{lines}: {issues:?}"
        );
    }
}

#[tokio::test]
async fn a_patch_that_changes_nothing_records_nothing_and_an_unknown_value_is_refused() {
    let h = common::TestHarness::in_process().await.expect("harness");
    reconcile(&h, &config("")).expect("reconcile");
    let realm = realm(&h);
    let token = admin_token(&h, &realm);
    let client = find_client(&h).expect("client");
    let events = || {
        h.audit()
            .query(&AuditQuery::for_realm(realm.clone()))
            .expect("query")
            .iter()
            .filter(|e| e.action == AuditAction::ClientUpdated)
            .count()
    };
    let before = events();

    let same = serde_json::json!({ "client_name": "Service" });
    let (status, body) = patch(&h, &token, &realm, client.client_id(), same).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(events(), before);

    for (key, refusal) in [
        (
            "access_token_authorization",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        ("trust_level", StatusCode::BAD_REQUEST),
    ] {
        let body = serde_json::json!({ key: "bogus" });
        let (status, body) = patch(&h, &token, &realm, client.client_id(), body).await;
        assert_eq!(status, refusal, "{key}: {body}");
    }
}

#[test]
fn the_debug_text_of_the_configuration_has_no_client_secret() {
    let text = format!("{:?}", config(SECRET_A));
    assert!(!text.contains("first-secret"), "a secret is in the text");
}

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CALLBACK: &str = "https://svc.example.com/callback";

fn code(h: &common::TestHarness, user: &hearth::core::UserId) -> String {
    h.identity()
        .authorize(
            &realm(h),
            &AuthorizationRequest {
                dpop_jkt: None,
                client_id: deterministic_client_id("yamlcreds", "svc"),
                redirect_uri: CALLBACK.into(),
                response_type: "code".into(),
                scope: "openid".into(),
                state: "s".into(),
                nonce: None,
                code_challenge: Some(CHALLENGE.into()),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                resource: None,
                organization: None,
                user_id: user.clone(),
                amr_values: vec![],
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize")
        .code()
        .to_string()
}

fn redeem(h: &common::TestHarness, code: String) -> Result<(), IdentityError> {
    h.identity()
        .exchange_authorization_code(
            &realm(h),
            &TokenExchangeRequest {
                client_id: deterministic_client_id("yamlcreds", "svc"),
                code,
                redirect_uri: CALLBACK.into(),
                code_verifier: Some(VERIFIER.into()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .map(|_| ())
}

#[tokio::test]
async fn a_code_does_not_outlive_the_declaration_it_was_issued_under() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let first_party = config("        trust_level: first_party");
    reconcile(&h, &first_party).expect("declare");
    let user = h
        .identity()
        .create_user(
            &realm(&h),
            &CreateUserRequest {
                email: "code-user@example.com".into(),
                display_name: "User".into(),
                ..Default::default()
            },
        )
        .expect("user");
    redeem(&h, code(&h, user.id())).expect("a code works while nothing changes");

    let unused = code(&h, user.id());
    let mut moved = first_party.clone();
    let realms = moved.realms.as_mut().expect("realms");
    let apps = realms.get_mut("yamlcreds").expect("realm");
    let app = apps.applications.as_mut().expect("applications");
    app.get_mut("svc").expect("svc").redirect_uris =
        Some(vec!["https://new.example.com/callback".to_string()]);
    reconcile(&h, &moved).expect("another address");
    let err = redeem(&h, unused).expect_err("the address left the file");
    assert!(
        matches!(err, IdentityError::InvalidAuthorizationCode),
        "{err:?}"
    );

    reconcile(&h, &first_party).expect("the first address again");
    let unused = code(&h, user.id());
    reconcile(&h, &without_applications()).expect("remove");
    reconcile(&h, &first_party).expect("declare again");
    let err = redeem(&h, unused).expect_err("the application was switched off in between");
    assert!(
        matches!(err, IdentityError::InvalidAuthorizationCode),
        "{err:?}"
    );
}
