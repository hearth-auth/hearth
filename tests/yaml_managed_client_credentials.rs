use hearth_test_support::common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::config::reconcile::{reconcile_realms, AppReconcileAction, ReconcileReport};
use hearth::config::Config;
use hearth::core::{ClientId, RealmId};
use hearth::identity::{
    CreateUserRequest, IdentityError, OAuthClient, SessionContext, UpdateClientRequest,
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
    report.applications.iter().find_map(|e| match &e.action {
        AppReconcileAction::Refused { reason } => Some(reason.as_str()),
        _ => None,
    })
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
    let app = router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));
    let req = Request::builder()
        .method("PATCH")
        .uri(format!("/admin/applications/{}", client.as_uuid()))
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
        serde_json::json!({ "trust_level": "third_party", "require_consent": true }),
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
        ("cors_origins", "[\"svc.example.com\"]"),
        ("cors_origins", "[\"*\"]"),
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
