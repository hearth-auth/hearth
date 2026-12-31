use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityError, RealmConfig, RegisterUserRequest, RegistrationPolicy,
    SessionContext, UserStatus,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{prelude::*, EmbeddedRbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use serde_json::{json, Value};
use tower::ServiceExt;

struct Rig {
    app: axum::Router,
    identity: Arc<EmbeddedIdentityEngine>,
    authz: Arc<EmbeddedRbacEngine>,
    _storage: Arc<EmbeddedStorageEngine>,
    _dir: tempfile::TempDir,
}

fn build_rig() -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            identity_config,
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    );
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let state = Arc::new(AppState::new(
        identity.clone(),
        authz.clone(),
        audit,
        Arc::clone(&clock),
    ));
    Rig {
        app: router(state),
        identity,
        authz,
        _storage: engine,
        _dir: dir,
    }
}

fn setup_admin(rig: &Rig) -> (RealmId, String) {
    let realm = rig
        .identity
        .create_realm(&CreateRealmRequest {
            name: "scim-test".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = rig
        .identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "admin@scim.test".to_string(),
                display_name: "Admin".to_string(),
                first_name: "Admin".to_string(),
                last_name: "User".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create admin");

    use hearth::identity::prelude::*;
    rig.authz.seed_realm(realm.id()).expect("seed");
    let admin_role = rig
        .authz
        .get_role_by_name(realm.id(), "realm.admin")
        .expect("lookup")
        .expect("seed role");
    rig.authz
        .assign_role(
            realm.id(),
            &hearth::rbac::AssignRoleRequest {
                subject: hearth::rbac::Subject::User(user.id().clone()),
                role_id: admin_role.id.clone(),
                scope: hearth::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign admin role");

    let session = rig
        .identity
        .create_session(realm.id(), user.id(), &SessionContext::default())
        .expect("session");
    let tokens = rig
        .identity
        .issue_tokens(realm.id(), user.id(), session.id())
        .expect("tokens");
    (realm.id().clone(), tokens.access_token().to_string())
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.expect("request");
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    (status, value)
}

fn scim_request(
    method: &str,
    path: &str,
    realm: &RealmId,
    token: &str,
) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/scim+json")
        .header("x-realm-id", realm.as_uuid().to_string())
        .header("authorization", format!("Bearer {token}"))
}

#[tokio::test]
async fn discovery_service_provider_config_returns_expected_shape() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let req = scim_request("GET", "/scim/v2/ServiceProviderConfig", &realm, &token)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&rig.app, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["patch"]["supported"], json!(true));
    assert_eq!(body["filter"]["supported"], json!(true));
    assert_eq!(body["bulk"]["supported"], json!(false));
}

#[tokio::test]
async fn discovery_schemas_lists_user_and_group() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let req = scim_request("GET", "/scim/v2/Schemas", &realm, &token)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&rig.app, req).await;
    assert_eq!(status, StatusCode::OK);
    let arr = body["Resources"].as_array().expect("array");
    let ids: Vec<&str> = arr.iter().filter_map(|v| v["id"].as_str()).collect();
    assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:User"));
    assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:Group"));
}

#[tokio::test]
async fn users_post_creates_with_location_header_and_etag() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let payload = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "alice@example.com",
        "externalId": "okta-alice",
        "name": {"givenName": "Alice", "familyName": "Example"},
        "emails": [{"value": "alice@example.com", "primary": true}],
        "active": true
    });
    let req = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(payload.to_string()))
        .unwrap();
    let resp = rig.app.clone().oneshot(req).await.expect("req");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let location = resp
        .headers()
        .get("location")
        .expect("location header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(location.starts_with("/scim/v2/Users/"));
    assert!(resp.headers().get("etag").is_some());
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["externalId"], "okta-alice");
    assert_eq!(json["userName"], "alice@example.com");
}

#[tokio::test]
async fn users_post_duplicate_external_id_is_conflict() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let payload = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "alice@example.com",
        "externalId": "okta-dup",
        "name": {"givenName": "Alice", "familyName": "Example"}
    });
    let first = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(payload.to_string()))
        .unwrap();
    let (status1, _) = send(&rig.app, first).await;
    assert_eq!(status1, StatusCode::CREATED);

    let second = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(
            json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "bob@example.com",
                "externalId": "okta-dup",
                "name": {"givenName": "Bob", "familyName": "Example"}
            })
            .to_string(),
        ))
        .unwrap();
    let (status2, body2) = send(&rig.app, second).await;
    assert_eq!(status2, StatusCode::CONFLICT);
    assert_eq!(body2["scimType"], "uniqueness");
    assert_eq!(
        body2["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );
}

#[tokio::test]
async fn users_get_by_id_roundtrips() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let post = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(
            json!({
                "userName": "alice@example.com",
                "name": {"givenName": "Alice", "familyName": "Example"}
            })
            .to_string(),
        ))
        .unwrap();
    let (_, created) = send(&rig.app, post).await;
    let id = created["id"].as_str().unwrap();

    let get = scim_request("GET", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&rig.app, get).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["userName"], "alice@example.com");
    assert_eq!(body["id"], id);
}

#[tokio::test]
async fn users_patch_active_flips_to_disabled() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let post = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(
            json!({
                "userName": "alice@example.com",
                "name": {"givenName": "Alice", "familyName": "Example"},
                "active": true
            })
            .to_string(),
        ))
        .unwrap();
    let (_, created) = send(&rig.app, post).await;
    let id = created["id"].as_str().unwrap();

    let patch = scim_request("PATCH", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .body(Body::from(
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "replace", "path": "active", "value": false}]
            })
            .to_string(),
        ))
        .unwrap();
    let (status, body) = send(&rig.app, patch).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], false);
}

async fn deactivated_by(method: &str, body: Value) {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let user = rig
        .identity
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "leaver@example.com".to_string(),
                display_name: "Leaver".to_string(),
                first_name: "Lea".to_string(),
                last_name: "Ver".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = rig
        .identity
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = rig
        .identity
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");
    let tokens = rig
        .identity
        .refresh_tokens(&realm, tokens.refresh_token(), None, None)
        .expect("refresh works while the user is active");

    let path = format!("/scim/v2/Users/{}", user.id().as_uuid());
    let request = scim_request(method, &path, &realm, &token)
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, answer) = send(&rig.app, request).await;

    assert_eq!(status, StatusCode::OK, "{method} {body}: {answer}");
    assert_eq!(answer["active"], false, "{method} {body}");
    let stored = rig
        .identity
        .get_user(&realm, user.id())
        .expect("read user")
        .expect("user exists");
    assert_eq!(stored.status(), UserStatus::Disabled);
    assert!(
        rig.identity
            .get_session(&realm, session.id())
            .expect("read session")
            .is_none(),
        "the session must end with the account"
    );
    rig.identity
        .refresh_tokens(&realm, tokens.refresh_token(), None, None)
        .expect_err("the refresh token must end with the account");
}

#[tokio::test]
async fn a_patch_with_active_as_text_disables_the_user_and_ends_the_session() {
    for text in ["False", "false"] {
        deactivated_by(
            "PATCH",
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "Replace", "path": "active", "value": text}]
            }),
        )
        .await;
    }
    deactivated_by(
        "PATCH",
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "Replace", "value": {"active": "False"}}]
        }),
    )
    .await;
}

#[tokio::test]
async fn active_as_any_other_text_is_refused_and_changes_nothing() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let post = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(
            json!({"userName": "stay@example.com", "displayName": "Stay"}).to_string(),
        ))
        .unwrap();
    let (_, created) = send(&rig.app, post).await;
    let user_url = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());

    for value in [json!("no"), json!(""), json!(0), json!(null)] {
        let patch = scim_request("PATCH", &user_url, &realm, &token)
            .body(Body::from(
                json!({"Operations": [{"op": "replace", "path": "active", "value": value}]})
                    .to_string(),
            ))
            .unwrap();
        let (status, answer) = send(&rig.app, patch).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(answer["scimType"], "invalidValue", "{value}");
    }

    let get = scim_request("GET", &user_url, &realm, &token)
        .body(Body::empty())
        .unwrap();
    let (_, answer) = send(&rig.app, get).await;
    assert_eq!(answer["active"], true);
}

#[tokio::test]
async fn a_put_with_active_as_text_disables_the_user_and_ends_the_session() {
    deactivated_by(
        "PUT",
        json!({"userName": "leaver@example.com", "active": "False"}),
    )
    .await;
}

#[tokio::test]
async fn users_delete_cascades_and_returns_204() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let post = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(
            json!({
                "userName": "alice@example.com",
                "externalId": "okta-delete",
                "name": {"givenName": "Alice", "familyName": "Example"}
            })
            .to_string(),
        ))
        .unwrap();
    let (_, created) = send(&rig.app, post).await;
    let id = created["id"].as_str().unwrap();

    let del = scim_request("DELETE", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .body(Body::empty())
        .unwrap();
    let resp = rig.app.clone().oneshot(del).await.expect("delete");
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let repost = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(
            json!({
                "userName": "alice2@example.com",
                "externalId": "okta-delete",
                "name": {"givenName": "Alice", "familyName": "Example"}
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _) = send(&rig.app, repost).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn users_list_supports_filter_and_pagination() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    for i in 0..5 {
        let post = scim_request("POST", "/scim/v2/Users", &realm, &token)
            .body(Body::from(
                json!({
                    "userName": format!("u{i}@example.com"),
                    "name": {"givenName": "U", "familyName": format!("{i}")}
                })
                .to_string(),
            ))
            .unwrap();
        let (status, _) = send(&rig.app, post).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let filter: String =
        form_urlencoded::byte_serialize(r#"userName eq "u2@example.com""#.as_bytes()).collect();
    let get = scim_request(
        "GET",
        &format!("/scim/v2/Users?filter={filter}"),
        &realm,
        &token,
    )
    .body(Body::empty())
    .unwrap();
    let (status, body) = send(&rig.app, get).await;
    assert_eq!(status, StatusCode::OK);
    let resources = body["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0]["userName"], "u2@example.com");
}

#[tokio::test]
async fn groups_post_creates_organization_and_members() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);

    let user_post = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(
            json!({
                "userName": "m@example.com",
                "name": {"givenName": "M", "familyName": "One"}
            })
            .to_string(),
        ))
        .unwrap();
    let (_, created_user) = send(&rig.app, user_post).await;
    let user_id = created_user["id"].as_str().unwrap().to_string();

    let gpost = scim_request("POST", "/scim/v2/Groups", &realm, &token)
        .body(Body::from(
            json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "displayName": "Engineering",
                "externalId": "okta-eng",
                "members": [{"value": user_id}]
            })
            .to_string(),
        ))
        .unwrap();
    let (status, body) = send(&rig.app, gpost).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["displayName"], "Engineering");
    assert_eq!(body["externalId"], "okta-eng");
    let members = body["members"].as_array().unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0]["value"], user_id);
}

#[tokio::test]
async fn groups_patch_renames_group_and_adds_member() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);

    let u1_post = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(
            json!({
                "userName": "first@example.com",
                "name": {"givenName": "First", "familyName": "User"}
            })
            .to_string(),
        ))
        .unwrap();
    let (_, u1) = send(&rig.app, u1_post).await;
    let u1_id = u1["id"].as_str().unwrap().to_string();

    let u2_post = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(
            json!({
                "userName": "second@example.com",
                "name": {"givenName": "Second", "familyName": "User"}
            })
            .to_string(),
        ))
        .unwrap();
    let (_, u2) = send(&rig.app, u2_post).await;
    let u2_id = u2["id"].as_str().unwrap().to_string();

    let gpost = scim_request("POST", "/scim/v2/Groups", &realm, &token)
        .body(Body::from(
            json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "displayName": "OldName",
                "members": [{"value": u1_id}]
            })
            .to_string(),
        ))
        .unwrap();
    let (status, gbody) = send(&rig.app, gpost).await;
    assert_eq!(status, StatusCode::CREATED);
    let group_id = gbody["id"].as_str().unwrap().to_string();

    let patch = scim_request(
        "PATCH",
        &format!("/scim/v2/Groups/{group_id}"),
        &realm,
        &token,
    )
    .body(Body::from(
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "displayName", "value": "NewName"},
                {"op": "add", "path": "members", "value": [{"value": u2_id}]}
            ]
        })
        .to_string(),
    ))
    .unwrap();
    let (status, body) = send(&rig.app, patch).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["displayName"], "NewName");
    let member_ids: Vec<&str> = body["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["value"].as_str())
        .collect();
    assert!(
        member_ids.contains(&u1_id.as_str()),
        "original member retained"
    );
    assert!(member_ids.contains(&u2_id.as_str()), "new member added");
}

async fn create_user_with_etag(rig: &Rig, realm: &RealmId, token: &str) -> (String, String) {
    let post = scim_request("POST", "/scim/v2/Users", realm, token)
        .body(Body::from(
            json!({
                "userName": "concurrent@example.com",
                "name": {"givenName": "Con", "familyName": "Current"},
                "active": true
            })
            .to_string(),
        ))
        .unwrap();
    let resp = rig.app.clone().oneshot(post).await.expect("create");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let etag = resp
        .headers()
        .get("etag")
        .expect("etag header on create")
        .to_str()
        .unwrap()
        .to_string();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    (json["id"].as_str().unwrap().to_string(), etag)
}

#[tokio::test]
async fn users_get_returns_etag_header() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let (id, _) = create_user_with_etag(&rig, &realm, &token).await;

    let get = scim_request("GET", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .body(Body::empty())
        .unwrap();
    let resp = rig.app.clone().oneshot(get).await.expect("get");
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers().get("etag").is_some(),
        "GET must carry an ETag for the client's next conditional write"
    );
}

#[tokio::test]
async fn users_put_with_stale_if_match_is_412() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let (id, _) = create_user_with_etag(&rig, &realm, &token).await;

    let put = scim_request("PUT", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .header("if-match", "W/\"1\"")
        .body(Body::from(
            json!({
                "userName": "concurrent@example.com",
                "name": {"givenName": "Con", "familyName": "Renamed"},
                "active": true
            })
            .to_string(),
        ))
        .unwrap();
    let (status, body) = send(&rig.app, put).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body["status"], "412");
    assert_eq!(
        body["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );

    let get = scim_request("GET", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .body(Body::empty())
        .unwrap();
    let (_, after) = send(&rig.app, get).await;
    assert_eq!(after["name"]["familyName"], "Current");
}

#[tokio::test]
async fn users_put_with_current_if_match_succeeds() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let (id, etag) = create_user_with_etag(&rig, &realm, &token).await;

    let put = scim_request("PUT", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .header("if-match", &etag)
        .body(Body::from(
            json!({
                "userName": "concurrent@example.com",
                "name": {"givenName": "Con", "familyName": "Renamed"},
                "active": true
            })
            .to_string(),
        ))
        .unwrap();
    let (status, body) = send(&rig.app, put).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"]["familyName"], "Renamed");
}

#[tokio::test]
async fn users_patch_with_stale_if_match_is_412() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let (id, _) = create_user_with_etag(&rig, &realm, &token).await;

    let patch = scim_request("PATCH", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .header("if-match", "W/\"1\"")
        .body(Body::from(
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "replace", "path": "active", "value": false}]
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _) = send(&rig.app, patch).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn users_delete_with_stale_if_match_is_412_then_current_succeeds() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let (id, etag) = create_user_with_etag(&rig, &realm, &token).await;

    let del_stale = scim_request("DELETE", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .header("if-match", "W/\"1\"")
        .body(Body::empty())
        .unwrap();
    let resp = rig.app.clone().oneshot(del_stale).await.expect("delete");
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);

    let del_ok = scim_request("DELETE", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .header("if-match", &etag)
        .body(Body::empty())
        .unwrap();
    let resp = rig.app.clone().oneshot(del_ok).await.expect("delete");
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn groups_put_with_stale_if_match_is_412() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let gpost = scim_request("POST", "/scim/v2/Groups", &realm, &token)
        .body(Body::from(
            json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "displayName": "Concurrent"
            })
            .to_string(),
        ))
        .unwrap();
    let (status, gbody) = send(&rig.app, gpost).await;
    assert_eq!(status, StatusCode::CREATED);
    let group_id = gbody["id"].as_str().unwrap();

    let put = scim_request(
        "PUT",
        &format!("/scim/v2/Groups/{group_id}"),
        &realm,
        &token,
    )
    .header("if-match", "W/\"1\"")
    .body(Body::from(
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": "Renamed"
        })
        .to_string(),
    ))
    .unwrap();
    let (status, _) = send(&rig.app, put).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn missing_bearer_returns_scim_401() {
    let rig = build_rig();
    let realm = rig
        .identity
        .create_realm(&CreateRealmRequest {
            name: "no-bearer".to_string(),
            config: None,
        })
        .expect("create");
    let req = Request::builder()
        .method("GET")
        .uri("/scim/v2/Users")
        .header("x-realm-id", realm.id().as_uuid().to_string())
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&rig.app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );
}

#[tokio::test]
async fn invalid_filter_returns_scim_400_with_scim_type() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let filter: String =
        form_urlencoded::byte_serialize(r#"emails[type eq "work"].value eq "x""#.as_bytes())
            .collect();
    let req = scim_request(
        "GET",
        &format!("/scim/v2/Users?filter={filter}"),
        &realm,
        &token,
    )
    .body(Body::empty())
    .unwrap();
    let (status, body) = send(&rig.app, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["scimType"], "invalidFilter");
}

fn waiting_account(rig: &Rig, realm: &RealmId, email: &str) -> hearth::core::UserId {
    let current = rig
        .identity
        .get_realm(realm)
        .expect("look up realm")
        .expect("realm exists");
    rig.identity
        .update_realm(
            realm,
            &hearth::identity::UpdateRealmRequest {
                only_from_status: None,
                name: None,
                status: None,
                config: Some(RealmConfig {
                    registration_policy: Some(RegistrationPolicy::Open),
                    ..current.config().clone()
                }),
            },
        )
        .expect("open registration");
    rig.identity
        .register_user(
            realm,
            &RegisterUserRequest {
                email: email.to_string(),
                display_name: "Registrant".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                password: chosen_password(),
                invitation_token: None,
                client_ip: None,
            },
        )
        .expect("register")
        .user_id
}

fn chosen_password() -> hearth::identity::CleartextPassword {
    hearth::identity::CleartextPassword::from_string("a-long-chosen-password-1".to_string())
}

fn password_opens(rig: &Rig, realm: &RealmId, user: &hearth::core::UserId) -> bool {
    match rig
        .identity
        .verify_password(realm, user, &chosen_password())
    {
        Ok(matches) => matches,
        Err(IdentityError::InvalidCredential { .. }) => false,
        Err(e) => panic!("verify password: {e}"),
    }
}

async fn send_scim(rig: &Rig, method: &str, realm: &RealmId, token: &str, id: &str, body: &Value) {
    let request = scim_request(method, &format!("/scim/v2/Users/{id}"), realm, token)
        .body(Body::from(body.to_string()))
        .expect("request");
    let (status, answer) = send(&rig.app, request).await;
    assert_eq!(status, StatusCode::OK, "{method} {body}: {answer}");
}

fn set_active(active: impl Into<Value>) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{"op": "replace", "path": "active", "value": active.into()}]
    })
}

#[tokio::test]
async fn a_waiting_account_that_the_directory_activates_loses_the_password_set_before() {
    use hearth_test_support::connector::{register_connector, ISSUER};
    let email = "new@corp.example";
    let put = json!({"userName": email, "name": {"givenName": "New", "familyName": "Hire"}});
    let mut put_active = put;
    put_active["active"] = json!(true);
    let mut put_active_text = put_active.clone();
    put_active_text["active"] = json!("True");
    let cases = [
        vec![("PUT", put_active)],
        vec![("PUT", put_active_text)],
        vec![("PATCH", set_active(true))],
        vec![("PATCH", set_active("True"))],
        vec![("PATCH", set_active(false)), ("PATCH", set_active(true))],
    ];
    for requests in cases {
        let rig = build_rig();
        let (realm, token) = setup_admin(&rig);
        let user = waiting_account(&rig, &realm, email);
        assert!(password_opens(&rig, &realm, &user), "before activation");
        let provider = register_connector(rig.identity.as_ref(), &realm);
        rig.identity
            .link_external_identity(&realm, &user, &provider, ISSUER, "ext-registrant")
            .expect("link");

        let id = user.as_uuid().to_string();
        for (method, body) in &requests {
            send_scim(&rig, method, &realm, &token, &id, body).await;
        }

        let account = rig
            .identity
            .get_user(&realm, &user)
            .expect("look up user")
            .expect("user exists");
        assert_eq!(account.status(), UserStatus::Active, "{requests:?}");
        assert!(
            !password_opens(&rig, &realm, &user),
            "nobody showed that who chose this password owns the address: {requests:?}"
        );
        assert_eq!(
            rig.identity
                .find_user_by_external_identity(&realm, &provider, "ext-registrant")
                .expect("look up link"),
            None,
            "nor who linked this provider: {requests:?}"
        );

        let reset = rig
            .identity
            .request_password_reset(&realm, email)
            .expect("request reset")
            .expect("the owner of the address gets a link");
        rig.identity
            .reset_password_with_token(&realm, &reset, &chosen_password())
            .expect("the owner sets a password");
        assert!(password_opens(&rig, &realm, &user));
    }
}

#[tokio::test]
async fn a_directory_that_creates_an_address_that_waits_changes_nothing() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let email = "new@corp.example";
    let user = waiting_account(&rig, &realm, email);
    for active in [json!(true), json!("True")] {
        let post = scim_request("POST", "/scim/v2/Users", &realm, &token)
            .body(Body::from(
                json!({
                    "userName": email,
                    "name": {"givenName": "New", "familyName": "Hire"},
                    "active": active,
                })
                .to_string(),
            ))
            .expect("request");
        let (status, _) = send(&rig.app, post).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
    let account = rig
        .identity
        .get_user(&realm, &user)
        .expect("look up user")
        .expect("user exists");
    assert_eq!(account.status(), UserStatus::PendingVerification);
}

#[tokio::test]
async fn an_account_that_never_waited_keeps_its_password_when_switched_off_and_on() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let (id, _) = create_user_with_etag(&rig, &realm, &token).await;
    let user = hearth::core::UserId::new(id.parse().expect("uuid"));
    rig.identity
        .set_password(&realm, &user, &chosen_password())
        .expect("set password");

    send_scim(&rig, "PATCH", &realm, &token, &id, &set_active(false)).await;
    send_scim(&rig, "PATCH", &realm, &token, &id, &set_active(true)).await;

    assert!(password_opens(&rig, &realm, &user));
}

#[tokio::test]
async fn a_directory_write_that_does_not_activate_leaves_the_waiting_account_as_it_is() {
    let rig = build_rig();
    let (realm, token) = setup_admin(&rig);
    let user = waiting_account(&rig, &realm, "new@corp.example");
    let id = user.as_uuid().to_string();
    let stored = || {
        let account = rig.identity.get_user(&realm, &user).expect("look up user");
        account.expect("user exists").status()
    };

    let put = json!({"userName": "new@corp.example", "name": {"givenName": "New"}});
    send_scim(&rig, "PUT", &realm, &token, &id, &put).await;
    assert_eq!(stored(), UserStatus::PendingVerification);
    assert!(password_opens(&rig, &realm, &user), "PUT without `active`");

    let colleague =
        json!({"userName": "other@corp.example", "externalId": "taken", "active": true});
    let post = scim_request("POST", "/scim/v2/Users", &realm, &token)
        .body(Body::from(colleague.to_string()))
        .expect("request");
    assert_eq!(send(&rig.app, post).await.0, StatusCode::CREATED);

    let mut activate = put;
    activate["externalId"] = json!("taken");
    activate["active"] = json!(true);
    let request = scim_request("PUT", &format!("/scim/v2/Users/{id}"), &realm, &token)
        .body(Body::from(activate.to_string()))
        .expect("request");
    let (status, answer) = send(&rig.app, request).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(stored(), UserStatus::PendingVerification);
    assert!(
        password_opens(&rig, &realm, &user),
        "a refused activation removes nothing"
    );
}
