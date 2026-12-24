use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Request, StatusCode};
use hearth::core::{OrganizationId, RealmId, UserId};
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, ImportUserRequest, OrganizationConfig, OrganizationRole,
    OrganizationStatus, RealmConfig, SessionContext, TokenIssuanceContext,
    UpdateOrganizationRequest, UpdateRealmRequest, UpdateUserRequest, User, UserStatus,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use hearth_test_support::common::TestHarness;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

const TOKEN: &str = "directory-token-for-this-test-only";

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn id(&self) -> String {
        self.body["id"].as_str().expect("id").to_string()
    }

    fn etag(&self) -> String {
        self.headers[header::ETAG].to_str().expect("etag").into()
    }

    fn members(&self) -> BTreeSet<String> {
        self.body["members"]
            .as_array()
            .map(|all| {
                all.iter()
                    .map(|m| m["value"].as_str().expect("value").to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[track_caller]
    fn refused(&self, status: StatusCode, scim_type: Option<&str>) {
        assert_eq!(self.status, status, "{}", self.body);
        assert_eq!(self.body["scimType"].as_str(), scim_type, "{}", self.body);
        assert_eq!(
            self.body["schemas"][0], "urn:ietf:params:scim:api:messages:2.0:Error",
            "{}",
            self.body
        );
    }

    #[track_caller]
    fn ok(self) -> Self {
        assert!(self.status.is_success(), "{} {}", self.status, self.body);
        self
    }
}

struct Directory {
    h: TestHarness,
    realm: RealmId,
    app: axum::Router,
}

impl Directory {
    async fn new() -> Self {
        let h = TestHarness::in_process().await.expect("harness");
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: "acme".to_string(),
                config: None,
            })
            .expect("realm")
            .id()
            .clone();
        h.rbac().seed_realm(&realm).expect("seed");
        let app = router(Arc::new(AppState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            h.clock_arc(),
        )));
        let directory = Self { h, realm, app };
        directory.set_token(Some(hex::encode(Sha256::digest(TOKEN))));
        directory
    }

    fn set_token(&self, scim_bearer_token_hash: Option<String>) {
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        scim_bearer_token_hash,
                        ..RealmConfig::default()
                    }),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("set the provisioning token");
    }

    async fn send(&self, method: &str, path: &str, extra: &[(&str, &str)], body: Body) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/scim/v2{path}"))
            .header("content-type", "application/scim+json")
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {TOKEN}"));
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).expect("request"))
            .await
            .expect("response");
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, usize::MAX).await.expect("body");
        Answer {
            status: parts.status,
            headers: parts.headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn call(&self, method: &str, path: &str, body: Value) -> Answer {
        self.send(method, path, &[], Body::from(body.to_string()))
            .await
    }

    async fn get(&self, path: &str) -> Answer {
        self.send("GET", path, &[], Body::empty()).await.ok()
    }

    async fn patch(&self, path: &str, operations: Value) -> Answer {
        self.call(
            "PATCH",
            path,
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": operations
            }),
        )
        .await
    }

    async fn found(&self, collection: &str, filter: &str) -> u64 {
        let encoded = filter.bytes().fold(String::new(), |mut out, byte| {
            write!(out, "%{byte:02X}").expect("write to a string");
            out
        });
        self.get(&format!("/{collection}?filter={encoded}"))
            .await
            .body["totalResults"]
            .as_u64()
            .expect("totalResults")
    }

    async fn user(&self, address: &str) -> String {
        self.call(
            "POST",
            "/Users",
            json!({
                "userName": address,
                "name": {"givenName": "Alice", "familyName": "Example"},
                "emails": [{"value": address, "primary": true, "type": "work"}]
            }),
        )
        .await
        .ok()
        .id()
    }

    async fn group(&self, name: &str, members: &[&str]) -> String {
        self.call("POST", "/Groups", group(name, members))
            .await
            .ok()
            .id()
    }

    fn stored(&self, id: &str) -> User {
        self.h
            .identity()
            .get_user(&self.realm, &user_id(id))
            .expect("read")
            .expect("user exists")
    }

    fn set_status(&self, id: &str, status: UserStatus) {
        self.h
            .identity()
            .update_user(
                &self.realm,
                &user_id(id),
                &UpdateUserRequest {
                    status: Some(status),
                    ..UpdateUserRequest::default()
                },
            )
            .expect("set status");
    }

    fn change_group(&self, id: &str, request: &UpdateOrganizationRequest) {
        self.h
            .identity()
            .update_organization(&self.realm, &org_id(id), request)
            .expect("change the organization");
    }

    fn limit_members(&self, id: &str, max: u32) {
        self.change_group(
            id,
            &UpdateOrganizationRequest {
                config: Some(OrganizationConfig {
                    max_members: Some(max),
                    ..OrganizationConfig::default()
                }),
                ..UpdateOrganizationRequest::default()
            },
        );
    }

    fn make_realm_admin(&self, id: &str) {
        let role = self
            .h
            .rbac()
            .get_role_by_name(&self.realm, "realm.admin")
            .expect("lookup")
            .expect("seeded role");
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject: Subject::User(user_id(id)),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");
    }
}

fn user_id(id: &str) -> UserId {
    UserId::new(id.parse().expect("uuid"))
}

fn org_id(id: &str) -> OrganizationId {
    OrganizationId::new(id.parse().expect("uuid"))
}

fn group(name: &str, members: &[&str]) -> Value {
    let members: Vec<Value> = members.iter().map(|id| json!({"value": id})).collect();
    json!({"displayName": name, "members": members})
}

fn ids(all: &[&str]) -> BTreeSet<String> {
    all.iter().map(ToString::to_string).collect()
}

#[tokio::test]
async fn a_change_that_does_not_name_active_keeps_the_status() {
    let d = Directory::new().await;
    for (n, status) in [UserStatus::Disabled, UserStatus::PendingVerification]
        .into_iter()
        .enumerate()
    {
        let address = format!("user{n}@example.com");
        let id = d.user(&address).await;
        d.set_status(&id, status);

        d.patch(
            &format!("/Users/{id}"),
            json!([{"op": "replace", "path": "displayName", "value": "Renamed"}]),
        )
        .await
        .ok();
        assert_eq!(d.stored(&id).status(), status, "PATCH");
        assert_eq!(d.stored(&id).display_name(), "Renamed");

        d.call(
            "PUT",
            &format!("/Users/{id}"),
            json!({"userName": address, "displayName": "Again"}),
        )
        .await
        .ok();
        assert_eq!(d.stored(&id).status(), status, "PUT");
        assert_eq!(d.stored(&id).display_name(), "Again");
    }
}

#[tokio::test]
async fn a_switch_off_works_however_the_directory_spells_it() {
    const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
    let d = Directory::new().await;
    let address = "alice@example.com";
    let id = d.user(address).await;
    let path = format!("/Users/{id}");
    let urn_path = format!("{USER}:active");
    for (method, body) in [
        ("PUT", json!({"userName": address, "Active": false})),
        ("PUT", json!({"USERNAME": address, "active": "False"})),
        (
            "PUT",
            json!({"userName": address, urn_path.as_str(): false}),
        ),
        ("PUT", json!({"userName": address, USER: {"active": false}})),
        (
            "PUT",
            json!({"userName": address, "active": false,
                   "Emails": [{"Value": address, "Primary": "True"}]}),
        ),
        (
            "PATCH",
            json!({"operations": [{"Op": "Replace", "Path": "Active", "Value": "False"}]}),
        ),
        (
            "PATCH",
            json!({"Operations": [{"op": "replace", "path": urn_path, "value": false}]}),
        ),
        (
            "PATCH",
            json!({"Operations": [{"op": "replace", "value": {urn_path.as_str(): false}}]}),
        ),
    ] {
        d.set_status(&id, UserStatus::Active);
        let answer = d.call(method, &path, body.clone()).await;
        assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        assert_eq!(d.stored(&id).status(), UserStatus::Disabled, "{body}");
    }

    d.set_status(&id, UserStatus::Active);
    let twice = json!({"userName": address, "active": true, "Active": false});
    d.call("PUT", &path, twice)
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidSyntax"));

    let created = json!({"userName": "bob@example.com", "active": "False"});
    let bob = d.call("POST", "/Users", created).await.ok().id();
    assert_eq!(d.stored(&bob).status(), UserStatus::Disabled);
}

#[tokio::test]
async fn a_user_name_change_moves_the_login_address() {
    let d = Directory::new().await;
    let id = d.user("old@example.com").await;

    let answer = d
        .patch(
            &format!("/Users/{id}"),
            json!([{"op": "replace", "path": "userName", "value": "new@example.com"}]),
        )
        .await
        .ok();

    assert_eq!(answer.body["userName"], "new@example.com");
    assert_eq!(answer.body["emails"][0]["value"], "new@example.com");
    assert_eq!(d.stored(&id).email(), "new@example.com");
    assert_eq!(
        d.found("Users", r#"userName eq "new@example.com""#).await,
        1
    );
    assert_eq!(
        d.found("Users", r#"userName eq "old@example.com""#).await,
        0
    );
}

#[tokio::test]
async fn a_user_name_that_differs_from_the_primary_email_is_refused() {
    let d = Directory::new().await;
    let two_addresses = json!({
        "userName": "alice@login.example.com",
        "displayName": "Alice",
        "emails": [{"value": "alice@example.com", "primary": true}]
    });
    d.call("POST", "/Users", two_addresses.clone())
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidValue"));
    for address in ["alice@login.example.com", "alice@example.com"] {
        let filter = format!(r#"userName eq "{address}""#);
        assert_eq!(d.found("Users", &filter).await, 0);
    }

    let id = d.user("alice@example.com").await;
    d.call("PUT", &format!("/Users/{id}"), two_addresses)
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidValue"));
    d.patch(
        &format!("/Users/{id}"),
        json!([
            {"op": "replace", "path": "userName", "value": "one@example.com"},
            {"op": "replace", "path": "emails", "value": [{"value": "two@example.com"}]}
        ]),
    )
    .await
    .refused(StatusCode::BAD_REQUEST, Some("invalidValue"));
    assert_eq!(d.stored(&id).email(), "alice@example.com");

    d.call(
        "PUT",
        &format!("/Users/{id}"),
        json!({
            "userName": "Alice@Example.com",
            "emails": [
                {"value": "alice@home.example", "type": "home"},
                {"value": "alice@example.com", "type": "work"}
            ]
        }),
    )
    .await
    .ok();
    assert_eq!(d.stored(&id).email(), "alice@example.com");
}

#[tokio::test]
async fn a_second_email_address_is_refused_and_the_login_address_stays() {
    let d = Directory::new().await;
    let id = d.user("alice@example.com").await;
    let path = format!("/Users/{id}");

    for add in [
        json!([{"op": "add", "path": "emails", "value": [{"value": "a@home.example", "type": "home"}]}]),
        json!([{"op": "add", "value": {"emails": [{"value": "a@home.example"}]}}]),
        json!([{"op": "add", "path": "emails[type eq \"home\"].value", "value": "a@home.example"}]),
        json!([{"op": "replace", "path": "emails", "value": [
            {"value": "a@home.example"}, {"value": "b@home.example"}
        ]}]),
        json!([{"op": "replace", "path": "emails", "value": [
            {"value": "alice@example.com"}, {"value": "b@home.example"}
        ]}]),
        json!([{"op": "replace", "path": "emails", "value": [
            {"value": "a@home.example", "primary": true}, {"value": "b@home.example", "primary": true}
        ]}]),
        json!([{"op": "remove", "path": "emails"}]),
        json!([{"op": "remove", "path": "userName"}]),
    ] {
        let answer = d.patch(&path, add.clone()).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{add}");
        assert_eq!(d.stored(&id).email(), "alice@example.com", "{add}");
    }

    d.patch(
        &path,
        json!([{"op": "add", "path": "emails", "value": [{"value": "alice@example.com"}]}]),
    )
    .await
    .ok();
    assert_eq!(d.stored(&id).email(), "alice@example.com");

    d.patch(
        &path,
        json!([{"op": "replace", "path": "emails[type eq \"work\"].value", "value": "al@example.com"}]),
    )
    .await
    .ok();
    assert_eq!(d.stored(&id).email(), "al@example.com");
}

#[tokio::test]
async fn a_change_of_one_name_part_keeps_the_other() {
    let d = Directory::new().await;
    let id = d.user("alice@example.com").await;

    for operation in [
        json!([{"op": "replace", "path": "name", "value": {"givenName": "Al"}}]),
        json!([{"op": "replace", "value": {"name": {"givenName": "Al"}}}]),
    ] {
        let answer = d.patch(&format!("/Users/{id}"), operation).await.ok();
        assert_eq!(answer.body["name"]["givenName"], "Al");
        assert_eq!(answer.body["name"]["familyName"], "Example");
    }
}

#[tokio::test]
async fn a_refused_create_leaves_nothing_behind() {
    let d = Directory::new().await;
    let mut user = json!({
        "userName": "alice@example.com", "displayName": "Alice", "externalId": ""
    });
    d.call("POST", "/Users", user.clone())
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidValue"));
    user["externalId"] = json!("idp-1");
    d.call("POST", "/Users", user).await.ok();

    let mut team = group("Engineering", &[]);
    team["externalId"] = json!("");
    d.call("POST", "/Groups", team.clone())
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidValue"));
    assert_eq!(d.get("/Groups").await.body["totalResults"], 0);
    team["externalId"] = json!("idp-group-1");
    d.call("POST", "/Groups", team).await.ok();
}

#[tokio::test]
async fn an_update_with_a_taken_external_id_changes_nothing() {
    let d = Directory::new().await;
    let first = d.user("first@example.com").await;
    let second = d.user("second@example.com").await;
    let taken = json!([{"op": "add", "path": "externalId", "value": "idp-1"}]);
    d.patch(&format!("/Users/{first}"), taken).await.ok();

    d.call(
        "PUT",
        &format!("/Users/{second}"),
        json!({
            "userName": "moved@example.com",
            "displayName": "Changed",
            "externalId": "idp-1",
            "active": false
        }),
    )
    .await
    .refused(StatusCode::CONFLICT, Some("uniqueness"));

    let stored = d.stored(&second);
    assert_eq!(stored.email(), "second@example.com");
    assert_eq!(stored.display_name(), "Alice Example");
    assert_eq!(stored.status(), UserStatus::Active);

    let one = d.group("One", &[]).await;
    let two = d.group("Two", &[]).await;
    let mut body = group("One", &[]);
    body["externalId"] = json!("idp-group-1");
    d.call("PUT", &format!("/Groups/{one}"), body.clone())
        .await
        .ok();
    body["displayName"] = json!("Changed");
    d.call("PUT", &format!("/Groups/{two}"), body)
        .await
        .refused(StatusCode::CONFLICT, Some("uniqueness"));
    let unchanged = d.get(&format!("/Groups/{two}")).await;
    assert_eq!(unchanged.body["displayName"], "Two");
}

#[tokio::test]
async fn a_request_that_asks_for_nothing_readable_gets_a_scim_error() {
    let d = Directory::new().await;
    let id = d.user("alice@example.com").await;
    let path = format!("/Users/{id}");

    d.send("PATCH", &path, &[], Body::from("{not json"))
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidSyntax"));
    d.call("PUT", &path, json!({"displayName": "No user name"}))
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidSyntax"));
    let misspelled = json!({"Operation": [{"op": "replace", "path": "active", "value": false}]});
    d.call("PATCH", &path, misspelled)
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidSyntax"));
    d.patch(&path, json!([{"op": "remove", "value": {"active": true}}]))
        .await
        .refused(StatusCode::BAD_REQUEST, Some("noTarget"));
    assert_eq!(d.stored(&id).status(), UserStatus::Active);
}

#[tokio::test]
async fn a_person_deleted_by_the_directory_can_be_hired_again() {
    let d = Directory::new().await;
    let first = d.user("alice@example.com").await;
    d.call("DELETE", &format!("/Users/{first}"), Value::Null)
        .await
        .ok();

    let refused = d.h.identity().create_user(
        &d.realm,
        &CreateUserRequest {
            email: "alice@example.com".to_string(),
            display_name: "Somebody else".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        },
    );
    assert!(
        matches!(refused, Err(hearth::identity::IdentityError::EmailReserved)),
        "the address stays reserved for everyone but the directory"
    );

    let second = d.user("alice@example.com").await;
    assert_ne!(first, second);
}

#[tokio::test]
async fn a_group_add_without_a_path_keeps_the_members() {
    let d = Directory::new().await;
    let (a, b, c) = (
        d.user("a@example.com").await,
        d.user("b@example.com").await,
        d.user("c@example.com").await,
    );
    let path = format!("/Groups/{}", d.group("Team", &[&a, &b]).await);

    let added = d
        .patch(
            &path,
            json!([{"op": "add", "value": {"members": [{"value": c}]}}]),
        )
        .await
        .ok();
    assert_eq!(added.members(), ids(&[&a, &b, &c]));

    d.patch(
        &path,
        json!([{"op": "remove", "value": {"members": [{"value": c}]}}]),
    )
    .await
    .refused(StatusCode::BAD_REQUEST, Some("noTarget"));
    d.patch(
        &path,
        json!([{"op": "remove", "path": "members", "value": []}]),
    )
    .await
    .ok();
    assert_eq!(d.get(&path).await.members(), ids(&[&a, &b, &c]));

    d.patch(&path, json!([{"op": "remove", "path": "members"}]))
        .await
        .ok();
    assert!(d.get(&path).await.members().is_empty());
}

#[tokio::test]
async fn the_group_changes_okta_sends_are_carried_out() {
    let d = Directory::new().await;
    let (a, b) = (d.user("a@example.com").await, d.user("b@example.com").await);
    let id = d.group("Team", &[&a, &b]).await;
    let path = format!("/Groups/{id}");

    let selector = format!("members[value eq \"{}\"]", a.to_uppercase());
    let removed = d
        .patch(&path, json!([{"op": "remove", "path": selector}]))
        .await
        .ok();
    assert_eq!(removed.members(), ids(&[&b]));

    let renamed = d
        .patch(
            &path,
            json!([{"op": "replace", "value": {"id": id, "displayName": "Crew"}}]),
        )
        .await
        .ok();
    assert_eq!(renamed.body["displayName"], "Crew");
    assert_eq!(renamed.members(), ids(&[&b]));

    d.patch(
        &path,
        json!([{"op": "replace", "value": {"id": a, "displayName": "Other"}}]),
    )
    .await
    .refused(StatusCode::BAD_REQUEST, Some("mutability"));
    d.patch(
        &path,
        json!([{"op": "remove", "path": "members[display eq \"Alice\"]"}]),
    )
    .await
    .refused(StatusCode::BAD_REQUEST, Some("invalidPath"));
    let after = d.get(&path).await;
    assert_eq!(after.body["displayName"], "Crew");
    assert_eq!(after.members(), ids(&[&b]));
}

#[tokio::test]
async fn removing_an_organization_administrator_is_refused_out_loud() {
    let d = Directory::new().await;
    let (lead, member) = (
        d.user("lead@example.com").await,
        d.user("member@example.com").await,
    );
    let id = d.group("Team", &[&lead, &member]).await;
    let path = format!("/Groups/{id}");
    d.h.identity()
        .update_member_role(
            &d.realm,
            &org_id(&id),
            &user_id(&lead),
            OrganizationRole::Admin,
        )
        .expect("promote");

    d.call("PUT", &path, group("Renamed", &[]))
        .await
        .refused(StatusCode::FORBIDDEN, None);
    d.patch(
        &path,
        json!([
            {"op": "replace", "path": "displayName", "value": "Renamed"},
            {"op": "remove", "path": "members", "value": [{"value": lead}, {"value": member}]}
        ]),
    )
    .await
    .refused(StatusCode::FORBIDDEN, None);

    let after = d.get(&path).await;
    assert_eq!(after.body["displayName"], "Team");
    assert_eq!(after.members(), ids(&[&lead, &member]));

    d.call("PUT", &path, group("Renamed", &[&lead])).await.ok();
    assert_eq!(d.get(&path).await.members(), ids(&[&lead]));
}

#[tokio::test]
async fn an_administrator_the_directory_could_not_remove_is_not_added() {
    let d = Directory::new().await;
    let boss = d.user("boss@example.com").await;
    let path = format!("/Groups/{}", d.group("Team", &[]).await);
    d.make_realm_admin(&boss);

    d.patch(
        &path,
        json!([{"op": "add", "path": "members", "value": [{"value": boss}]}]),
    )
    .await
    .refused(StatusCode::FORBIDDEN, None);
    d.call("POST", "/Groups", group("Another", &[&boss]))
        .await
        .refused(StatusCode::FORBIDDEN, None);
    assert!(d.get(&path).await.members().is_empty());
    assert_eq!(d.get("/Groups").await.body["totalResults"], 1);
}

#[tokio::test]
async fn a_member_change_gives_the_group_a_new_version() {
    let d = Directory::new().await;
    let (a, b) = (d.user("a@example.com").await, d.user("b@example.com").await);
    let path = format!("/Groups/{}", d.group("Team", &[&a]).await);
    let before = d.get(&path).await.etag();

    let added = d
        .patch(
            &path,
            json!([{"op": "add", "path": "members", "value": [{"value": b}]}]),
        )
        .await
        .ok();
    assert_ne!(added.etag(), before);

    let stale = d
        .send(
            "PUT",
            &path,
            &[("if-match", &before)],
            Body::from(group("Team", &[&a]).to_string()),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(d.get(&path).await.members(), ids(&[&a, &b]));

    d.send(
        "PUT",
        &path,
        &[("if-match", &added.etag())],
        Body::from(group("Team", &[&a]).to_string()),
    )
    .await
    .ok();
    assert_eq!(d.get(&path).await.members(), ids(&[&a]));
}

#[tokio::test]
async fn the_version_a_create_answers_is_the_current_one() {
    let d = Directory::new().await;
    let a = d.user("a@example.com").await;
    let created = d.call("POST", "/Groups", group("Team", &[&a])).await.ok();
    let read = d.get(&format!("/Groups/{}", created.id())).await;
    assert_eq!(created.etag(), read.etag());
    assert_eq!(created.members(), ids(&[&a]));
}

#[tokio::test]
async fn a_filter_finds_text_in_any_script() {
    let d = Directory::new().await;
    d.group("Équipe 開発", &[]).await;
    for filter in [
        r#"displayName eq "Équipe 開発""#,
        r#"displayName eq "équipe 開発""#,
        r#"displayName eq "\u00c9quipe 開発""#,
        r#"displayName sw "Équipe""#,
    ] {
        assert_eq!(d.found("Groups", filter).await, 1, "{filter}");
    }
    assert_eq!(
        d.found("Groups", r#"displayName ne "Équipe 開発""#).await,
        0
    );
    d.send(
        "GET",
        "/Groups?filter=displayName%20eq%20%22%5Cq%22",
        &[],
        Body::empty(),
    )
    .await
    .refused(StatusCode::BAD_REQUEST, Some("invalidFilter"));
}

#[tokio::test]
async fn a_group_can_have_any_name_and_be_created_again() {
    let d = Directory::new().await;
    let long = format!("{} team", "a".repeat(62));
    for name in ["Engineering", "開発", "Q", "!!!", long.as_str()] {
        for attempt in 1..=3 {
            let id = d.group(name, &[]).await;
            let shown = d.get(&format!("/Groups/{id}")).await;
            assert_eq!(shown.body["displayName"], name, "attempt {attempt}");
            d.call("DELETE", &format!("/Groups/{id}"), Value::Null)
                .await
                .ok();
        }
    }
}

#[tokio::test]
async fn leaving_a_group_ends_the_access_it_gave() {
    let d = Directory::new().await;
    let id = d.user("a@example.com").await;
    let team = d.group("Team", &[&id]).await;
    let user = user_id(&id);
    let session =
        d.h.identity()
            .create_session(&d.realm, &user, &SessionContext::default())
            .expect("session");
    let context = TokenIssuanceContext {
        oid: Some(org_id(&team).as_uuid().to_string()),
        ..TokenIssuanceContext::default()
    };
    let tokens =
        d.h.identity()
            .issue_tokens_with_context(&d.realm, &user, session.id(), &context)
            .expect("tokens for the group");
    let tokens =
        d.h.identity()
            .refresh_tokens(&d.realm, tokens.refresh_token(), None, None)
            .expect("refresh works for a member");

    let selector = format!("members[value eq \"{id}\"]");
    d.patch(
        &format!("/Groups/{team}"),
        json!([{"op": "remove", "path": selector}]),
    )
    .await
    .ok();

    d.h.identity()
        .refresh_tokens(&d.realm, tokens.refresh_token(), None, None)
        .expect_err("the refresh token for the group must stop working");
}

#[tokio::test]
async fn a_group_over_its_member_limit_is_refused_before_anything_is_stored() {
    let d = Directory::new().await;
    let users = [
        d.user("a@example.com").await,
        d.user("b@example.com").await,
        d.user("c@example.com").await,
    ];
    let [a, b, c] = &users;
    let id = d.group("Team", &[a]).await;
    let path = format!("/Groups/{id}");
    d.limit_members(&id, 2);

    d.call("PUT", &path, group("Renamed", &[a, b, c]))
        .await
        .refused(StatusCode::FORBIDDEN, None);
    let after = d.get(&path).await;
    assert_eq!(after.body["displayName"], "Team");
    assert_eq!(after.members(), ids(&[a]));

    d.call("PUT", &path, group("Team", &[a, b])).await.ok();
    d.call("PUT", &path, group("Team", &[a, c])).await.ok();
    assert_eq!(
        d.get(&path).await.members(),
        ids(&[a, c]),
        "a member of a full group can be exchanged"
    );
}

#[tokio::test]
async fn a_suspended_group_takes_no_members_and_no_part_of_the_request() {
    let d = Directory::new().await;
    let (a, b) = (d.user("a@example.com").await, d.user("b@example.com").await);
    let id = d.group("Team", &[&a]).await;
    let path = format!("/Groups/{id}");
    d.change_group(
        &id,
        &UpdateOrganizationRequest {
            status: Some(OrganizationStatus::Suspended),
            ..UpdateOrganizationRequest::default()
        },
    );

    d.call("PUT", &path, group("Renamed", &[&b]))
        .await
        .refused(StatusCode::FORBIDDEN, None);
    let after = d.get(&path).await;
    assert_eq!(after.body["displayName"], "Team");
    assert_eq!(after.members(), ids(&[&a]));
}

#[tokio::test]
async fn meta_in_a_request_is_ignored() {
    let d = Directory::new().await;
    let mut body = json!({
        "userName": "a@example.com",
        "meta": {"resourceType": "User"}
    });
    let id = d.call("POST", "/Users", body.clone()).await.ok().id();
    body["meta"] = json!({"version": 3});
    d.call("PUT", &format!("/Users/{id}"), body).await.ok();

    let mut body = group("Team", &[]);
    body["meta"] = json!({"resourceType": "Group"});
    let id = d.call("POST", "/Groups", body.clone()).await.ok().id();
    d.call("PUT", &format!("/Groups/{id}"), body).await.ok();
}

#[tokio::test]
async fn a_replace_without_display_name_keeps_it_and_two_primary_addresses_are_refused() {
    let d = Directory::new().await;
    let id = d.user("alice@example.com").await;
    let path = format!("/Users/{id}");

    d.call("PUT", &path, json!({"userName": "alice@example.com"}))
        .await
        .ok();
    assert_eq!(d.stored(&id).display_name(), "Alice Example");

    d.call(
        "PUT",
        &path,
        json!({"userName": "alice@example.com", "emails": [
            {"value": "alice@example.com", "primary": true},
            {"value": "other@example.com", "primary": true}
        ]}),
    )
    .await
    .refused(StatusCode::BAD_REQUEST, Some("invalidValue"));
}

#[tokio::test]
async fn a_group_change_larger_than_one_step_is_carried_out() {
    let d = Directory::new().await;
    let requests: Vec<ImportUserRequest> = (0..1_201)
        .map(|n| ImportUserRequest {
            id: None,
            email: format!("user{n}@example.com"),
            display_name: format!("User {n}"),
            first_name: String::new(),
            last_name: String::new(),
            status: UserStatus::Active,
            credential: None,
            attributes: BTreeMap::new(),
            restored: None,
        })
        .collect();
    let users: Vec<String> =
        d.h.identity()
            .import_users(
                &d.realm,
                &requests,
                &hearth::audit::AuditContext {
                    actor: hearth::audit::Actor::System,
                    metadata: None,
                },
            )
            .into_iter()
            .map(|user| user.expect("import").id().as_uuid().to_string())
            .collect();
    let all: Vec<&str> = users.iter().map(String::as_str).collect();
    let path = format!("/Groups/{}", d.group("Team", &all).await);
    assert_eq!(d.get(&path).await.members(), ids(&all));

    d.call("PUT", &path, group("Team", &all[..1])).await.ok();
    assert_eq!(d.get(&path).await.members(), ids(&all[..1]));
}

#[tokio::test]
async fn of_several_replacements_at_once_one_wins_as_a_whole() {
    let d = Directory::new().await;
    let mut lists = Vec::new();
    for i in 0..6 {
        let first = d.user(&format!("a{i}@example.com")).await;
        lists.push([first, d.user(&format!("b{i}@example.com")).await]);
    }
    let lists: Vec<[&str; 2]> = lists
        .iter()
        .map(|[a, b]| [a.as_str(), b.as_str()])
        .collect();
    let path = format!("/Groups/{}", d.group("Team", &[]).await);
    let put = |i: usize| d.call("PUT", &path, group("Team", &lists[i]));
    for round in 0..10 {
        let answers = tokio::join!(put(0), put(1), put(2), put(3), put(4), put(5));
        for answer in <[Answer; 6]>::from(answers) {
            answer.ok();
        }
        let members = d.get(&path).await.ok().members();
        assert!(
            lists.iter().any(|list| members == ids(list)),
            "round {round}: the lists are mixed: {members:?}"
        );
    }
}
