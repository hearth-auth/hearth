use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::{CreateUserRequest, SessionContext};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use hearth_test_support::browser::body_text;
use hearth_test_support::common::TestHarness;
use serde_json::{json, Value};
use tower::ServiceExt as _;

struct Api {
    harness: TestHarness,
    realm: RealmId,
    app: axum::Router,
    token: String,
}

impl Api {
    async fn open() -> Self {
        Self::on(TestHarness::in_process().await.expect("harness"))
    }

    fn on(harness: TestHarness) -> Self {
        let realm = harness.create_realm();
        harness.rbac().seed_realm(&realm).expect("seed");
        let state = AppState::new(
            harness.identity_arc(),
            harness.rbac_arc(),
            harness.audit_arc(),
            harness.clock_arc(),
        );
        let mut api = Self {
            app: router(Arc::new(state)),
            token: String::new(),
            harness,
            realm,
        };
        api.token = api.token_with("realm.admin");
        api
    }

    fn user(&self, email: &str) -> UserId {
        let request = CreateUserRequest {
            email: email.to_owned(),
            display_name: "Someone".to_owned(),
            ..CreateUserRequest::default()
        };
        let user = self.harness.identity().create_user(&self.realm, &request);
        user.expect("user").id().clone()
    }

    fn role_id(&self, name: &str) -> hearth::rbac::RoleId {
        let role = self.harness.rbac().get_role_by_name(&self.realm, name);
        role.expect("read").expect("role").id
    }

    fn token_with(&self, role: &str) -> String {
        let user = self.user(&format!("{}@acme.test", uuid::Uuid::new_v4()));
        let assignment = AssignRoleRequest {
            subject: Subject::User(user.clone()),
            role_id: self.role_id(role),
            scope: Scope::Realm,
            assigned_by: None,
        };
        let rbac = self.harness.rbac();
        rbac.assign_role(&self.realm, &assignment).expect("assign");
        let identity = self.harness.identity();
        let session = identity
            .create_session(&self.realm, &user, &SessionContext::default())
            .expect("session");
        identity
            .issue_tokens(&self.realm, &user, session.id())
            .expect("tokens")
            .access_token()
            .to_string()
    }

    async fn call(&self, method: Method, path: &str, body: &str) -> (StatusCode, Value) {
        let token = self.token.clone();
        self.call_as(&token, method, path, body).await
    }

    async fn call_as(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: &str,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("request");
        let answer = self.app.clone().oneshot(request).await.expect("answer");
        let status = answer.status();
        let text = body_text(answer).await;
        if text.is_empty() {
            return (status, Value::Null);
        }
        let json = serde_json::from_str(&text);
        (status, json.unwrap_or_else(|_| panic!("not JSON: {text}")))
    }

    async fn made(&self, path: &str, body: &Value) -> Value {
        let (status, answer) = self.call(Method::POST, path, &body.to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {answer}");
        answer
    }
}

fn text<'a>(answer: &'a Value, field: &str) -> &'a str {
    answer[field]
        .as_str()
        .unwrap_or_else(|| panic!("no {field} in {answer}"))
}

#[tokio::test]
async fn every_refusal_of_the_admin_api_is_json_and_says_what_is_wrong() {
    let api = Api::open().await;
    for (method, path, body, status, says) in [
        (
            Method::POST,
            "/admin/roles",
            r#"{"name":"a","display_name":"A"}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "display_name",
        ),
        (
            Method::POST,
            "/admin/roles",
            "{",
            StatusCode::BAD_REQUEST,
            "JSON",
        ),
        (
            Method::GET,
            "/admin/nothing-here",
            "",
            StatusCode::NOT_FOUND,
            "address",
        ),
        (
            Method::DELETE,
            "/admin/roles",
            "",
            StatusCode::METHOD_NOT_ALLOWED,
            "Method",
        ),
        (
            Method::GET,
            "/admin/users?limit=many",
            "",
            StatusCode::BAD_REQUEST,
            "limit",
        ),
        (
            Method::POST,
            "/admin/users",
            r#"{"email":"no-address","display_name":"A"}"#,
            StatusCode::BAD_REQUEST,
            "email",
        ),
        (
            Method::POST,
            "/admin/organizations",
            r#"{"slug":"a","display_name":"A"}"#,
            StatusCode::BAD_REQUEST,
            "slug",
        ),
    ] {
        let (answered, answer) = api.call(method.clone(), path, body).await;
        assert_eq!(answered, status, "{method} {path}: {answer}");
        assert_ne!(text(&answer, "error"), "");
        let description = text(&answer, "error_description");
        assert!(description.contains(says), "{method} {path}: {description}");
    }
}

#[tokio::test]
async fn a_role_says_where_it_may_be_assigned_and_the_api_keeps_to_it() {
    let api = Api::open().await;
    let org = api
        .made(
            "/admin/organizations",
            &json!({"slug": "acme", "display_name": "Acme"}),
        )
        .await;
    let org = text(&org, "id").to_owned();
    let user = api.user("member@acme.test").as_uuid().to_string();
    api.made(
        &format!("/admin/organizations/{org}/members"),
        &json!({"user_id": user, "role": "member"}),
    )
    .await;

    for (kind, realm_wide, in_organization) in [
        (None, true, false),
        (Some("realm"), true, false),
        (Some("organization"), false, true),
        (Some("any"), true, true),
    ] {
        let mut body = json!({"name": format!("role-{}", kind.unwrap_or("default"))});
        if let Some(kind) = kind {
            body["scope_kind"] = json!(kind);
        }
        let role = api.made("/admin/roles", &body).await;
        let role_id = text(&role, "id");
        let path = format!("/admin/users/{user}/roles");
        let of_realm = json!({"role_id": role_id});
        let of_org = json!({"role_id": role_id, "org_id": org});
        for (body, allowed) in [(of_realm, realm_wide), (of_org, in_organization)] {
            let (status, answer) = api.call(Method::POST, &path, &body.to_string()).await;
            let expected = if allowed {
                StatusCode::CREATED
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(status, expected, "{kind:?}, {body}: {answer}");
        }
        let extra = format!("/admin/organizations/{org}/members/{user}/roles");
        let body = json!({"role_name": text(&role, "name")}).to_string();
        let (status, answer) = api.call(Method::POST, &extra, &body).await;
        if in_organization {
            assert_eq!(status, StatusCode::NO_CONTENT, "{kind:?}: {answer}");
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{kind:?}: {answer}");
            assert!(text(&answer, "error_description").contains("scope kind"));
        }
    }

    let (status, _) = api
        .call(
            Method::POST,
            "/admin/roles",
            r#"{"name":"b","scope_kind":"planet"}"#,
        )
        .await;
    assert!(status.is_client_error(), "{status}");
}

#[tokio::test]
async fn the_administrator_role_cannot_be_emptied_renamed_or_deleted() {
    let api = Api::open().await;
    let path = format!("/admin/roles/{}", api.role_id("realm.admin").as_uuid());
    for body in [
        r#"{"permissions":[]}"#,
        r#"{"name":"other"}"#,
        r#"{"scope_kind":"organization"}"#,
    ] {
        let (status, answer) = api.call(Method::PATCH, &path, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}: {answer}");
        assert_eq!(text(&answer, "error"), "built_in_role");
    }
    let cascade = format!("{path}?cascade=true");
    let (status, answer) = api.call(Method::DELETE, &cascade, "").await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    let (status, _) = api.call(Method::GET, "/admin/users", "").await;
    assert_eq!(status, StatusCode::OK, "the administrator still is one");
}

#[tokio::test]
async fn nobody_who_does_not_exist_gets_a_role_or_joins_a_group() {
    let api = Api::open().await;
    let role = api.made("/admin/roles", &json!({"name": "reader"})).await;
    let group = api
        .made("/admin/groups", &json!({"name": "Team", "slug": "team"}))
        .await;
    let nobody = uuid::Uuid::new_v4();
    let role = json!({"role_id": text(&role, "id")});
    let (status, _) = api
        .call(
            Method::POST,
            &format!("/admin/users/{nobody}/roles"),
            &role.to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let members = format!("/admin/groups/{}/members", text(&group, "id"));
    for kind in ["user", "group"] {
        let body = json!({"type": kind, "id": nobody.to_string()});
        let (status, _) = api.call(Method::POST, &members, &body.to_string()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{kind}");
    }
    let (_, listed) = api.call(Method::GET, &members, "").await;
    assert_eq!(listed["items"], json!([]));
}

#[tokio::test]
async fn organization_members_are_managed_over_http() {
    let api = Api::open().await;
    let org = api
        .made(
            "/admin/organizations",
            &json!({"slug": "acme", "display_name": "Acme", "member_limit": 2}),
        )
        .await;
    let members = format!("/admin/organizations/{}/members", text(&org, "id"));
    let id = |email: &str| api.user(email).as_uuid().to_string();
    let (owner, member, third) = (id("a@acme.test"), id("b@acme.test"), id("c@acme.test"));

    let added = api
        .made(&members, &json!({"user_id": owner, "role": "owner"}))
        .await;
    assert_eq!(text(&added, "role"), "owner");
    api.made(&members, &json!({"user_id": member, "role": "member"}))
        .await;
    for (user, status) in [
        (&member, StatusCode::CONFLICT),
        (&uuid::Uuid::new_v4().to_string(), StatusCode::NOT_FOUND),
    ] {
        let body = json!({"user_id": user, "role": "member"}).to_string();
        let (answered, answer) = api.call(Method::POST, &members, &body).await;
        assert_eq!(answered, status, "{answer}");
    }
    let body = json!({"user_id": third, "role": "member"}).to_string();
    let (status, answer) = api.call(Method::POST, &members, &body).await;
    assert!(status.is_client_error(), "over the limit: {answer}");

    let (_, page) = api
        .call(Method::GET, &format!("{members}?limit=1"), "")
        .await;
    assert_eq!(page["items"].as_array().expect("items").len(), 1);
    let next = text(&page, "next_cursor");
    let (_, page) = api
        .call(Method::GET, &format!("{members}?limit=5&cursor={next}"), "")
        .await;
    assert_eq!(page["items"].as_array().expect("items").len(), 1);

    let one = |user: &str| format!("{members}/{user}");
    let (status, answer) = api.call(Method::DELETE, &one(&owner), "").await;
    assert_eq!(status, StatusCode::CONFLICT, "the last owner: {answer}");
    let (status, answer) = api
        .call(Method::PATCH, &one(&member), r#"{"role":"admin"}"#)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(text(&answer, "role"), "admin");
    let (status, _) = api.call(Method::DELETE, &one(&member), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = api.call(Method::DELETE, &one(&member), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn organization_members_need_the_right_and_respect_stronger_admins() {
    let api = Api::open().await;
    let org = api
        .made(
            "/admin/organizations",
            &json!({"slug": "acme", "display_name": "Acme"}),
        )
        .await;
    let base = format!("/admin/organizations/{}", text(&org, "id"));
    let (members, invitations) = (format!("{base}/members"), format!("{base}/invitations"));
    let chief = api.user("chief@acme.test");
    let assignment = AssignRoleRequest {
        subject: Subject::User(chief.clone()),
        role_id: api.role_id("realm.admin"),
        scope: Scope::Realm,
        assigned_by: None,
    };
    let rbac = api.harness.rbac();
    rbac.assign_role(&api.realm, &assignment).expect("assign");
    let add_chief = json!({"user_id": chief.as_uuid().to_string(), "role": "member"}).to_string();
    let invite = r#"{"email":"new@acme.test","role":"member"}"#;

    let for_users = api.token_with("hearth.users.admin");
    for (method, path, body) in [
        (Method::GET, &members, ""),
        (Method::POST, &members, add_chief.as_str()),
        (Method::GET, &invitations, ""),
        (Method::POST, &invitations, invite),
    ] {
        let (status, _) = api.call_as(&for_users, method.clone(), path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }

    let for_realm = api.token_with("hearth.realm.admin");
    let (status, _) = api
        .call_as(&for_realm, Method::POST, &members, &add_chief)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api
        .call_as(&for_realm, Method::POST, &invitations, invite)
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn invitations_are_managed_over_http_without_showing_the_link() {
    let api = Api::open().await;
    let mut lists = Vec::new();
    for slug in ["acme", "other"] {
        let body = json!({"slug": slug, "display_name": slug});
        let org = api.made("/admin/organizations", &body).await;
        lists.push(format!(
            "/admin/organizations/{}/invitations",
            text(&org, "id")
        ));
    }
    let [acme, other] = &lists[..] else {
        panic!("two organizations");
    };
    let body = json!({"email": "new@acme.test", "role": "admin"});
    let invitation = api.made(acme, &body).await;
    assert_eq!(invitation["email_sent"], json!(false), "no mail settings");
    assert_eq!(text(&invitation, "status"), "pending");
    let fields: Vec<&String> = invitation.as_object().expect("object").keys().collect();
    assert_eq!(
        fields,
        [
            "created_at",
            "email",
            "email_sent",
            "expires_at",
            "id",
            "role",
            "status"
        ],
        "nothing else, and no token"
    );

    let (status, answer) = api.call(Method::POST, acme, &body.to_string()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");

    let id = text(&invitation, "id");
    let (status, _) = api.call(Method::DELETE, &format!("{other}/{id}"), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "of another organization");
    let (_, listed) = api.call(Method::GET, acme, "").await;
    assert_eq!(text(&listed["items"][0], "status"), "pending");

    let (status, _) = api.call(Method::DELETE, &format!("{acme}/{id}"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, listed) = api.call(Method::GET, acme, "").await;
    let open = listed["items"].as_array().expect("items").iter();
    assert_eq!(open.filter(|i| i["status"] == "pending").count(), 0);
}

#[tokio::test]
async fn an_invitation_past_its_time_is_not_shown_as_pending() {
    let now = Timestamp::from_micros(1_700_000_000_000_000);
    let clock = Arc::new(FakeClock::new(now));
    let harness = TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let mut api = Api::on(harness.await.expect("harness"));
    let body = json!({"slug": "acme", "display_name": "Acme"});
    let org = api.made("/admin/organizations", &body).await;
    let list = format!("/admin/organizations/{}/invitations", text(&org, "id"));
    let body = json!({"email": "new@acme.test", "role": "member"});
    let made = api.made(&list, &body).await;
    let expires_at = made["expires_at"].as_i64().expect("expires_at");

    clock.set(Timestamp::from_micros(expires_at));
    api.token = api.token_with("realm.admin");
    let (_, listed) = api.call(Method::GET, &list, "").await;
    assert_eq!(text(&listed["items"][0], "status"), "expired");
}

#[tokio::test]
async fn an_application_shows_the_settings_that_the_api_takes() {
    let api = Api::open().await;
    let app = api
        .made(
            "/admin/applications",
            &json!({"client_name": "Shop", "redirect_uris": ["https://shop.test/cb"]}),
        )
        .await;
    let path = format!("/admin/applications/{}", text(&app, "client_id"));
    let settings = json!({
        "trust_level": "third_party",
        "require_consent": true,
        "backchannel_logout_uri": "https://shop.test/back",
        "frontchannel_logout_uri": "https://shop.test/front",
        "post_logout_redirect_uris": ["https://shop.test/bye"],
    });
    let (status, answer) = api.call(Method::PATCH, &path, &settings.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (_, shown) = api.call(Method::GET, &path, "").await;
    assert_eq!(shown["trust_level"], "CLIENT_TRUST_LEVEL_THIRD_PARTY");
    for field in [
        "require_consent",
        "backchannel_logout_uri",
        "frontchannel_logout_uri",
        "post_logout_redirect_uris",
    ] {
        assert_eq!(shown[field], settings[field], "{field} in {shown}");
    }
    assert_ne!(text(&shown, "slug"), "");
}

#[test]
fn an_action_name_can_be_written_back_as_it_was_read() {
    let made: hearth::audit::AuditAction = "user_created".parse().expect("one spelling");
    let shown = serde_json::to_value(&made).expect("json");
    assert_eq!(shown, "UserCreated");
    let back = shown.as_str().expect("text").parse();
    assert_eq!(back, Ok(made), "the other spelling");
}
