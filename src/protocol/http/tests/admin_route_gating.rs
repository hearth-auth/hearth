use super::*;

struct AdminSurfaceFixture {
    state: Arc<AppState>,
    realm_id: String,
    admin_token: String,
    narrow_token: String,
    user_id: String,
    group_id: String,
    webhook_id: String,
    system_realm_id: String,
    system_admin_token: String,
    system_narrow_token: String,
    _dir: tempfile::TempDir,
}

#[cfg(feature = "dev-endpoints")]
#[allow(clippy::too_many_lines)]
async fn admin_surface_fixture() -> AdminSurfaceFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev_full(dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let realm_id_str: String = json["realm_id"].as_str().expect("realm_id").into();
    let realm_id = crate::core::RealmId::new(realm_id_str.parse().expect("realm uuid"));

    let narrow_role = state
        .rbac
        .get_role_by_name(&realm_id, "hearth.clients.admin")
        .expect("lookup seed role")
        .expect("seed role hearth.clients.admin is present after bootstrap");
    let narrow_user = state
        .identity
        .create_user(
            &realm_id,
            &crate::identity::CreateUserRequest {
                email: "clients-only@example.com".to_string(),
                display_name: "Clients Only".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create narrow user");
    let narrow_uid = narrow_user.id().clone();
    state
        .identity
        .update_user(
            &realm_id,
            &narrow_uid,
            &crate::identity::UpdateUserRequest {
                status: Some(crate::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .expect("activate narrow user");
    state
        .rbac
        .assign_role(
            &realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(narrow_uid.clone()),
                role_id: narrow_role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign narrow role");
    let narrow_session = state
        .identity
        .start_session(
            &realm_id,
            &narrow_uid,
            uuid::Uuid::nil(),
            &crate::identity::SessionContext {
                mfa_proof: crate::identity::MfaProof::Proved,
                ..Default::default()
            },
        )
        .await
        .expect("narrow session");
    let narrow_tokens = state
        .identity
        .issue_tokens(&realm_id, &narrow_uid, narrow_session.id())
        .await
        .expect("narrow tokens");

    let real_user = state
        .identity
        .create_user(
            &realm_id,
            &crate::identity::CreateUserRequest {
                email: "present@example.com".to_string(),
                display_name: "Present User".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create real user");
    let real_group = state
        .rbac
        .create_group(
            &realm_id,
            &crate::rbac::CreateGroupRequest {
                name: "Present Group".to_string(),
                slug: "present-group".to_string(),
                description: None,
            },
        )
        .expect("create real group");
    let real_webhook = state
        .webhook
        .as_ref()
        .expect("webhook engine")
        .create(&crate::webhook::CreateWebhookRequest {
            realm_id: realm_id.clone(),
            url: "https://example.com/hook".to_string(),
            secret: "0123456789abcdef0123456789abcdef".to_string(),
            enabled: true,
            event_filters: Vec::new(),
        })
        .expect("create real webhook");

    let system_realm = crate::identity::keys::system_realm_id();
    let sys_role = state
        .rbac
        .get_role_by_name(&system_realm, "hearth.users.admin")
        .expect("lookup system seed role")
        .expect("seed role hearth.users.admin is present in the system realm");
    let sys_user = state
        .identity
        .create_admin_user(&crate::identity::CreateUserRequest {
            email: "cluster-subadmin@hearth.test".to_string(),
            display_name: "Cluster Sub-Admin".to_string(),
            ..Default::default()
        })
        .await
        .expect("create system-realm sub-admin");
    let sys_uid = sys_user.id().clone();
    state
        .identity
        .update_user(
            &system_realm,
            &sys_uid,
            &crate::identity::UpdateUserRequest {
                status: Some(crate::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .expect("activate system-realm sub-admin");
    state
        .rbac
        .assign_role(
            &system_realm,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(sys_uid.clone()),
                role_id: sys_role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign system-realm sub-admin role");
    let sys_session = state
        .identity
        .start_session(
            &system_realm,
            &sys_uid,
            uuid::Uuid::nil(),
            &crate::identity::SessionContext::default(),
        )
        .await
        .expect("system-realm sub-admin session");
    let sys_tokens = state
        .identity
        .issue_tokens(&system_realm, &sys_uid, sys_session.id())
        .await
        .expect("system-realm sub-admin tokens");

    AdminSurfaceFixture {
        admin_token: json["access_token"].as_str().expect("access_token").into(),
        narrow_token: narrow_tokens.access_token().to_string(),
        system_realm_id: json["system_realm_id"]
            .as_str()
            .expect("system_realm_id")
            .into(),
        system_admin_token: json["system_access_token"]
            .as_str()
            .expect("system_access_token")
            .into(),
        system_narrow_token: sys_tokens.access_token().to_string(),
        realm_id: realm_id_str,
        user_id: real_user.id().as_uuid().to_string(),
        group_id: real_group.id.as_uuid().to_string(),
        webhook_id: real_webhook.id.as_uuid().to_string(),
        state,
        _dir: dir,
    }
}

async fn admin_request_status(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    token: &str,
    realm_header: &str,
    body: &str,
) -> StatusCode {
    router(Arc::clone(state))
        .oneshot(
            axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_header)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response")
        .status()
}

const UNGATED_ADMIN_ROUTES: &[(&str, &str, &str)] = &[
    (
        "GET",
        "/admin/roles/00000000-0000-0000-0000-0000000000a1",
        "",
    ),
    (
        "GET",
        "/admin/webhooks/00000000-0000-0000-0000-0000000000a2/deliveries",
        "",
    ),
    ("POST", "/v1/aats/validate", r#"{"aat":"not-a-real-aat"}"#),
    (
        "POST",
        "/v1/transaction-tokens/consume",
        r#"{"token":"not-a-real-token"}"#,
    ),
    ("GET", "/v1/cross-realm-policies", ""),
    ("GET", "/v1/cross-realm-policies/no-such-policy", ""),
    (
        "GET",
        "/.well-known/agent.json?agent_id=agt_00000000-0000-0000-0000-0000000000a4",
        "",
    ),
];

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn every_authenticated_admin_handler_gates_on_a_sub_admin_permission() {
    let f = admin_surface_fixture().await;

    for (method, uri, body) in UNGATED_ADMIN_ROUTES {
        let status =
            admin_request_status(&f.state, method, uri, &f.narrow_token, &f.realm_id, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} must refuse a token holding only hearth.clients.admin"
        );
    }

    for (method, uri, body) in UNGATED_ADMIN_ROUTES {
        let status =
            admin_request_status(&f.state, method, uri, &f.admin_token, &f.realm_id, body).await;
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} must still admit a hearth.admin superuser; the gate must \
             name a domain, not refuse everyone"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn admin_subresource_routes_answer_404_for_a_parent_absent_from_the_realm() {
    let f = admin_surface_fixture().await;
    const MISSING: &str = "00000000-0000-0000-0000-0000000000ff";

    let absent = [
        format!("/admin/users/{MISSING}/consents"),
        format!("/admin/users/{MISSING}/roles"),
        format!("/admin/users/{MISSING}/sessions"),
        format!("/admin/groups/{MISSING}/members"),
        format!("/admin/webhooks/{MISSING}/deliveries"),
    ];
    for uri in &absent {
        let status =
            admin_request_status(&f.state, "GET", uri, &f.admin_token, &f.realm_id, "").await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "GET {uri} must answer 404 for a parent absent from the caller's realm"
        );
    }

    let present = [
        format!("/admin/users/{}/consents", f.user_id),
        format!("/admin/users/{}/roles", f.user_id),
        format!("/admin/users/{}/sessions", f.user_id),
        format!("/admin/groups/{}/members", f.group_id),
        format!("/admin/webhooks/{}/deliveries", f.webhook_id),
    ];
    for uri in &present {
        let status =
            admin_request_status(&f.state, "GET", uri, &f.admin_token, &f.realm_id, "").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "GET {uri} must still answer 200 for a parent that exists in the realm"
        );
    }
}

const CLUSTER_ADMIN_ROUTES: &[(&str, &str, &str)] = &[
    ("POST", "/admin/cluster/bootstrap", ""),
    ("GET", "/admin/cluster/status", ""),
    ("POST", "/admin/cluster/transfer-leadership", ""),
];

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn cluster_admin_routes_require_hearth_admin_not_just_a_system_realm_identity() {
    let f = admin_surface_fixture().await;

    for (method, uri, body) in CLUSTER_ADMIN_ROUTES {
        let status = admin_request_status(
            &f.state,
            method,
            uri,
            &f.system_narrow_token,
            &f.system_realm_id,
            body,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} must refuse a system-realm token holding only \
             hearth.users.admin"
        );
    }

    for (method, uri, body) in CLUSTER_ADMIN_ROUTES {
        let status = admin_request_status(
            &f.state,
            method,
            uri,
            &f.system_admin_token,
            &f.system_realm_id,
            body,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {uri} must admit a hearth.admin system operator and fail \
             only on cluster availability; a 403 here would mean the gate \
             refuses everyone, and anything else would mean the gate is not \
             ordered before the availability check"
        );
    }

    for (method, uri, body) in CLUSTER_ADMIN_ROUTES {
        let status =
            admin_request_status(&f.state, method, uri, &f.admin_token, &f.realm_id, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} must still refuse a tenant-realm admin (HEA-763 \
             realm boundary, unchanged)"
        );
    }
}

const MISSING_ID: &str = "00000000-0000-0000-0000-0000000000ff";

fn role_routes() -> Vec<(&'static str, String, bool)> {
    vec![
        ("GET", "/admin/roles".to_string(), false),
        ("POST", "/admin/roles".to_string(), true),
        ("GET", format!("/admin/roles/{MISSING_ID}"), false),
        ("PATCH", format!("/admin/roles/{MISSING_ID}"), true),
        ("DELETE", format!("/admin/roles/{MISSING_ID}"), true),
        ("GET", format!("/admin/users/{MISSING_ID}/roles"), false),
        ("POST", format!("/admin/users/{MISSING_ID}/roles"), true),
        ("DELETE", format!("/admin/assignments/{MISSING_ID}"), true),
    ]
}

fn realm_mail_routes(realm: &str) -> Vec<(&'static str, String)> {
    vec![
        ("GET", format!("/admin/realms/{realm}/branding")),
        ("PATCH", format!("/admin/realms/{realm}/branding")),
        ("GET", format!("/admin/realms/{realm}/email-templates")),
        (
            "GET",
            format!("/admin/realms/{realm}/email-templates/welcome"),
        ),
        (
            "PUT",
            format!("/admin/realms/{realm}/email-templates/welcome"),
        ),
        (
            "DELETE",
            format!("/admin/realms/{realm}/email-templates/welcome"),
        ),
    ]
}

#[tokio::test]
async fn the_admin_check_answers_before_the_request_body_is_parsed() {
    let f = admin_surface_fixture().await;
    let mut routes: Vec<(&str, String)> = role_routes()
        .into_iter()
        .map(|(method, uri, _)| (method, uri))
        .collect();
    routes.extend(realm_mail_routes(&f.realm_id));

    for (method, uri) in &routes {
        for (token, expected) in [
            ("not-a-token", StatusCode::UNAUTHORIZED),
            (f.narrow_token.as_str(), StatusCode::FORBIDDEN),
        ] {
            let status =
                admin_request_status(&f.state, method, uri, token, &f.realm_id, "{not json").await;
            assert_eq!(status, expected, "{method} {uri}");
        }
        let status =
            admin_request_status(&f.state, method, uri, &f.admin_token, &f.realm_id, "{}").await;
        assert!(
            status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
            "{method} {uri} must admit the realm's administrator, got {status}"
        );
    }
}

#[tokio::test]
async fn role_writes_are_refused_in_the_system_realm_and_reads_are_not() {
    let f = admin_surface_fixture().await;
    for (method, uri, writes) in role_routes() {
        let status = admin_request_status(
            &f.state,
            method,
            &uri,
            &f.system_admin_token,
            &f.system_realm_id,
            "{}",
        )
        .await;
        assert_eq!(
            status == StatusCode::FORBIDDEN,
            writes,
            "{method} {uri} answered {status}"
        );
    }
}

#[tokio::test]
async fn a_tenant_admin_reaches_the_mail_settings_of_its_own_realm_only() {
    let f = admin_surface_fixture().await;
    for (method, uri) in realm_mail_routes(MISSING_ID) {
        let status =
            admin_request_status(&f.state, method, &uri, &f.admin_token, &f.realm_id, "{}").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    for (method, uri) in realm_mail_routes("not-a-realm") {
        let status =
            admin_request_status(&f.state, method, &uri, &f.admin_token, &f.realm_id, "{}").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {uri}");
    }
}

#[tokio::test]
async fn a_grant_is_judged_in_the_realm_it_is_made_in() {
    use crate::protocol::role_ceiling::{Grant, Recipient};

    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev_full(dir.path());
    let (own, other) = (
        crate::core::RealmId::generate(),
        crate::core::RealmId::generate(),
    );
    for realm in [&own, &other] {
        state.rbac.seed_realm(realm).expect("seed");
    }
    let role_in = |realm: &crate::core::RealmId, name: &str| {
        let role = state.rbac.get_role_by_name(realm, name);
        role.expect("lookup").expect("seed role").id
    };
    let group = state
        .rbac
        .create_group(
            &other,
            &crate::rbac::CreateGroupRequest {
                name: "Staff".into(),
                slug: "staff".into(),
                description: None,
            },
        )
        .expect("group")
        .id;
    let caller = AdminAuth {
        realm_id: own.clone(),
        user_id: crate::core::UserId::generate(),
        session_id: None,
        permissions: vec!["hearth.clients.admin".into()],
    };
    let held = role_in(&other, "hearth.clients.admin");
    let stronger = role_in(&other, "hearth.users.admin");

    for (realm, grant, expected) in [
        (&other, Grant::Role(&held), None),
        (&other, Grant::Role(&stronger), Some(StatusCode::FORBIDDEN)),
        (&other, Grant::Group(&group), None),
        (&own, Grant::Role(&held), Some(StatusCode::NOT_FOUND)),
        (&own, Grant::Role(&stronger), Some(StatusCode::NOT_FOUND)),
        (&own, Grant::Group(&group), Some(StatusCode::NOT_FOUND)),
    ] {
        let refused = caller
            .may_grant(&state, realm, [grant], Recipient::Nobody)
            .await
            .err();
        assert_eq!(refused.map(|r| r.status()), expected, "{grant:?}");
    }
}
