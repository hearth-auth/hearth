use super::*;

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a_realm_setting_write_is_refused_as_yaml_managed_after_the_realm_check() {
    const BODY: &str = r#"{"default_required_actions":["VERIFY_EMAIL"]}"#;

    let f = cross_realm_fixture("bola-peer-config").await;
    let uri = format!("/admin/realms/{}/config", f.peer_realm_id);

    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;
    assert_eq!(
        status,
        StatusCode::METHOD_NOT_ALLOWED,
        "realm settings come from hearth.yaml, also for the system operator"
    );

    let status = admin_patch_status(&f.state, &uri, &f.dev_token, &f.dev_realm_id, BODY).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a realm-scoped token must NOT patch another realm's config"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn system_token_patches_another_realms_user_required_actions() {
    const BODY: &str = r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#;

    let f = cross_realm_fixture("bola-peer-actions").await;
    let uri = format!(
        "/admin/realms/{}/users/{}/required-actions",
        f.peer_realm_id, f.peer_user_id
    );

    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "system token must be able to patch another realm's user required-actions"
    );

    let status = admin_patch_status(&f.state, &uri, &f.dev_token, &f.dev_realm_id, BODY).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a realm-scoped token must NOT patch another realm's user required-actions"
    );
}

const REALM_SCOPED_ADMIN_ROUTES: &[(&str, &str, &str)] = &[
    ("GET", "", ""),
    ("DELETE", "", ""),
    ("POST", "/rotate-signing-key", ""),
    (
        "POST",
        "/move-users",
        r#"{"destination":"00000000-0000-0000-0000-000000000001"}"#,
    ),
    ("POST", "/replace-saml-key?step=now", ""),
    ("GET", "/branding", ""),
    ("PATCH", "/branding", "{}"),
    ("GET", "/email-templates", ""),
    ("GET", "/email-templates/verify_email", ""),
    (
        "PUT",
        "/email-templates/verify_email",
        r#"{"default":{"subject":"s","text_body":"b"}}"#,
    ),
    ("DELETE", "/email-templates/verify_email", ""),
    ("PATCH", "/config", r#"{"default_required_actions":[]}"#),
    (
        "PATCH",
        "/users/{user}/required-actions",
        r#"{"add":[],"remove":[]}"#,
    ),
];

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn every_realm_scoped_admin_route_refuses_a_peer_realms_admin() {
    let f = cross_realm_fixture("bola-parity-peer").await;

    for (method, suffix, body) in REALM_SCOPED_ADMIN_ROUTES {
        let uri = format!(
            "/admin/realms/{}{}",
            f.peer_realm_id,
            suffix.replace("{user}", &f.peer_user_id)
        );
        let resp = router(Arc::clone(&f.state))
            .oneshot(
                axum::http::Request::builder()
                    .method(*method)
                    .uri(&uri)
                    .header("Authorization", format!("Bearer {}", f.dev_token))
                    .header("X-Realm-ID", &f.dev_realm_id)
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(*body))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{method} {uri} must refuse a realm-scoped token aimed at a peer realm"
        );
    }
}

const RBAC_WRITE_ROUTES: &[(&str, &str, &str)] = &[
    ("POST", "/admin/roles", r#"{"name":"r","description":"","permissions":[],"parent_roles":[]}"#),
    ("PATCH", "/admin/roles/role_00000000-0000-0000-0000-000000000001", r#"{"description":"x"}"#),
    ("DELETE", "/admin/roles/role_00000000-0000-0000-0000-000000000001", ""),
    ("POST", "/admin/groups", r#"{"name":"g","slug":"g"}"#),
    ("PATCH", "/admin/groups/group_00000000-0000-0000-0000-000000000001", r#"{"description":"x"}"#),
    ("DELETE", "/admin/groups/group_00000000-0000-0000-0000-000000000001", ""),
    ("POST", "/admin/groups/group_00000000-0000-0000-0000-000000000001/members", r#"{"type":"user","id":"00000000-0000-0000-0000-000000000002"}"#),
    ("DELETE", "/admin/groups/group_00000000-0000-0000-0000-000000000001/members/user_00000000-0000-0000-0000-000000000002", ""),
    ("POST", "/admin/users/user_00000000-0000-0000-0000-000000000002/roles", r#"{"role_id":"role_00000000-0000-0000-0000-000000000001"}"#),
    ("DELETE", "/admin/assignments/assign_00000000-0000-0000-0000-000000000003", ""),
];

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn public_rbac_writes_reject_the_system_realm() {
    let f = cross_realm_fixture("system-rbac-gate").await;

    for (method, uri, body) in RBAC_WRITE_ROUTES {
        let resp = router(Arc::clone(&f.state))
            .oneshot(
                axum::http::Request::builder()
                    .method(*method)
                    .uri(*uri)
                    .header("Authorization", format!("Bearer {}", f.system_token))
                    .header("X-Realm-ID", &f.system_realm_id)
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(*body))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{method} {uri} must refuse a write aimed at the reserved system realm"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn public_rbac_writes_still_serve_a_tenant_realm() {
    let f = cross_realm_fixture("tenant-rbac-open").await;

    let resp = router(Arc::clone(&f.state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/roles")
                .header("Authorization", format!("Bearer {}", f.dev_token))
                .header("X-Realm-ID", &f.dev_realm_id)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"name":"tenant-role","description":"","permissions":[],"parent_roles":[]}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_ne!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a tenant realm admin must still be able to create a role"
    );
}
