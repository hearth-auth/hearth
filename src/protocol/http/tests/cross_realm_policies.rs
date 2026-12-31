use super::*;

async fn store_cross_realm_policy(
    state: &Arc<AppState>,
    target_realm: &str,
    source_realm: &str,
    capabilities: &[&str],
) {
    let target_uuid: uuid::Uuid = target_realm.parse().expect("target uuid");
    let source_uuid: uuid::Uuid = source_realm.parse().expect("source uuid");
    let target = crate::core::RealmId::new(target_uuid);
    let source = crate::core::RealmId::new(source_uuid);
    state
        .identity
        .create_cross_realm_policy(
            &target,
            &crate::identity::CreateCrossRealmPolicyRequest {
                source_realm_id: source,
                allowed_capabilities: capabilities.iter().map(|c| (*c).to_string()).collect(),
                expires_in_secs: None,
            },
        )
        .await
        .expect("create cross-realm policy");
}

#[cfg(feature = "dev-endpoints")]
fn peer_user_actions_uri(f: &CrossRealmFixture) -> String {
    format!(
        "/admin/realms/{}/users/{}/required-actions",
        f.peer_realm_id, f.peer_user_id
    )
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn denying_cross_realm_policy_refuses_the_system_operator() {
    const BODY: &str = r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#;

    let f = cross_realm_fixture("xrealm-policy-deny").await;
    store_cross_realm_policy(
        &f.state,
        &f.peer_realm_id,
        &f.system_realm_id,
        &["agents:read"],
    )
    .await;

    let uri = peer_user_actions_uri(&f);
    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a stored cross-realm policy that withholds the admin capability must \
         refuse the crossing"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn permitting_cross_realm_policy_allows_the_system_operator() {
    const BODY: &str = r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#;

    let f = cross_realm_fixture("xrealm-policy-allow").await;
    store_cross_realm_policy(
        &f.state,
        &f.peer_realm_id,
        &f.system_realm_id,
        &["hearth.admin"],
    )
    .await;

    let uri = peer_user_actions_uri(&f);
    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "a stored cross-realm policy granting hearth.admin must permit the crossing"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn wildcard_cross_realm_policy_allows_the_system_operator() {
    const BODY: &str = r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#;

    let f = cross_realm_fixture("xrealm-policy-wildcard").await;
    store_cross_realm_policy(&f.state, &f.peer_realm_id, &f.system_realm_id, &["*"]).await;

    let uri = peer_user_actions_uri(&f);
    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "a wildcard cross-realm policy must permit the crossing"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn without_a_policy_the_system_operator_is_permitted() {
    const BODY: &str = r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#;

    let f = cross_realm_fixture("xrealm-policy-none").await;
    let uri = peer_user_actions_uri(&f);
    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;

    assert_eq!(status, StatusCode::OK);
}

struct XRealmWriteFixture {
    state: Arc<AppState>,
    dev_token: String,
    dev_realm_id: String,
    system_token: String,
    system_realm_id: String,
    peer_realm_id: String,
    _dir: tempfile::TempDir,
}

#[cfg(feature = "dev-endpoints")]
async fn xrealm_write_fixture(peer_name: &str) -> XRealmWriteFixture {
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

    let peer = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: peer_name.to_string(),
            config: None,
        })
        .await
        .expect("create peer realm");

    XRealmWriteFixture {
        dev_token: json["access_token"].as_str().expect("access_token").into(),
        dev_realm_id: json["realm_id"].as_str().expect("realm_id").into(),
        system_token: json["system_access_token"]
            .as_str()
            .expect("system_access_token")
            .into(),
        system_realm_id: json["system_realm_id"]
            .as_str()
            .expect("system_realm_id")
            .into(),
        peer_realm_id: peer.id().as_uuid().to_string(),
        state,
        _dir: dir,
    }
}

async fn post_cross_realm_policy(
    state: &Arc<AppState>,
    token: &str,
    realm_header: &str,
    source_realm: &str,
) -> StatusCode {
    let body = format!(
        r#"{{"source_realm_id":"{source_realm}","allowed_capabilities":["agents:read"],"expires_in_secs":null}}"#
    );
    router(Arc::clone(state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cross-realm-policies")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_header)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response")
        .status()
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn tenant_realm_authors_a_system_source_cross_realm_policy() {
    let f = xrealm_write_fixture("xrealm-write-deny").await;

    let status =
        post_cross_realm_policy(&f.state, &f.dev_token, &f.dev_realm_id, &f.system_realm_id).await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "an administrator of the realm must be able to limit the operators of the \
         reserved system realm"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn system_realm_actor_may_author_a_system_source_cross_realm_policy() {
    let f = xrealm_write_fixture("xrealm-write-allow").await;

    let status = post_cross_realm_policy(
        &f.state,
        &f.system_token,
        &f.system_realm_id,
        &f.system_realm_id,
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "a system-realm actor must still be able to author a system-source policy"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a_policy_between_two_tenants_is_refused() {
    let f = xrealm_write_fixture("xrealm-write-tenant").await;

    let status =
        post_cross_realm_policy(&f.state, &f.dev_token, &f.dev_realm_id, &f.peer_realm_id).await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a policy naming another tenant realm as source has no effect"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn tenant_realm_may_delete_a_legacy_system_source_policy() {
    let f = xrealm_write_fixture("xrealm-write-residue").await;

    let dev_uuid: uuid::Uuid = f.dev_realm_id.parse().expect("dev uuid");
    let sys_uuid: uuid::Uuid = f.system_realm_id.parse().expect("system uuid");
    let policy = f
        .state
        .identity
        .create_cross_realm_policy(
            &crate::core::RealmId::new(dev_uuid),
            &crate::identity::CreateCrossRealmPolicyRequest {
                source_realm_id: crate::core::RealmId::new(sys_uuid),
                allowed_capabilities: vec!["agents:read".to_string()],
                expires_in_secs: None,
            },
        )
        .await
        .expect("legacy policy");

    let resp = router(Arc::clone(&f.state))
        .oneshot(
            axum::http::Request::builder()
                .method("DELETE")
                .uri(format!("/v1/cross-realm-policies/{}", policy.policy_id))
                .header("Authorization", format!("Bearer {}", f.dev_token))
                .header("X-Realm-ID", &f.dev_realm_id)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "a tenant admin must be able to delete a legacy system-source policy"
    );
}

async fn admin_request(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    token: &str,
    realm_header: &str,
    body: Option<String>,
) -> (StatusCode, serde_json::Value) {
    let builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Realm-ID", realm_header)
        .header("Content-Type", "application/json");
    let req = match body {
        Some(b) => builder.body(axum::body::Body::from(b)).expect("request"),
        None => builder.body(axum::body::Body::empty()).expect("request"),
    };
    let resp = router(Arc::clone(state))
        .oneshot(req)
        .await
        .expect("response");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 200_000)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn subject_of(state: &Arc<AppState>, system_token: &str) -> crate::core::UserId {
    let system = crate::identity::keys::system_realm_id();
    let claims = state.identity.validate_token(&system, system_token);
    let subject = claims.expect("claims").sub.clone();
    let id = subject.strip_prefix("user_").unwrap_or(&subject);
    crate::core::UserId::new(id.parse().expect("user id"))
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn operator_recovers_from_a_locking_policy_with_a_token_of_the_server() {
    const BODY: &str = r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#;

    let f = cross_realm_fixture("xrealm-valve").await;
    store_cross_realm_policy(
        &f.state,
        &f.peer_realm_id,
        &f.system_realm_id,
        &["agents:read"],
    )
    .await;

    let actions_uri = peer_user_actions_uri(&f);
    let locked = admin_patch_status(
        &f.state,
        &actions_uri,
        &f.system_token,
        &f.system_realm_id,
        BODY,
    )
    .await;
    assert_eq!(
        locked,
        StatusCode::FORBIDDEN,
        "precondition: the policy must actually lock the operator out"
    );

    let list_uri = format!("/admin/realms/{}/cross-realm-policies", f.peer_realm_id);
    let (status, listed) = admin_request(
        &f.state,
        "GET",
        &list_uri,
        &f.system_token,
        &f.system_realm_id,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "operator must be able to list");
    let policy_id = listed["items"][0]["policy_id"]
        .as_str()
        .expect("policy_id in listing")
        .to_string();

    let uri = format!("{list_uri}/{policy_id}");
    let system = &f.system_realm_id;
    let (status, _) = admin_request(&f.state, "DELETE", &uri, &f.system_token, system, None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a token from the network must not lift the limit of the realm"
    );

    let operator = subject_of(&f.state, &f.system_token);
    let token = f
        .state
        .identity
        .issue_operator_token(
            &operator,
            std::time::Duration::from_secs(600),
            &crate::identity::OperatorTokenIssuer::HostCli,
        )
        .await
        .expect("token made on the server");
    let (status, _) =
        admin_request(&f.state, "DELETE", &uri, token.access_token(), system, None).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the valve must be exempt from the policy it exists to undo"
    );

    let recovered = admin_patch_status(
        &f.state,
        &actions_uri,
        &f.system_token,
        &f.system_realm_id,
        BODY,
    )
    .await;
    assert_eq!(
        recovered,
        StatusCode::OK,
        "operator access must be restored once the policy is gone"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn operator_authors_a_cross_realm_policy_into_a_tenant_realm() {
    const BODY: &str = r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#;

    let f = cross_realm_fixture("xrealm-author").await;
    let list_uri = format!("/admin/realms/{}/cross-realm-policies", f.peer_realm_id);

    let (status, created) = admin_request(
        &f.state,
        "POST",
        &list_uri,
        &f.system_token,
        &f.system_realm_id,
        Some(format!(
            r#"{{"source_realm_id":"{}","allowed_capabilities":["agents:read"],"expires_in_secs":null}}"#,
            f.system_realm_id
        )),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "operator may author the policy"
    );
    assert_eq!(
        created["target_realm_id"].as_str(),
        Some(f.peer_realm_id.as_str()),
        "the policy must be stored in the tenant realm named in the path"
    );

    let actions_uri = peer_user_actions_uri(&f);
    let status = admin_patch_status(
        &f.state,
        &actions_uri,
        &f.system_token,
        &f.system_realm_id,
        BODY,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an operator-authored policy that withholds hearth.admin must bind the operator"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn tenant_admin_cannot_reach_a_peer_realms_cross_realm_policies() {
    let f = cross_realm_fixture("xrealm-bola").await;
    let list_uri = format!("/admin/realms/{}/cross-realm-policies", f.peer_realm_id);

    for (method, body) in [
        ("GET", None),
        (
            "POST",
            Some(
                r#"{"source_realm_id":"00000000-0000-0000-0000-000000000000","allowed_capabilities":[],"expires_in_secs":null}"#
                    .to_string(),
            ),
        ),
    ] {
        let (status, _) =
            admin_request(&f.state, method, &list_uri, &f.dev_token, &f.dev_realm_id, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {list_uri} must refuse a peer realm's admin"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn tenant_admin_authors_a_system_source_policy_on_the_admin_route() {
    let f = cross_realm_fixture("xrealm-own-realm").await;
    let list_uri = format!("/admin/realms/{}/cross-realm-policies", f.dev_realm_id);

    let (status, _) = admin_request(
        &f.state,
        "POST",
        &list_uri,
        &f.dev_token,
        &f.dev_realm_id,
        Some(format!(
            r#"{{"source_realm_id":"{}","allowed_capabilities":["*"],"expires_in_secs":null}}"#,
            f.system_realm_id
        )),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the admin route must take the realm's own policy too"
    );
}
