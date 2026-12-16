use super::*;

fn test_state_with_allowed_hosts(temp_dir: &std::path::Path, hosts: Vec<String>) -> Arc<AppState> {
    let config = StorageConfig::dev(temp_dir.to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock = Arc::new(crate::core::SystemClock) as Arc<dyn crate::core::Clock>;
    let identity_config = crate::identity::IdentityConfig {
        credential: crate::identity::CredentialConfig::fast_for_testing(),
        ..crate::identity::IdentityConfig::default()
    };
    let rbac_engine: Arc<dyn crate::rbac::RbacEngine> =
        Arc::new(crate::rbac::EmbeddedRbacEngine::new(
            Arc::clone(&engine) as Arc<dyn crate::storage::StorageEngine>,
            Arc::clone(&clock),
        ));
    let audit_engine = Arc::new(crate::audit::EmbeddedAuditEngine::new(
        Arc::clone(&engine) as Arc<dyn crate::storage::StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity_engine = crate::identity::EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&engine) as Arc<dyn crate::storage::StorageEngine>,
        Arc::clone(&clock),
        identity_config,
        Arc::clone(&rbac_engine),
        Arc::clone(&audit_engine) as Arc<dyn crate::audit::AuditEngine>,
    )
    .expect("identity engine");
    Arc::new(
        AppState::new(
            Arc::new(identity_engine),
            rbac_engine,
            audit_engine as Arc<dyn crate::audit::AuditEngine>,
            Arc::clone(&clock),
        )
        .with_allowed_hosts(hosts),
    )
}

#[tokio::test]
async fn host_allowlist_blocks_unlisted_host() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state =
        test_state_with_allowed_hosts(temp_dir.path(), vec!["allowed.example.com".to_string()]);
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/health")
                .header("host", "evil.attacker.com")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "unlisted Host must return 400"
    );
}

#[tokio::test]
async fn host_allowlist_allows_listed_host() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state =
        test_state_with_allowed_hosts(temp_dir.path(), vec!["allowed.example.com".to_string()]);
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/health")
                .header("host", "allowed.example.com")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "allowlisted Host must pass through"
    );
}

async fn host_allowlist_status(authority: &str, host: Option<&str>) -> StatusCode {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state =
        test_state_with_allowed_hosts(temp_dir.path(), vec!["allowed.example.com".to_string()]);
    let mut req = axum::http::Request::builder()
        .method("GET")
        .uri(format!("https://{authority}/health"));
    if let Some(host) = host {
        req = req.header("host", host);
    }
    router(state)
        .oneshot(req.body(axum::body::Body::empty()).expect("request"))
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn host_allowlist_allows_a_listed_http2_authority() {
    assert_eq!(
        host_allowlist_status("allowed.example.com:8443", None).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn host_allowlist_blocks_an_unlisted_http2_authority() {
    assert_eq!(
        host_allowlist_status("evil.attacker.com", None).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn host_allowlist_blocks_a_request_whose_host_and_authority_disagree() {
    assert_eq!(
        host_allowlist_status("evil.attacker.com", Some("allowed.example.com")).await,
        StatusCode::BAD_REQUEST,
        "unlisted authority behind a listed Host"
    );
    assert_eq!(
        host_allowlist_status("allowed.example.com", Some("evil.attacker.com")).await,
        StatusCode::BAD_REQUEST,
        "unlisted Host next to a listed authority"
    );
}

#[tokio::test]
async fn host_allowlist_empty_allows_any_host() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/health")
                .header("host", "whatever.arbitrary.host")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "empty allowed_hosts must accept any Host value"
    );
}
