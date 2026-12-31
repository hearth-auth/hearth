use super::*;
use crate::identity::prelude::*;

struct ClusterOutage {
    inner: Arc<EmbeddedStorageEngine>,
    mode: std::sync::atomic::AtomicU8,
}

impl ClusterOutage {
    fn fail(&self) -> Result<(), crate::storage::StorageError> {
        match self.mode.load(std::sync::atomic::Ordering::SeqCst) {
            1 => Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::NoLeader,
                reason: "no leader reachable at 10.9.9.9:8421".to_string(),
            }),
            2 => Err(crate::storage::StorageError::ClusterWriteOutcomeUnknown {
                reason: "lost the leader at 10.9.9.9:8421 mid-call".to_string(),
            }),
            _ => Ok(()),
        }
    }

    fn fail_read(&self) -> Result<(), crate::storage::StorageError> {
        if self.mode.load(std::sync::atomic::Ordering::SeqCst) == 3 {
            return Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::NoLeader,
                reason: "replication lag exceeded; redirect to 10.9.9.9:8421".to_string(),
            });
        }
        Ok(())
    }
}

const FIRST_DEVICE_READ_WORKS: u8 = 5;
const DEVICE_READS_FAIL: u8 = 6;
const GRANT_LISTS_FAIL: u8 = 7;
const RBAC_ROWS_UNAVAILABLE: u8 = 8;
const RBAC_ROWS_UNREADABLE: u8 = 9;

impl ClusterOutage {
    fn fail_rbac_read(&self, key: &[u8]) -> Result<(), crate::storage::StorageError> {
        if !key.starts_with(b"rba:") {
            return Ok(());
        }
        match self.mode.load(std::sync::atomic::Ordering::SeqCst) {
            RBAC_ROWS_UNAVAILABLE => Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::NoLeader,
                reason: "no leader reachable at 10.9.9.9:8421".to_string(),
            }),
            RBAC_ROWS_UNREADABLE => Err(crate::storage::StorageError::DeserializationFailed {
                reason: "bad block at 10.9.9.9".to_string(),
            }),
            _ => Ok(()),
        }
    }

    fn fail_device_read(&self) -> Result<(), crate::storage::StorageError> {
        use std::sync::atomic::Ordering::SeqCst;
        let next = DEVICE_READS_FAIL;
        let ready = FIRST_DEVICE_READ_WORKS;
        match self.mode.compare_exchange(ready, next, SeqCst, SeqCst) {
            Err(mode) if mode == DEVICE_READS_FAIL => {
                Err(crate::storage::StorageError::ClusterUnavailable {
                    cause: crate::storage::ClusterUnavailableCause::NoLeader,
                    reason: "no leader reachable at 10.9.9.9:8421".to_string(),
                })
            }
            _ => Ok(()),
        }
    }
}

impl StorageEngine for ClusterOutage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn serves_reads(&self) -> Result<(), crate::storage::StorageError> {
        if self.mode.load(std::sync::atomic::Ordering::SeqCst) == 4 {
            return Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::NotInContact,
                reason: "not in contact; redirect to 10.9.9.9:8421".to_string(),
            });
        }
        Ok(())
    }
    fn get(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.fail_read()?;
        self.fail_rbac_read(k)?;
        if k.starts_with(b"oauth:ucode:") {
            self.fail_device_read()?;
        }
        self.inner.get(r, k)
    }
    fn put(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
        v: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.fail()?;
        self.inner.put(r, k, v)
    }
    fn delete(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.fail()?;
        self.inner.delete(r, k)
    }
    fn scan(
        &self,
        r: &crate::core::RealmId,
        a: &[u8],
        b: &[u8],
    ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
        self.fail_read()?;
        self.fail_rbac_read(a)?;
        let lists_fail = self.mode.load(std::sync::atomic::Ordering::SeqCst) == GRANT_LISTS_FAIL;
        if lists_fail && (a.starts_with(b"oauth:consent:") || a.starts_with(b"dgrant:")) {
            return Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::NoLeader,
                reason: "no leader reachable at 10.9.9.9:8421".to_string(),
            });
        }
        self.inner.scan(r, a, b)
    }
    fn put_batch(
        &self,
        r: &crate::core::RealmId,
        e: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), crate::storage::StorageError> {
        self.fail()?;
        self.inner.put_batch(r, e)
    }
    fn write_batch(
        &self,
        r: &crate::core::RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), crate::storage::StorageError> {
        self.fail()?;
        self.inner.write_batch(r, puts, deletes)
    }
    fn put_if_absent(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
        v: &[u8],
    ) -> Result<bool, crate::storage::StorageError> {
        self.fail()?;
        self.inner.put_if_absent(r, k, v)
    }
    fn increment_u64(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
    ) -> Result<u64, crate::storage::StorageError> {
        self.fail()?;
        self.inner.increment_u64(r, k)
    }
    fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
        self.inner.list_realms()
    }
    fn begin_snapshot_restore(&self, id: &str) -> Result<(), crate::storage::StorageError> {
        self.inner.begin_snapshot_restore(id)
    }
    fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a_cluster_outage_answers_503_with_retry_after_and_a_stable_code() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(ClusterOutage {
        inner: Arc::new(EmbeddedStorageEngine::open(config).expect("open storage")),
        mode: std::sync::atomic::AtomicU8::new(0),
    });
    let clock = Arc::new(SystemClock) as Arc<dyn crate::core::Clock>;
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac),
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");
    let state = Arc::new(AppState::new_dev(
        Arc::new(identity),
        rbac,
        audit as Arc<dyn AuditEngine>,
        Arc::clone(&clock),
    ));
    let (realm_id, token) = bootstrap_dev(&state).await;

    for (mode, code) in [
        (1, crate::protocol::error_codes::CLUSTER_UNAVAILABLE),
        (
            2,
            crate::protocol::error_codes::CLUSTER_WRITE_OUTCOME_UNKNOWN,
        ),
    ] {
        storage
            .mode
            .store(mode, std::sync::atomic::Ordering::SeqCst);
        let resp = router(Arc::clone(&state))
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/admin/applications")
                    .header("X-Realm-ID", &realm_id)
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"client_name":"outage-app","redirect_uris":["https://example.com/cb"]}"#,
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "mode {mode}"
        );
        let retry_after = resp
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        assert!(
            retry_after.is_some_and(|s| s >= 1),
            "mode {mode}: a 503 must carry Retry-After, got {retry_after:?}"
        );
        let b = axum::body::to_bytes(resp.into_body(), 8_000)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&b).expect("json");
        assert_eq!(body["error_code"], code, "mode {mode}: {body}");
        assert!(
            !body.to_string().contains("10.9.9.9"),
            "mode {mode}: internal detail leaked: {body}"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a_node_out_of_contact_answers_a_bearer_request_503_not_401() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(ClusterOutage {
        inner: Arc::new(EmbeddedStorageEngine::open(config).expect("open storage")),
        mode: std::sync::atomic::AtomicU8::new(0),
    });
    let clock = Arc::new(SystemClock) as Arc<dyn crate::core::Clock>;
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac),
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");
    let state = Arc::new(AppState::new_dev(
        Arc::new(identity),
        rbac,
        audit as Arc<dyn AuditEngine>,
        Arc::clone(&clock),
    ));
    let (realm_id, token) = bootstrap_dev(&state).await;
    let get = |uri: &str| {
        axum::http::Request::builder()
            .method("GET")
            .uri(uri)
            .header("X-Realm-ID", &realm_id)
            .header("Authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .expect("request")
    };
    let resp = router(Arc::clone(&state))
        .oneshot(get("/admin/users"))
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);

    storage.mode.store(4, std::sync::atomic::Ordering::SeqCst);
    let decide = || {
        axum::http::Request::builder()
            .method("POST")
            .uri("/oauth/authorize")
            .header("X-Realm-ID", &realm_id)
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from(r#"{"permission":"docs.read"}"#))
            .expect("request")
    };
    for uri in ["/admin/users", "/userinfo", "/oauth/authorize"] {
        let request = if uri == "/oauth/authorize" {
            decide()
        } else {
            get(uri)
        };
        let resp = router(Arc::clone(&state))
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        let b = axum::body::to_bytes(resp.into_body(), 8_000)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&b).expect("json");
        assert_eq!(
            body["error_code"],
            crate::protocol::error_codes::CLUSTER_UNAVAILABLE,
            "{uri}: {body}"
        );
        assert!(
            !body.to_string().contains("10.9.9.9"),
            "{uri}: internal detail leaked: {body}"
        );
    }
}

#[tokio::test]
async fn an_unreadable_client_is_unavailable_not_third_party() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(ClusterOutage {
        inner: Arc::new(EmbeddedStorageEngine::open(config).expect("open storage")),
        mode: std::sync::atomic::AtomicU8::new(0),
    });
    let clock = Arc::new(SystemClock) as Arc<dyn crate::core::Clock>;
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        rbac,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");
    let client = ClientId::new(uuid::Uuid::new_v4());
    let claims: crate::identity::TokenClaims = serde_json::from_value(serde_json::json!({
        "sub": format!("user_{}", uuid::Uuid::new_v4()),
        "iss": "https://hearth.test",
        "aud": "https://hearth.test",
        "exp": 0,
        "iat": 0,
        "sid": "session_x",
        "tid": "t",
        "token_type": "access",
        "permissions": ["hearth.admin"],
        "client_id": client.as_uuid().to_string(),
    }))
    .expect("claims");
    storage.mode.store(3, std::sync::atomic::Ordering::SeqCst);

    let identity = crate::identity::IdentityFacade::from(Arc::new(identity));
    let err = crate::protocol::admin_auth::token_client_may_administer(
        &identity,
        &RealmId::new(uuid::Uuid::new_v4()),
        &claims,
    )
    .await
    .expect_err("an unreadable client is neither first- nor third-party");
    let (status, axum::Json(body)) = super::auth::identity_error_to_response(&err);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        body["error_code"],
        crate::protocol::error_codes::CLUSTER_UNAVAILABLE,
        "{body}"
    );
}

const WEB_SECRET: [u8; 32] = [7; 32];

struct OutageFixture {
    storage: Arc<ClusterOutage>,
    identity: Arc<EmbeddedIdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
    audit: Arc<dyn AuditEngine>,
    clock: Arc<dyn Clock>,
    dir: tempfile::TempDir,
}

impl OutageFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage = Arc::new(ClusterOutage {
            inner: Arc::new(EmbeddedStorageEngine::open(config).expect("open storage")),
            mode: std::sync::atomic::AtomicU8::new(0),
        });
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let engine = Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&engine),
            Arc::clone(&clock),
        ));
        let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&engine),
            Arc::clone(&clock),
        ));
        let identity = Arc::new(
            EmbeddedIdentityEngine::with_rbac(
                engine,
                Arc::clone(&clock),
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                Arc::clone(&rbac),
                Arc::clone(&audit),
            )
            .expect("identity engine"),
        );
        Self {
            storage,
            identity,
            rbac,
            audit,
            clock,
            dir,
        }
    }

    fn realm(&self, name: &str) -> RealmId {
        self.identity
            .create_realm(&crate::identity::CreateRealmRequest {
                name: name.to_string(),
                config: None,
            })
            .expect("realm")
            .id()
            .clone()
    }

    fn api(&self) -> axum::Router {
        router(Arc::new(AppState::new(
            Arc::clone(&self.identity) as Arc<dyn IdentityEngine>,
            Arc::clone(&self.rbac),
            Arc::clone(&self.audit),
            Arc::clone(&self.clock),
        )))
    }

    fn web(&self) -> axum::Router {
        use crate::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
        let identity = Arc::clone(&self.identity) as Arc<dyn IdentityEngine>;
        let email = Arc::new(
            EmailService::new(
                Arc::new(LoggingEmailSender::new()),
                "Hearth".to_string(),
                None,
                EmailBranding::default(),
                String::new(),
                None,
            )
            .expect("email service"),
        );
        let onboarding = Arc::new(crate::identity::onboarding::OnboardingService::new(
            Arc::clone(&identity),
            Arc::clone(&self.rbac),
            Arc::clone(&email),
            self.dir.path().to_path_buf(),
        ));
        crate::protocol::web::router(crate::protocol::web::WebState::new(
            identity,
            Arc::clone(&self.rbac),
            Arc::clone(&self.audit),
            onboarding,
            crate::protocol::web::CookieSecret::from_bytes(WEB_SECRET),
            Some(email),
            Arc::clone(&self.clock),
        ))
    }

    fn outage(&self, mode: u8) {
        self.storage
            .mode
            .store(mode, std::sync::atomic::Ordering::SeqCst);
    }
}

fn form(uri: &str, body: String) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(body))
        .expect("request")
}

fn page(uri: &str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .uri(uri)
        .body(axum::body::Body::empty())
        .expect("request")
}

async fn assert_unavailable(
    app: axum::Router,
    request: axum::http::Request<axum::body::Body>,
    code: Option<&str>,
) {
    let what = format!("{} {}", request.method(), request.uri());
    let resp = app.oneshot(request).await.expect("response");
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    let body = axum::body::to_bytes(resp.into_body(), 64_000)
        .await
        .expect("body");
    let body = String::from_utf8_lossy(&body);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}: {body}");
    assert!(retry_after.is_some_and(|s| s >= 1), "{what}: Retry-After");
    assert!(!body.contains("10.9.9.9"), "{what}: detail leaked: {body}");
    if let Some(code) = code {
        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["error_code"], code, "{what}: {json}");
    }
}

#[tokio::test]
async fn realm_path_routes_answer_503_while_reads_are_refused() {
    let fixture = OutageFixture::new();
    fixture.realm("acme");
    fixture.outage(3);
    let code = Some(crate::protocol::error_codes::CLUSTER_UNAVAILABLE);
    for uri in [
        "/realms/acme/.well-known/openid-configuration",
        "/realms/acme/.well-known/jwks.json",
        "/realms/acme/userinfo",
    ] {
        assert_unavailable(fixture.api(), page(uri), code).await;
    }
    for uri in [
        "/realms/acme/token",
        "/realms/acme/introspect",
        "/realms/acme/revoke",
    ] {
        let body = "grant_type=refresh_token&refresh_token=x&token=x&client_id=x".to_string();
        assert_unavailable(fixture.api(), form(uri, body), code).await;
    }
    assert_unavailable(fixture.api(), page("/realms/acme/scim/v2/Users"), None).await;
}

#[tokio::test]
async fn hosted_pages_answer_503_while_reads_are_refused() {
    let fixture = OutageFixture::new();
    fixture.realm("acme");
    fixture.outage(3);
    for uri in [
        "/ui/realms/acme/login",
        "/ui/realms/acme/device",
        "/ui/realms/acme/oauth/authorize?client_id=x",
        "/ui/realms/acme/federation/begin?idp=x",
        "/ui/realms/acme/federation/saml/begin?idp=x",
    ] {
        assert_unavailable(fixture.web(), page(uri), None).await;
    }
}

#[tokio::test]
async fn a_client_with_valid_credentials_gets_503_not_401_in_an_outage() {
    use aws_lc_rs::signature::KeyPair as _;
    use base64::Engine as _;

    let fixture = OutageFixture::new();
    let realm = fixture.realm("acme");
    let secret = crate::identity::GeneratedClientSecret::generate();
    let with_secret = fixture
        .identity
        .register_client(
            &realm,
            &crate::identity::RegisterClientRequest {
                client_name: "secret".to_string(),
                generated_client_secret: Some(secret.clone()),
                grant_types: vec!["client_credentials".to_string()],
                ..Default::default()
            },
        )
        .expect("client")
        .client_id()
        .clone();

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let pkcs8 =
        aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
            .expect("key");
    let key = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key");
    let jwks = serde_json::json!({"keys": [{
        "kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "use": "sig",
        "x": b64.encode(key.public_key().as_ref()),
    }]});
    let with_key = fixture
        .identity
        .register_client(
            &realm,
            &crate::identity::RegisterClientRequest {
                client_name: "key".to_string(),
                grant_types: vec!["client_credentials".to_string()],
                jwks: Some(jwks.to_string()),
                ..Default::default()
            },
        )
        .expect("client")
        .client_id()
        .clone();
    let issuer = format!("{}/realms/acme", fixture.identity.oidc_discovery().issuer);
    let assertion = || {
        let id = with_key.as_uuid().to_string();
        let now = fixture.clock.now().as_secs();
        let claims = serde_json::json!({
            "iss": id, "sub": id, "aud": issuer, "exp": now + 60, "iat": now,
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        let signed = format!(
            "{}.{}",
            b64.encode(r#"{"alg":"EdDSA","typ":"JWT","kid":"k1"}"#),
            b64.encode(claims.to_string())
        );
        let signature = b64.encode(key.sign(signed.as_bytes()).as_ref());
        format!(
            "token=x&client_id={}&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A\
             client-assertion-type%3Ajwt-bearer&client_assertion={signed}.{signature}",
            with_key.as_uuid()
        )
    };
    let post = |uri: &str, body: String| {
        let mut request = form(uri, body);
        request.headers_mut().insert(
            "x-realm-id",
            realm.as_uuid().to_string().parse().expect("header"),
        );
        request
    };
    let secret_form = format!(
        "token=x&client_id={}&client_secret={}",
        with_secret.as_uuid(),
        secret.expose()
    );
    let code = Some(crate::protocol::error_codes::CLUSTER_UNAVAILABLE);

    for uri in ["/introspect", "/revoke"] {
        for body in [secret_form.clone(), assertion()] {
            let resp = fixture
                .api()
                .oneshot(post(uri, body))
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::OK, "{uri} before the outage");
        }
        fixture.outage(3);
        assert_unavailable(fixture.api(), post(uri, secret_form.clone()), code).await;
        assert_unavailable(fixture.api(), post(uri, assertion()), code).await;
        fixture.outage(1);
        assert_unavailable(fixture.api(), post(uri, assertion()), code).await;
        fixture.outage(0);
    }
}

fn cookie_pair(cookie: &str) -> String {
    cookie.split(';').next().unwrap_or_default().to_string()
}

struct DeviceSignIn {
    fixture: OutageFixture,
    realm: RealmId,
    user: crate::core::UserId,
    user_code: String,
    cookies: crate::protocol::web::auth::IssuedCookies,
}

impl DeviceSignIn {
    fn new() -> Self {
        let fixture = OutageFixture::new();
        let realm = fixture.realm("acme");
        let user = fixture
            .identity
            .create_user(
                &realm,
                &crate::identity::CreateUserRequest {
                    email: "ann@example.com".to_string(),
                    display_name: "Ann".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: std::collections::BTreeMap::default(),
                },
            )
            .expect("user")
            .id()
            .clone();
        let client = fixture
            .identity
            .register_client(
                &realm,
                &crate::identity::RegisterClientRequest {
                    client_name: "tv".to_string(),
                    grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
                    require_consent: true,
                    ..Default::default()
                },
            )
            .expect("client")
            .client_id()
            .clone();
        let user_code = fixture
            .identity
            .device_authorize(
                &realm,
                &crate::identity::DeviceAuthorizationRequest {
                    client_id: client,
                    scope: Some("openid".to_string()),
                    resource: None,
                },
            )
            .expect("device code")
            .user_code;
        let session = fixture
            .identity
            .create_session(&realm, &user, &crate::identity::SessionContext::default())
            .expect("session");
        let secret = crate::protocol::web::CookieSecret::from_bytes(WEB_SECRET);
        let cookies =
            crate::protocol::web::auth::issue_auth_cookies(&secret, &realm, session.id(), false);
        Self {
            fixture,
            realm,
            user,
            user_code,
            cookies,
        }
    }

    fn submit(&self, decision: &str) -> axum::http::Request<axum::body::Body> {
        let code = &self.user_code;
        let token = self.csrf_token();
        self.signed_in(form(
            "/ui/device",
            format!("user_code={code}&csrf_token={token}{decision}"),
        ))
    }

    fn csrf_token(&self) -> String {
        let csrf = cookie_pair(&self.cookies.csrf_cookie);
        csrf.split_once('=').expect("csrf cookie").1.to_string()
    }

    fn signed_in(
        &self,
        mut request: axum::http::Request<axum::body::Body>,
    ) -> axum::http::Request<axum::body::Body> {
        let cookie = format!(
            "{}; {}",
            cookie_pair(&self.cookies.session_cookie),
            cookie_pair(&self.cookies.csrf_cookie)
        );
        request
            .headers_mut()
            .insert("cookie", cookie.parse().expect("cookie"));
        request
    }

    async fn landing(&self, decision: &str) -> String {
        let answer = self.fixture.web().oneshot(self.submit(decision)).await;
        let answer = answer.expect("answer");
        assert_eq!(answer.status(), StatusCode::SEE_OTHER, "{decision}");
        let location = answer.headers().get("location").expect("location");
        location.to_str().expect("ascii").to_string()
    }
}

#[tokio::test]
async fn the_device_page_answers_503_when_the_code_cannot_be_read() {
    for (decision, outage) in [
        ("", DEVICE_READS_FAIL),
        ("&decision=approve", DEVICE_READS_FAIL),
        ("&decision=approve", FIRST_DEVICE_READ_WORKS),
        ("&decision=deny", DEVICE_READS_FAIL),
    ] {
        let device = DeviceSignIn::new();
        device.fixture.outage(outage);
        assert_unavailable(device.fixture.web(), device.submit(decision), None).await;
        device.fixture.outage(0);
        let consents = device
            .fixture
            .identity
            .list_consents_by_user(&device.realm, &device.user)
            .expect("consents");
        assert_eq!(consents.len(), 0, "after {decision:?}");
        let landing = device.landing("&decision=approve").await;
        assert_eq!(landing, "/ui/device?flash=approved", "after {decision:?}");
    }
}

#[tokio::test]
async fn a_sign_out_that_did_not_happen_is_not_shown_as_one() {
    let device = DeviceSignIn::new();
    let sign_out = || {
        let body = format!("_csrf={}", device.csrf_token());
        device.signed_in(form("/ui/logout", body))
    };
    for outage in [1, 2] {
        device.fixture.outage(outage);
        let answer = device.fixture.web().oneshot(sign_out()).await;
        let answer = answer.expect("answer");
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            answer.headers().get("set-cookie").is_none(),
            "the browser keeps its session and can sign out again"
        );
    }
    device.fixture.outage(0);
    let answer = device.fixture.web().oneshot(sign_out()).await;
    assert_eq!(answer.expect("answer").status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_device_code_that_was_approved_twice_is_invalid_not_an_error() {
    let device = DeviceSignIn::new();
    let approve = "&decision=approve";
    assert_eq!(device.landing(approve).await, "/ui/device?flash=approved");
    assert_eq!(device.landing(approve).await, "/ui/device?flash=invalid");
}

#[tokio::test]
async fn a_list_of_apps_that_cannot_be_read_is_not_shown_as_empty() {
    let device = DeviceSignIn::new();
    let lists = [
        "/ui/account/applications",
        "/ui/account/consents",
        "/ui/consent/delegations",
    ];
    for uri in lists {
        let answer = device.fixture.web().oneshot(device.signed_in(page(uri)));
        assert_eq!(answer.await.expect("answer").status(), StatusCode::OK);
    }
    device.fixture.outage(GRANT_LISTS_FAIL);
    for uri in lists {
        assert_unavailable(device.fixture.web(), device.signed_in(page(uri)), None).await;
    }
}

#[tokio::test]
async fn revoking_all_apps_says_so_when_one_stays() {
    let device = DeviceSignIn::new();
    let approved = device.landing("&decision=approve").await;
    assert_eq!(approved, "/ui/device?flash=approved");
    let revoke_all = || {
        let body = format!("_csrf={}", device.csrf_token());
        device.signed_in(form("/ui/account/consents/revoke-all", body))
    };
    device.fixture.outage(1);
    let answer = device.fixture.web().oneshot(revoke_all()).await;
    assert_eq!(
        answer.expect("answer").status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    device.fixture.outage(0);
    let answer = device.fixture.web().oneshot(revoke_all()).await;
    assert_eq!(answer.expect("answer").status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn answers_of_the_admin_api_are_not_cached() {
    let fixture = OutageFixture::new();
    for request in [
        page("/admin/users"),
        page("/admin/applications"),
        form("/clients", String::new()),
    ] {
        let uri = request.uri().clone();
        let answer = fixture.api().oneshot(request).await.expect("answer");
        let cache = answer.headers().get(axum::http::header::CACHE_CONTROL);
        assert_eq!(
            cache.map(axum::http::HeaderValue::as_bytes),
            Some(&b"no-store"[..]),
            "{uri}"
        );
    }
}

#[tokio::test]
async fn an_admin_call_whose_rights_cannot_be_read_answers_503() {
    use crate::rbac::{AssignRoleRequest, CreateRoleRequest, Scope, Subject};
    let fixture = OutageFixture::new();
    let realm = fixture.realm("acme");
    fixture
        .identity
        .update_realm(
            &realm,
            &crate::identity::UpdateRealmRequest {
                config: Some(crate::identity::RealmConfig {
                    dcr_policy: Some(crate::identity::DcrPolicy::Authenticated),
                    ..crate::identity::RealmConfig::default()
                }),
                ..crate::identity::UpdateRealmRequest::default()
            },
        )
        .expect("policy");
    let user = fixture
        .identity
        .create_user(
            &realm,
            &crate::identity::CreateUserRequest {
                email: "admin@acme.test".to_string(),
                display_name: "Admin".to_string(),
                ..crate::identity::CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    fixture.rbac.seed_realm(&realm).expect("seed");
    let role_id = fixture
        .rbac
        .get_role_by_name(&realm, "realm.admin")
        .expect("lookup")
        .expect("seeded role")
        .id;
    fixture
        .rbac
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
    let session = fixture
        .identity
        .create_session(&realm, &user, &crate::identity::SessionContext::default())
        .expect("session");
    let tokens = fixture
        .identity
        .issue_tokens(&realm, &user, session.id())
        .expect("tokens");
    let call = |method: &str, uri: &str, body: &'static str| {
        axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .header("Authorization", format!("Bearer {}", tokens.access_token()))
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from(body))
            .expect("request")
    };
    let registration = r#"{"client_name":"app","redirect_uris":["https://app.example.com/cb"]}"#;
    let resp = fixture
        .api()
        .oneshot(call("GET", "/admin/users", ""))
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);

    fixture
        .rbac
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "changes-something".to_string(),
                ..CreateRoleRequest::default()
            },
        )
        .expect("role");
    let code = Some(crate::protocol::error_codes::CLUSTER_UNAVAILABLE);
    for mode in [RBAC_ROWS_UNAVAILABLE, RBAC_ROWS_UNREADABLE] {
        fixture.outage(mode);
        assert_unavailable(fixture.api(), call("GET", "/admin/users", ""), code).await;
        assert_unavailable(fixture.api(), call("GET", "/scim/v2/Users", ""), None).await;
        assert_unavailable(fixture.api(), call("POST", "/register", registration), code).await;
    }
}
