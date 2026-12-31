use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use axum::body::{to_bytes, Body, Bytes};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{ClientId, Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::{
    AuthorizationRequest, ClientTrustLevel, CodeChallengeMethod, CreateRealmRequest,
    CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
    PushedAuthorizationRequest, RegisterClientRequest, SessionContext, TokenIssuanceContext,
    UpdateClientRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, EmbeddedRbacEngine, RbacEngine, Scope, Subject};
use hearth::storage::{
    ClusterUnavailableCause, EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageEngine,
    StorageError,
};
use serde_json::{json, Value};
use tower::ServiceExt as _;

const REDIRECT: &str = "https://app.example.com/cb";
const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01234567";
const SECRET: &str = "backend-secret-0123456789abcdef!";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const NOW: i64 = 1_700_000_000;

fn sha256_b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data))
}

fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("a JWT payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64")).expect("claims")
}

fn unique() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[derive(Default)]
struct Faults {
    refuse_next: AtomicI64,
    refuse_all: AtomicBool,
    refused: AtomicBool,
}

impl Faults {
    fn check(&self) -> Result<(), StorageError> {
        if !self.refuse_all.load(Ordering::SeqCst) {
            return Ok(());
        }
        Err(self.unavailable())
    }

    fn unavailable(&self) -> StorageError {
        self.refused.store(true, Ordering::SeqCst);
        StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::NotInContact,
            reason: "injected".into(),
        }
    }
}

struct FaultStorage {
    inner: EmbeddedStorageEngine,
    faults: Arc<Faults>,
}

type Pair = (Vec<u8>, Vec<u8>);

impl StorageEngine for FaultStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn serves_reads(&self) -> Result<(), StorageError> {
        self.faults.check()?;
        if self.faults.refuse_next.fetch_sub(1, Ordering::SeqCst) > 0 {
            return Err(self.faults.unavailable());
        }
        self.inner.serves_reads()
    }
    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.faults.check()?;
        self.inner.get(realm, key)
    }
    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm, key, value)
    }
    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm, key)
    }
    fn scan(&self, realm: &RealmId, a: &[u8], b: &[u8]) -> Result<Vec<ScanEntry>, StorageError> {
        self.faults.check()?;
        self.inner.scan(realm, a, b)
    }
    fn put_batch(&self, realm: &RealmId, entries: &[Pair]) -> Result<(), StorageError> {
        self.inner.put_batch(realm, entries)
    }
    fn write_batch(
        &self,
        realm: &RealmId,
        puts: &[Pair],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.inner.write_batch(realm, puts, deletes)
    }
    fn put_if_absent(&self, realm: &RealmId, k: &[u8], v: &[u8]) -> Result<bool, StorageError> {
        self.inner.put_if_absent(realm, k, v)
    }
    fn increment_u64(&self, realm: &RealmId, key: &[u8]) -> Result<u64, StorageError> {
        self.inner.increment_u64(realm, key)
    }
    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }
    fn begin_snapshot_restore(&self, id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(id)
    }
    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

struct Key(Ed25519KeyPair);

impl Key {
    fn new() -> Self {
        let pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).expect("key");
        Self(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key pair"))
    }

    fn x(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.public_key().as_ref())
    }

    fn jkt(&self) -> String {
        sha256_b64(format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, self.x()).as_bytes())
    }

    fn proof(&self, claims: &Value) -> String {
        let header = json!({"alg": "EdDSA", "typ": "dpop+jwt",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": self.x()}});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = URL_SAFE_NO_PAD.encode(self.0.sign(input.as_bytes()).as_ref());
        format!("{input}.{signature}")
    }
}

struct Env {
    id: Arc<dyn IdentityEngine>,
    faults: Arc<Faults>,
    app: axum::Router,
    issuer: String,
    realm: RealmId,
    realm_name: String,
    admin: UserId,
    public: ClientId,
    backend: ClientId,
    _dir: tempfile::TempDir,
}

fn env() -> Env {
    let dir = tempfile::tempdir().expect("directory");
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(NOW * 1_000_000)));
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.clock = Arc::clone(&clock);
    let faults = Arc::new(Faults::default());
    let storage: Arc<dyn StorageEngine> = Arc::new(FaultStorage {
        inner: EmbeddedStorageEngine::open(config).expect("storage"),
        faults: Arc::clone(&faults),
    });
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let id: Arc<dyn IdentityEngine> = Arc::new(
        EmbeddedIdentityEngine::with_rbac(
            storage,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&rbac),
            Arc::clone(&audit),
        )
        .expect("identity"),
    );
    let realm_name = format!("dpop-{}", unique());
    let realm = id
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    rbac.seed_realm(&realm).expect("seed");
    let admin = id
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "holder@example.com".into(),
                display_name: "Holder".into(),
                ..Default::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    let role = rbac
        .get_role_by_name(&realm, "realm.admin")
        .expect("role lookup")
        .expect("realm.admin");
    rbac.assign_role(
        &realm,
        &AssignRoleRequest {
            subject: Subject::User(admin.clone()),
            role_id: role.id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("assign");
    let register = |name: &str, secret: Option<&str>, grants: &[&str]| {
        id.register_client(
            &realm,
            &RegisterClientRequest {
                client_name: name.into(),
                redirect_uris: vec![REDIRECT.into()],
                client_secret: secret.map(Into::into),
                grant_types: grants.iter().map(|g| (*g).to_string()).collect(),
                trust_level: ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("client")
        .client_id()
        .clone()
    };
    let code_grants = ["authorization_code", "refresh_token"];
    let public = register("app", None, &code_grants);
    let backend = register("backend", Some(SECRET), &["client_credentials", EXCHANGE]);
    let issuer = id.oidc_discovery().issuer;
    let app = router(Arc::new(AppState::new(Arc::clone(&id), rbac, audit, clock)));
    Env {
        id,
        faults,
        app,
        issuer,
        realm,
        realm_name,
        admin,
        public,
        backend,
        _dir: dir,
    }
}

type Reply = (StatusCode, Value);

impl Env {
    fn paths(&self, tail: &str) -> [String; 2] {
        [
            tail.to_string(),
            format!("/realms/{}{tail}", self.realm_name),
        ]
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, 1 << 20).await.expect("body");
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (parts.status, parts.headers, json)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        proof: Option<&str>,
    ) -> axum::http::request::Builder {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("X-Realm-ID", self.realm.as_uuid().to_string());
        if let Some(proof) = proof {
            request = request.header("DPoP", proof);
        }
        request
    }

    async fn post(&self, path: &str, body: &Value, proof: Option<&str>) -> Reply {
        let request = self
            .request("POST", path, proof)
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let (status, _, json) = self.send(request).await;
        (status, json)
    }

    async fn get(&self, path: &str, authorization: String, proof: Option<&str>) -> Reply {
        let request = self
            .request("GET", path, proof)
            .header("Authorization", authorization)
            .body(Body::empty())
            .expect("request");
        let (status, _, json) = self.send(request).await;
        (status, json)
    }

    async fn proof(&self, key: &Key, path: &str) -> String {
        let probe = self
            .request("POST", "/token", None)
            .header("Content-Type", "application/json")
            .body(Body::from(r#"{"grant_type":"probe"}"#))
            .expect("request");
        let (_, headers, _) = self.send(probe).await;
        let nonce = headers["DPoP-Nonce"].to_str().expect("nonce");
        key.proof(
            &json!({"htm": "POST", "htu": format!("{}{path}", self.issuer),
            "iat": NOW, "jti": unique(), "nonce": nonce}),
        )
    }

    fn resource_proof(&self, key: &Key, path: &str, token: &str) -> String {
        key.proof(
            &json!({"htm": "GET", "htu": format!("{}{path}", self.issuer),
            "iat": NOW, "jti": unique(), "ath": sha256_b64(token.as_bytes())}),
        )
    }

    fn code(&self, dpop_jkt: Option<String>) -> String {
        self.id
            .authorize(
                &self.realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: self.public.clone(),
                    redirect_uri: REDIRECT.into(),
                    response_type: "code".into(),
                    scope: "openid".into(),
                    state: "s".into(),
                    nonce: None,
                    dpop_jkt,
                    code_challenge: Some(sha256_b64(VERIFIER.as_bytes())),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    resource: None,
                    user_id: self.admin.clone(),
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize")
            .code()
            .to_string()
    }

    async fn redeem(&self, path: &str, code: &str, key: Option<&Key>) -> Reply {
        let body = json!({"grant_type": "authorization_code", "code": code,
            "client_id": self.public.as_uuid().to_string(), "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER});
        let proof = match key {
            Some(key) => Some(self.proof(key, path).await),
            None => None,
        };
        self.post(path, &body, proof.as_deref()).await
    }

    async fn refresh(&self, path: &str, token: &Value, key: Option<&Key>) -> Reply {
        let body = json!({"grant_type": "refresh_token", "refresh_token": token,
            "client_id": self.public.as_uuid().to_string()});
        let proof = match key {
            Some(key) => Some(self.proof(key, path).await),
            None => None,
        };
        self.post(path, &body, proof.as_deref()).await
    }

    async fn bound_token(&self, key: &Key) -> String {
        let (status, body) = self.redeem("/token", &self.code(None), Some(key)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["access_token"].as_str().expect("token").to_string();
        assert_eq!(claims_of(&token)["cnf"]["jkt"], json!(key.jkt()));
        token
    }

    fn plain_token(&self, client: Option<&ClientId>) -> String {
        let session = self
            .id
            .create_session(&self.realm, &self.admin, &SessionContext::default())
            .expect("session");
        self.id
            .issue_tokens_with_context(
                &self.realm,
                &self.admin,
                session.id(),
                &TokenIssuanceContext {
                    amr: Vec::new(),
                    client_id: client.cloned(),
                    granted_scopes: BTreeSet::from(["openid".to_string()]),
                    oid: None,
                    resource: None,
                    dpop_jkt: None,
                },
            )
            .expect("token")
            .access_token()
            .to_string()
    }

    fn backend_body(&self, grant: &str) -> Value {
        json!({"grant_type": grant, "client_id": self.backend.as_uuid().to_string(),
            "client_secret": SECRET})
    }

    fn require_dpop(&self, client: &ClientId, required: bool) {
        self.id
            .update_client(
                &self.realm,
                client,
                &UpdateClientRequest {
                    dpop_bound_access_tokens: Some(required),
                    ..Default::default()
                },
            )
            .expect("update client");
    }
}

#[tokio::test]
async fn the_authorization_scheme_must_match_the_token() {
    let env = env();
    let key = Key::new();
    let bound = env.bound_token(&key).await;
    let plain = env.plain_token(None);
    let realm_userinfo = format!("/realms/{}/userinfo", env.realm_name);
    for path in [
        "/userinfo",
        realm_userinfo.as_str(),
        "/v1/me/permissions",
        "/oauth/consents",
        "/admin/users",
        "/scim/v2/Users",
    ] {
        for scheme in ["DPoP", "dpop"] {
            let proof = env.resource_proof(&key, path, &bound);
            let served = env
                .get(path, format!("{scheme} {bound}"), Some(&proof))
                .await;
            assert_eq!(served.0, StatusCode::OK, "{path} {scheme}: {}", served.1);
        }
        let proof = env.resource_proof(&key, path, &bound);
        for (authorization, proof, why) in [
            (
                format!("Bearer {bound}"),
                Some(proof.as_str()),
                "bound, as Bearer",
            ),
            (
                format!("Bearer {bound}"),
                None,
                "bound, as Bearer, no proof",
            ),
            (format!("DPoP {bound}"), None, "bound, no proof"),
            (format!("DPoP {plain}"), None, "unbound, as DPoP"),
        ] {
            let refused = env.get(path, authorization, proof).await;
            assert_eq!(refused.0, StatusCode::UNAUTHORIZED, "{path} {why}");
        }
        let served = env.get(path, format!("Bearer {plain}"), None).await;
        assert_eq!(served.0, StatusCode::OK, "{path} unbound: {}", served.1);
    }
}

#[tokio::test]
async fn introspection_names_the_key_of_a_bound_token() {
    let env = env();
    let key = Key::new();
    for (token_path, path) in env.paths("/token").iter().zip(env.paths("/introspect")) {
        for bound in [true, false] {
            let proof = env.proof(&key, token_path).await;
            let proof = bound.then_some(proof.as_str());
            let issued = env
                .post(token_path, &env.backend_body("client_credentials"), proof)
                .await;
            assert_eq!(issued.0, StatusCode::OK, "{}", issued.1);
            let mut body = env.backend_body("");
            body["token"] = issued.1["access_token"].clone();
            let (_, answer) = env.post(&path, &body, None).await;
            assert_eq!(answer["active"], true, "{path}: {answer}");
            let (kind, jkt) = if bound {
                ("DPoP", json!(key.jkt()))
            } else {
                ("Bearer", Value::Null)
            };
            assert_eq!(answer["token_type"], kind, "{path}");
            assert_eq!(answer["cnf"]["jkt"], jkt, "{path}");
        }
    }
}

#[tokio::test]
async fn token_exchange_needs_a_proof_when_the_client_requires_dpop() {
    let env = env();
    env.require_dpop(&env.backend, true);
    for path in env.paths("/token") {
        let mut body = env.backend_body(EXCHANGE);
        body["subject_token"] = json!(env.plain_token(Some(&env.backend)));
        body["subject_token_type"] = json!(ACCESS_TYPE);
        let (status, refused) = env.post(&path, &body, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {refused}");
        assert_eq!(refused["error"], "invalid_dpop_proof", "{path}");
        let proof = env.proof(&Key::new(), &path).await;
        let (status, issued) = env.post(&path, &body, Some(&proof)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {issued}");
        assert_eq!(issued["token_type"], "DPoP", "{path}");
    }
}

#[tokio::test]
async fn the_first_proof_on_a_refresh_binds_a_public_clients_grant() {
    let env = env();
    for path in env.paths("/token") {
        for required in [false, true] {
            env.require_dpop(&env.public, false);
            let (_, first) = env.redeem(&path, &env.code(None), None).await;
            assert_eq!(first["token_type"], "Bearer", "{first}");
            env.require_dpop(&env.public, required);
            let key = Key::new();
            let (_, second) = env
                .refresh(&path, &first["refresh_token"], Some(&key))
                .await;
            assert_eq!(second["token_type"], "DPoP", "{second}");
            let refresh = &second["refresh_token"];
            let bound_to = claims_of(refresh.as_str().expect("refresh token"));
            assert_eq!(bound_to["cnf"]["jkt"], json!(key.jkt()));

            let other = env.refresh(&path, refresh, Some(&Key::new())).await;
            assert_eq!(other.0, StatusCode::UNAUTHORIZED, "{path}: {}", other.1);
            let none = env.refresh(&path, refresh, None).await;
            assert!(none.0.is_client_error(), "{path}: {}", none.1);
            let own = env.refresh(&path, refresh, Some(&key)).await;
            assert_eq!(own.0, StatusCode::OK, "{path}: {}", own.1);
        }
    }
}

fn assert_not_served(status: StatusCode, what: &str) {
    assert!(
        status == StatusCode::SERVICE_UNAVAILABLE || status == StatusCode::UNAUTHORIZED,
        "{what}: {status}"
    );
}

#[tokio::test]
async fn a_failed_token_check_does_not_skip_the_proof() {
    let env = env();
    let token = env.bound_token(&Key::new()).await;
    for path in ["/admin/users", "/scim/v2/Users"] {
        for scheme in ["Bearer", "DPoP"] {
            env.faults.refused.store(false, Ordering::SeqCst);
            env.faults.refuse_next.store(1, Ordering::SeqCst);
            let (status, _) = env.get(path, format!("{scheme} {token}"), None).await;
            assert!(env.faults.refused.load(Ordering::SeqCst), "one read failed");
            assert_not_served(status, path);
        }
    }
}

#[tokio::test]
async fn a_slow_body_does_not_outlast_the_proof_check() {
    let env = env();
    let token = env.bound_token(&Key::new()).await;
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    let body = Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(receiver));
    let request = env
        .request("POST", "/scim/v2/Users", None)
        .header("Authorization", format!("DPoP {token}"))
        .header("Content-Type", "application/vnd.x+json")
        .body(body)
        .expect("request");
    env.faults.refuse_all.store(true, Ordering::SeqCst);
    let call = tokio::spawn(env.app.clone().oneshot(request));
    let started = std::time::Instant::now();
    while !env.faults.refused.load(Ordering::SeqCst) && !call.is_finished() {
        assert!(
            started.elapsed().as_secs() < 20,
            "the token check never ran"
        );
        tokio::task::yield_now().await;
    }
    env.faults.refuse_all.store(false, Ordering::SeqCst);
    let user = json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "late@example.com", "displayName": "Late",
        "emails": [{"value": "late@example.com", "primary": true}]});
    let sent = sender.send(Ok(Bytes::from(user.to_string()))).await;
    drop(sender);
    let status = call.await.expect("task").expect("response").status();
    assert_not_served(status, "create a user");
    let created = env.id.get_user_by_email(&env.realm, "late@example.com");
    assert!(created.expect("lookup").is_none(), "body sent: {sent:?}");
}

#[tokio::test]
async fn a_code_bound_to_a_key_needs_that_key() {
    let env = env();
    for path in env.paths("/token") {
        let key = Key::new();
        let bound = || env.code(Some(key.jkt()));
        for (who, other) in [("another key", Some(Key::new())), ("no proof", None)] {
            let (status, body) = env.redeem(&path, &bound(), other.as_ref()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {who}: {body}");
            assert_eq!(body["error"], "invalid_grant", "{path} {who}");
        }
        let (status, body) = env.redeem(&path, &bound(), Some(&key)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
}

impl Env {
    fn push_body(&self) -> Value {
        json!({"client_id": self.public.as_uuid().to_string(), "redirect_uri": REDIRECT,
            "scope": "openid", "state": "s", "response_type": "code",
            "code_challenge": sha256_b64(VERIFIER.as_bytes()), "code_challenge_method": "S256"})
    }

    async fn authorize_json(&self, mut body: Value) -> Reply {
        body["user_id"] = json!(self.admin.as_uuid().to_string());
        let request = self
            .request("POST", "/authorize", None)
            .header("Content-Type", "application/json")
            .header(
                "Authorization",
                format!("Bearer {}", self.plain_token(None)),
            )
            .body(Body::from(body.to_string()))
            .expect("request");
        let (status, _, json) = self.send(request).await;
        (status, json)
    }
}

#[tokio::test]
async fn a_push_binds_the_code_to_the_key_it_names_or_proves() {
    let env = env();
    for path in env.paths("/as/par") {
        for proven in [false, true] {
            let key = Key::new();
            let mut body = env.push_body();
            let proof = env.proof(&key, &path).await;
            if !proven {
                body["dpop_jkt"] = json!(key.jkt());
            }
            let proof = proven.then_some(proof.as_str());
            for (who, redeemer, expected) in [
                ("another key", Some(&Key::new()), StatusCode::BAD_REQUEST),
                ("the key", Some(&key), StatusCode::OK),
            ] {
                let proof = match proof {
                    Some(_) => Some(env.proof(&key, &path).await),
                    None => None,
                };
                let (status, pushed) = env.post(&path, &body, proof.as_deref()).await;
                assert_eq!(status, StatusCode::CREATED, "{path}: {pushed}");
                let request_uri = &pushed["request_uri"];
                let (status, answer) = env
                    .authorize_json(json!({ "request_uri": request_uri }))
                    .await;
                assert_eq!(status, StatusCode::OK, "{answer}");
                let code = answer["code"].as_str().expect("code");
                let (status, answer) = env.redeem("/token", code, redeemer).await;
                assert_eq!(status, expected, "{path} {who}: {answer}");
            }
        }
    }
}

#[tokio::test]
async fn a_push_with_a_bad_proof_or_key_name_is_refused() {
    let env = env();
    for path in env.paths("/as/par") {
        let key = Key::new();
        let mut named = env.push_body();
        named["dpop_jkt"] = json!(Key::new().jkt());
        let proof = env.proof(&key, &path).await;
        let mut nonsense = env.push_body();
        nonsense["dpop_jkt"] = json!("not-a-thumbprint");
        for (body, proof, error) in [
            (env.push_body(), Some("not-a-jwt"), "invalid_dpop_proof"),
            (named, Some(proof.as_str()), "invalid_dpop_proof"),
            (nonsense, None, "invalid_request"),
        ] {
            let (status, answer) = env.post(&path, &body, proof).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {answer}");
            assert_eq!(answer["error"], error, "{path}: {answer}");
        }
    }
}

#[tokio::test]
async fn a_push_needs_a_proof_with_the_nonce_of_the_server() {
    let env = env();
    let key = Key::new();
    for path in env.paths("/as/par") {
        for nonce in [None, Some("made-up")] {
            let claims = json!({"htm": "POST", "htu": format!("{}{path}", env.issuer),
                "iat": NOW, "jti": unique(), "nonce": nonce});
            let request = env
                .request("POST", &path, Some(&key.proof(&claims)))
                .header("Content-Type", "application/json")
                .body(Body::from(env.push_body().to_string()))
                .expect("request");
            let (status, headers, answer) = env.send(request).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{path} {nonce:?}: {answer}"
            );
            assert_eq!(
                answer["error"], "use_dpop_nonce",
                "{path} {nonce:?}: {answer}"
            );
            assert!(headers.contains_key("DPoP-Nonce"), "{path} {nonce:?}");
        }
    }
}

#[tokio::test]
async fn two_proofs_are_refused() {
    let env = env();
    let key = Key::new();
    let token = env.bound_token(&key).await;
    let mut requests = Vec::new();
    for path in ["/token", "/as/par"] {
        let body = match path {
            "/token" => json!({"grant_type": "authorization_code", "code": env.code(None),
                "client_id": env.public.as_uuid(), "redirect_uri": REDIRECT,
                "code_verifier": VERIFIER}),
            _ => env.push_body(),
        };
        let request = env
            .request("POST", path, Some(&env.proof(&key, path).await))
            .header("DPoP", env.proof(&key, path).await)
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        requests.push((path, request, StatusCode::BAD_REQUEST));
    }
    for path in ["/userinfo", "/v1/me/permissions"] {
        let proof = env.resource_proof(&key, path, &token);
        let request = env
            .request("GET", path, Some(&proof))
            .header("DPoP", env.resource_proof(&key, path, &token))
            .header("Authorization", format!("DPoP {token}"))
            .body(Body::empty())
            .expect("request");
        requests.push((path, request, StatusCode::UNAUTHORIZED));
    }
    for (path, request, expected) in requests {
        let (status, _, answer) = env.send(request).await;
        assert_eq!(status, expected, "{path}: {answer}");
        assert_eq!(answer["error"], "invalid_dpop_proof", "{path}: {answer}");
    }
}

#[tokio::test]
async fn the_json_authorize_request_can_bind_the_code() {
    let env = env();
    for name in ["dpop_jkt", "dpopJkt"] {
        let key = Key::new();
        let mut body = env.push_body();
        body[name] = json!(key.jkt());
        let (status, answer) = env.authorize_json(body).await;
        assert_eq!(status, StatusCode::OK, "{name}: {answer}");
        let code = answer["code"].as_str().expect("code");
        let (status, answer) = env.redeem("/token", code, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {answer}");
    }
}

#[tokio::test]
async fn the_json_authorize_request_refuses_an_unknown_member() {
    let env = env();
    for name in ["dpop_jtk", "request", "max_age"] {
        let mut body = env.push_body();
        body[name] = json!("x");
        let (status, answer) = env.authorize_json(body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{name}: {answer}");
    }
}

#[tokio::test]
async fn a_push_keeps_the_key_for_the_browser_page() {
    let env = env();
    let jkt = Key::new().jkt();
    let pushed = env
        .id
        .push_authorization_request(
            &env.realm,
            &PushedAuthorizationRequest {
                max_age: None,
                id_token_hint: None,
                login_hint: None,
                client_id: env.public.clone(),
                redirect_uri: REDIRECT.into(),
                scope: "openid".into(),
                state: "s".into(),
                resource: None,
                organization: None,
                response_type: "code".into(),
                code_challenge: Some(sha256_b64(VERIFIER.as_bytes())),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                dpop_jkt: Some(jkt.clone()),
                request: None,
                response_mode: None,
                prompt: None,
            },
        )
        .expect("push");
    let stored = env
        .id
        .consume_par(&env.realm, &pushed.request_uri)
        .expect("stored request");
    assert_eq!(json!(stored)["dpop_jkt"], json!(jkt));
}
