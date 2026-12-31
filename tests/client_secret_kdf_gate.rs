use hearth_test_support::common;

use std::time::Duration;

use hearth::core::{ClientId, RealmId};
use hearth::identity::{
    ClientTrustLevel, CreateRealmRequest, GeneratedClientSecret, KdfGateConfig,
    RegisterClientRequest,
};

const ARGON2_SECRET: &str = "operator-chosen-client-secret-1!";

fn register(h: &common::TestHarness, realm: &RealmId, secret: RegisterSecret) -> ClientId {
    let (client_secret, generated_client_secret) = match secret {
        RegisterSecret::Argon2 => (Some(ARGON2_SECRET.to_string()), None),
        RegisterSecret::Generated(s) => (None, Some(s)),
    };
    h.identity()
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("client-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                client_secret,
                generated_client_secret,
                grant_types: vec!["client_credentials".to_string()],
                trust_level: ClientTrustLevel::FirstParty,
                ..RegisterClientRequest::default()
            },
        )
        .expect("register client")
        .client_id()
        .clone()
}

enum RegisterSecret {
    Argon2,
    Generated(GeneratedClientSecret),
}

async fn post(
    url: String,
    realm: Option<&RealmId>,
    client: &ClientId,
    secret: &str,
    form: &[(&str, &str)],
) -> reqwest::Response {
    let mut req = reqwest::Client::new()
        .post(url)
        .basic_auth(client.as_uuid().to_string(), Some(secret))
        .form(form);
    if let Some(realm) = realm {
        req = req.header("X-Realm-ID", realm.as_uuid().to_string());
    }
    req.send().await.expect("request")
}

async fn assert_shed(resp: reqwest::Response, what: &str) {
    assert_eq!(
        resp.status().as_u16(),
        503,
        "{what}: an Argon2id client-secret verification must be shed by the saturated KDF \
         gate, not run ungated"
    );
    assert!(
        resp.headers().contains_key("retry-after"),
        "{what}: a shed response must carry Retry-After"
    );
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert_eq!(
        body["error_code"], "HEARTH_RATE_LIMITED",
        "{what}: a shed response carries the machine-readable error code: {body}"
    );
}

async fn introspect(
    base: &str,
    realm: &RealmId,
    client: &ClientId,
    secret: &str,
) -> reqwest::Response {
    post(
        format!("{base}/introspect"),
        Some(realm),
        client,
        secret,
        &[("token", "not-a-token")],
    )
    .await
}

async fn occupy_the_only_permit() -> (std::sync::mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = tokio::spawn(async move {
        let _ = hearth::identity::gate()
            .run(move || {
                let _ = tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(30));
            })
            .await;
    });
    rx.await.expect("holder acquired the only permit");
    (release_tx, holder)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn argon2_client_secrets_are_verified_behind_the_kdf_gate() {
    let installed = hearth::identity::init_gate(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(40),
        retry_after: Duration::from_secs(2),
        ..KdfGateConfig::default()
    });
    assert!(installed, "init_gate must win the process-global OnceLock");

    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url").to_string();
    let realm_name = format!("kdf-client-{}", uuid::Uuid::new_v4());
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    let argon2_client = register(&h, &realm, RegisterSecret::Argon2);
    let generated = GeneratedClientSecret::generate();
    let fast_client = register(&h, &realm, RegisterSecret::Generated(generated.clone()));

    let (release_tx, holder) = occupy_the_only_permit().await;

    let resp = introspect(&base, &realm, &argon2_client, ARGON2_SECRET).await;
    assert_shed(resp, "POST /introspect").await;

    let resp = post(
        format!("{base}/realms/{realm_name}/revoke"),
        None,
        &argon2_client,
        ARGON2_SECRET,
        &[("token", "not-a-token")],
    )
    .await;
    assert_shed(resp, "POST /realms/{realm}/revoke").await;

    let resp = post(
        format!("{base}/realms/{realm_name}/token"),
        None,
        &argon2_client,
        ARGON2_SECRET,
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_shed(resp, "POST /realms/{realm}/token client_credentials").await;

    let argon2_id = argon2_client.as_uuid().to_string();
    let resp = post(
        format!("{base}/realms/{realm_name}/device_authorization"),
        None,
        &argon2_client,
        ARGON2_SECRET,
        &[("client_id", argon2_id.as_str())],
    )
    .await;
    assert_shed(resp, "POST /realms/{realm}/device_authorization").await;

    let resp = introspect(&base, &realm, &fast_client, generated.expose()).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "a fast-hash client secret must not wait on the KDF gate"
    );

    release_tx.send(()).expect("release the permit");
    holder.await.expect("holder joins");
    let resp = introspect(&base, &realm, &argon2_client, ARGON2_SECRET).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "with a free permit the Argon2id client must authenticate"
    );

    let (release_tx, holder) = occupy_the_only_permit().await;
    let resp = introspect(&base, &realm, &argon2_client, "a-wrong-secret").await;
    assert_shed(resp, "a wrong secret on the full gate").await;
    let resp = introspect(&base, &realm, &argon2_client, ARGON2_SECRET).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "callers with a wrong secret must not lock out an app that has signed in before"
    );
    release_tx.send(()).expect("release the permit");
    holder.await.expect("holder joins");
}

#[test]
fn an_argon2_client_auth_burst_larger_than_the_blocking_pool_completes() {
    const CALLERS: usize = 64;
    let (done_tx, done_rx) = std::sync::mpsc::channel::<Vec<u16>>();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(8)
            .enable_all()
            .build()
            .expect("runtime");
        let statuses = rt.block_on(async {
            assert!(
                hearth::identity::init_gate(KdfGateConfig {
                    max_in_flight: 2,
                    max_queue_wait: Duration::from_millis(250),
                    retry_after: Duration::from_secs(1),
                    ..KdfGateConfig::default()
                }),
                "init_gate must win the process-global OnceLock"
            );
            let h = common::TestHarness::server().await.expect("server harness");
            let base = h.base_url().expect("base_url").to_string();
            let realm = h
                .identity()
                .create_realm(&CreateRealmRequest {
                    name: format!("kdf-burst-{}", uuid::Uuid::new_v4()),
                    config: None,
                })
                .expect("create realm")
                .id()
                .clone();
            let client = register(&h, &realm, RegisterSecret::Argon2);
            let mut tasks = Vec::with_capacity(CALLERS);
            for _ in 0..CALLERS {
                let (base, realm, client) = (base.clone(), realm.clone(), client.clone());
                tasks.push(tokio::spawn(async move {
                    post(
                        format!("{base}/introspect"),
                        Some(&realm),
                        &client,
                        ARGON2_SECRET,
                        &[("token", "not-a-token")],
                    )
                    .await
                    .status()
                    .as_u16()
                }));
            }
            let mut statuses = Vec::with_capacity(CALLERS);
            for t in tasks {
                statuses.push(t.await.expect("caller joins"));
            }
            statuses
        });
        let _ = done_tx.send(statuses);
    });
    let statuses = done_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the runtime hung: an Argon2id client-auth burst larger than the blocking pool never completed");
    assert_eq!(statuses.len(), CALLERS);
    assert!(
        statuses.iter().all(|s| *s == 200 || *s == 503),
        "every caller must be served (200) or shed (503): {statuses:?}"
    );
    assert!(
        statuses.contains(&200),
        "a bounded gate still serves some of the burst: {statuses:?}"
    );
}
