use hearth_test_support::common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hearth::core::{ClientId, RealmId};
use hearth::identity::{
    ClientTrustLevel, CreateRealmRequest, CreateUserRequest, RegisterClientRequest,
};
use hearth::protocol::admin_auth::TokenRateLimiter;
use hearth::protocol::http::{router, AppState};
use tower::ServiceExt as _;

const LIMIT: u32 = 2;
const SECRET: &str = "the-real-secret-0123456789abcdef!";
const REDIRECT_URI: &str = "https://app.example.com/cb";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

type Form = Vec<(&'static str, String)>;

struct Env {
    h: common::TestHarness,
    app: axum::Router,
    realm: RealmId,
    realm_name: String,
}

async fn env() -> Env {
    let h = common::TestHarness::in_process().await.expect("harness");
    let mut state = AppState::new_dev(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc());
    state.token_rate_limiter = Arc::new(TokenRateLimiter::with_limit(LIMIT));
    state.par_rate_limiter = Arc::new(TokenRateLimiter::with_limit(LIMIT));
    let realm_name = format!("rate-{}", uuid::Uuid::new_v4());
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    Env {
        h,
        app: router(Arc::new(state)),
        realm,
        realm_name,
    }
}

impl Env {
    fn client(&self, secret: Option<&str>) -> ClientId {
        let mut grant_types = vec![
            "authorization_code".to_string(),
            "urn:ietf:params:oauth:grant-type:device_code".to_string(),
        ];
        if secret.is_some() {
            grant_types.push("client_credentials".to_string());
        }
        self.h
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: format!("rate-{}", uuid::Uuid::new_v4()),
                    redirect_uris: vec![REDIRECT_URI.to_string()],
                    client_secret: secret.map(str::to_string),
                    grant_types,
                    trust_level: ClientTrustLevel::FirstParty,
                    ..Default::default()
                },
            )
            .expect("client")
            .client_id()
            .clone()
    }

    async fn post(
        &self,
        source: u8,
        path: &str,
        form: &Form,
        basic: Option<(&ClientId, &str)>,
    ) -> StatusCode {
        let mut request = Request::post(path)
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some((id, secret)) = basic {
            let pair = STANDARD.encode(format!("{}:{secret}", id.as_uuid()));
            request = request.header("authorization", format!("Basic {pair}"));
        }
        let mut request = request
            .body(Body::from(serde_urlencoded::to_string(form).expect("form")))
            .expect("request");
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, source)), 4000);
        request.extensions_mut().insert(ConnectInfo(peer));
        self.app
            .clone()
            .oneshot(request)
            .await
            .expect("response")
            .status()
    }
}

fn par_form() -> Form {
    vec![
        ("redirect_uri", REDIRECT_URI.to_string()),
        ("scope", "openid".to_string()),
        ("state", "s".to_string()),
        ("response_type", "code".to_string()),
        ("code_challenge", PKCE_CHALLENGE.to_string()),
        ("code_challenge_method", "S256".to_string()),
    ]
}

fn endpoints() -> [(&'static str, Form); 5] {
    [
        (
            "/token",
            vec![("grant_type", "client_credentials".to_string())],
        ),
        ("/introspect", vec![("token", "not-a-token".to_string())]),
        ("/revoke", vec![("token", "not-a-token".to_string())]),
        (
            "/device_authorization",
            vec![("scope", "openid".to_string())],
        ),
        ("/as/par", par_form()),
    ]
}

fn named(mut form: Form, client: &str) -> Form {
    form.push(("client_id", client.to_string()));
    form
}

#[tokio::test]
async fn a_stranger_cannot_use_up_the_limit_of_a_client() {
    for (path, form) in endpoints() {
        for realm_address in [false, true] {
            let env = env().await;
            let path = if realm_address {
                format!("/realms/{}{path}", env.realm_name)
            } else {
                path.to_string()
            };
            let client = env.client(Some(SECRET));
            for n in 0..LIMIT {
                let status = env.post(1, &path, &form, Some((&client, "wrong"))).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: guess {n}");
            }
            let status = env.post(1, &path, &form, Some((&client, "wrong"))).await;
            assert_eq!(
                status,
                StatusCode::TOO_MANY_REQUESTS,
                "{path}: past the limit the address is refused before the secret is checked"
            );
            let status = env.post(2, &path, &form, Some((&client, SECRET))).await;
            assert!(status.is_success(), "{path}: the client itself: {status}");
        }
    }
}

#[tokio::test]
async fn a_client_that_authenticates_has_one_limit_from_all_addresses() {
    for (path, form) in endpoints() {
        let env = env().await;
        let busy = env.client(Some(SECRET));
        let quiet = env.client(Some(SECRET));
        for n in 0..LIMIT {
            let source = u8::try_from(n + 1).expect("a small number");
            let status = env.post(source, path, &form, Some((&busy, SECRET))).await;
            assert!(status.is_success(), "{path}: request {n}: {status}");
        }
        let status = env.post(9, path, &form, Some((&busy, SECRET))).await;
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}: a new address"
        );
        for n in 0..LIMIT {
            let status = env.post(1, path, &form, Some((&quiet, SECRET))).await;
            assert!(
                status.is_success(),
                "{path}: request {n} of another client at the same address: {status}"
            );
        }
    }
}

#[tokio::test]
async fn made_up_client_ids_do_not_escape_the_limit_of_an_address() {
    for (path, form) in endpoints() {
        let env = env().await;
        for n in 0..=LIMIT {
            let form = named(form.clone(), &uuid::Uuid::new_v4().to_string());
            let status = env.post(1, path, &form, None).await;
            assert_eq!(
                status == StatusCode::TOO_MANY_REQUESTS,
                n == LIMIT,
                "{path}: request {n}: {status}"
            );
        }
    }
}

#[tokio::test]
async fn a_public_client_is_limited_per_address() {
    let env = env().await;
    let client = env.client(None);
    let form = named(par_form(), &client.as_uuid().to_string());
    for n in 0..LIMIT {
        let status = env.post(1, "/as/par", &form, None).await;
        assert_eq!(status, StatusCode::CREATED, "push {n} is within the limit");
    }
    let status = env.post(1, "/as/par", &form, None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let status = env.post(2, "/as/par", &form, None).await;
    assert_eq!(status, StatusCode::CREATED, "another address");
}

#[tokio::test]
async fn a_magic_link_never_counts_against_the_client_it_names() {
    let env = env().await;
    let client = env.client(Some(SECRET));
    let id = env.h.identity();
    for n in 0..LIMIT {
        let email = format!("link-{n}@example.com");
        id.create_user(
            &env.realm,
            &CreateUserRequest {
                email: email.clone(),
                display_name: "Link".into(),
                ..Default::default()
            },
        )
        .expect("user");
        let link = id
            .request_magic_link(&env.realm, &email)
            .expect("magic link");
        let form = vec![
            ("grant_type", "urn:hearth:grant-type:magic-link".to_string()),
            ("token", link.token().to_string()),
            ("client_id", client.as_uuid().to_string()),
        ];
        let status = env.post(1, "/token", &form, None).await;
        assert_eq!(status, StatusCode::OK, "link {n}");
    }
    let (path, form) = endpoints().into_iter().next().expect("an endpoint");
    let status = env.post(2, path, &form, Some((&client, SECRET))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the client's own limit is untouched"
    );
}

#[tokio::test]
async fn par_and_token_do_not_share_a_limit() {
    let env = env().await;
    let client = env.client(None).as_uuid().to_string();
    let token_form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("client_id", client.clone()),
        ("code", "not-a-code".to_string()),
        ("redirect_uri", REDIRECT_URI.to_string()),
    ];
    for n in 0..=LIMIT {
        let status = env.post(1, "/token", &token_form, None).await;
        assert_eq!(
            status == StatusCode::TOO_MANY_REQUESTS,
            n == LIMIT,
            "/token request {n}: {status}"
        );
    }
    let status = env
        .post(1, "/as/par", &named(par_form(), &client), None)
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_at_the_same_time_share_the_limit_of_their_client() {
    let env = Arc::new(env().await);
    let client = env.client(Some(SECRET));
    let mut requests = tokio::task::JoinSet::new();
    for source in 1..=40 {
        let (env, client) = (Arc::clone(&env), client.clone());
        requests.spawn(async move {
            let (path, form) = endpoints().into_iter().next().expect("an endpoint");
            env.post(source, path, &form, Some((&client, SECRET))).await
        });
    }
    let statuses = requests.join_all().await;
    let served = statuses.iter().filter(|s| s.is_success()).count();
    assert_eq!(
        served,
        usize::try_from(LIMIT).expect("small"),
        "{statuses:?}"
    );
}

async fn cut_off_after(polls: u32, request: impl std::future::Future) -> bool {
    let mut request = std::pin::pin!(request);
    let mut left = polls;
    std::future::poll_fn(|cx| {
        if request.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(false);
        }
        left -= 1;
        if left == 0 {
            return std::task::Poll::Ready(true);
        }
        std::task::Poll::Pending
    })
    .await
}

#[tokio::test]
async fn a_dropped_connection_does_not_keep_a_place_of_the_client() {
    let env = env().await;
    let client = env.client(Some(SECRET));
    let (path, form) = endpoints().into_iter().next().expect("an endpoint");
    let mut source = 0;
    for polls in 1.. {
        let mut dropped = 0;
        for _ in 0..=LIMIT {
            source += 1;
            let request = env.post(source, path, &form, Some((&client, "wrong")));
            dropped += u32::from(cut_off_after(polls, request).await);
        }
        if dropped == 0 {
            assert!(polls > 1, "no request was cut off");
            break;
        }
    }
    for n in 0..LIMIT {
        let status = env.post(200, path, &form, Some((&client, SECRET))).await;
        assert_eq!(status, StatusCode::OK, "request {n} of the client");
    }
}
