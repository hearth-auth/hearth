use hearth_test_support::common;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{ClientId, PageRequest, RealmId, UserId};
use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, DeviceAuthorizationRequest, IdentityError,
    RegisterClientRequest, UpdateClientRequest,
};
use hearth::rbac::ScopeSpec;

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const JKT: &str = "device-grant-thumbprint-A";
const OTHER_JKT: &str = "device-grant-thumbprint-B";
const SCOPE: &str = "openid profile";

struct Fx {
    h: common::TestHarness,
    realm: RealmId,
    realm_name: String,
    user: UserId,
}

fn fixture(h: common::TestHarness) -> Fx {
    let realm_name = format!("device-dpop-{}", uuid::Uuid::new_v4());
    let rec = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("create realm");
    let realm = rec.id().clone();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("device-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Device user".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();
    Fx {
        h,
        realm,
        realm_name,
        user,
    }
}

impl Fx {
    fn device_client(&self, dpop_bound: bool) -> ClientId {
        self.h
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: format!("device-{}", uuid::Uuid::new_v4()),
                    redirect_uris: vec![],
                    client_secret: None,
                    grant_types: vec![DEVICE_GRANT.to_string(), "refresh_token".to_string()],
                    require_consent: false,
                    dpop_bound_access_tokens: dpop_bound,
                    ..Default::default()
                },
            )
            .expect("register device client")
            .client_id()
            .clone()
    }

    fn approved_device_code(&self, client: &ClientId) -> String {
        self.approved_device_code_for(client, SCOPE)
    }

    fn approved_device_code_for(&self, client: &ClientId, scope: &str) -> String {
        let started = self
            .h
            .identity()
            .device_authorize(
                &self.realm,
                &DeviceAuthorizationRequest {
                    client_id: client.clone(),
                    scope: Some(scope.to_string()),
                    resource: None,
                },
            )
            .expect("device authorize");
        self.h
            .identity()
            .grant_consent(
                &self.realm,
                &hearth::identity::ConsentGrant {
                    key: hearth::identity::ConsentKey {
                        user_id: self.user.clone(),
                        client_id: client.clone(),
                        org_id: None,
                        resource: None,
                    },
                    scopes: scope.split(' ').map(str::to_string).collect(),
                    via: hearth::identity::ConsentSurface::Device,
                },
            )
            .expect("consent");
        self.h
            .identity()
            .approve_device(&self.realm, &started.user_code, &self.user)
            .expect("approve device");
        started.device_code
    }
}

#[tokio::test]
async fn device_poll_with_dpop_binds_the_token_pair() {
    let fx = fixture(common::TestHarness::in_process().await.unwrap());
    let client = fx.device_client(false);
    let code = fx.approved_device_code(&client);

    let resp =
        fx.h.identity()
            .poll_device_token(&fx.realm, &code, &client, Some(JKT), None)
            .expect("poll with DPoP");

    assert_eq!(resp.token_type(), "DPoP", "a bound pair is a DPoP pair");
    let access =
        fx.h.identity()
            .validate_token(&fx.realm, resp.access_token())
            .expect("access token validates");
    assert_eq!(
        access.cnf.as_ref().map(|c| c.jkt.as_str()),
        Some(JKT),
        "access token must carry cnf.jkt of the proof key"
    );
    assert_eq!(access.scope.as_deref(), Some(SCOPE), "approved scope");

    let refresh = decode_claims(resp.refresh_token());
    assert_eq!(
        refresh["cnf"]["jkt"].as_str(),
        Some(JKT),
        "refresh token must carry cnf.jkt, as the code grant's does"
    );
    assert_eq!(refresh["scope"].as_str(), Some(SCOPE));
}

#[tokio::test]
async fn the_id_token_of_a_device_is_for_its_app_and_opens_nothing() {
    let fx = fixture(common::TestHarness::in_process().await.unwrap());
    let client = fx.device_client(false);
    let code = fx.approved_device_code(&client);
    let identity = fx.h.identity();
    let resp = identity
        .poll_device_token(&fx.realm, &code, &client, Some(JKT), None)
        .expect("poll");
    let id_token = decode_claims(resp.id_token());
    let app = identity
        .get_client(&fx.realm, &client)
        .expect("lookup")
        .expect("client");
    assert_eq!(id_token["aud"], app.issued_client_id());
    assert_eq!(id_token["token_type"], "id_token");
    assert_eq!(id_token["cnf"], serde_json::Value::Null);
    let opened = identity.validate_token(&fx.realm, resp.id_token());
    assert!(
        matches!(opened, Err(hearth::identity::IdentityError::InvalidToken)),
        "{opened:?}"
    );
}

#[tokio::test]
async fn device_bound_refresh_token_rotates_only_with_the_same_key() {
    let fx = fixture(common::TestHarness::in_process().await.unwrap());
    let client = fx.device_client(false);
    let code = fx.approved_device_code(&client);
    let resp =
        fx.h.identity()
            .poll_device_token(&fx.realm, &code, &client, Some(JKT), None)
            .expect("poll with DPoP");

    for (jkt, what) in [(None, "no proof"), (Some(OTHER_JKT), "another key")] {
        let err =
            fx.h.identity()
                .refresh_tokens(&fx.realm, resp.refresh_token(), jkt, None)
                .expect_err(what);
        assert!(
            matches!(err, IdentityError::DPopBindingMismatch),
            "refresh with {what}: expected DPopBindingMismatch, got {err:?}"
        );
    }

    let rotated =
        fx.h.identity()
            .refresh_tokens(&fx.realm, resp.refresh_token(), Some(JKT), None)
            .expect("refresh with the bound key");
    let claims =
        fx.h.identity()
            .validate_token(&fx.realm, rotated.access_token())
            .expect("rotated access token validates");
    assert_eq!(claims.cnf.as_ref().map(|c| c.jkt.as_str()), Some(JKT));
}

#[tokio::test]
async fn device_poll_without_dpop_in_a_standard_realm_stays_bearer() {
    let fx = fixture(common::TestHarness::in_process().await.unwrap());
    let client = fx.device_client(false);
    let code = fx.approved_device_code(&client);
    let resp =
        fx.h.identity()
            .poll_device_token(&fx.realm, &code, &client, None, None)
            .expect("poll without DPoP");
    assert_eq!(resp.token_type(), "Bearer");
    let access =
        fx.h.identity()
            .validate_token(&fx.realm, resp.access_token())
            .expect("validates");
    assert!(access.cnf.is_none(), "no proof, no binding");
    assert_eq!(access.scope.as_deref(), Some(SCOPE));
}

fn now_secs() -> i64 {
    i64::try_from(u64::try_from(SystemClock.now().as_secs()).unwrap_or_default()).unwrap()
}

fn decode_claims(jwt: &str) -> serde_json::Value {
    let payload = jwt.split('.').nth(1).expect("JWT payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("json")
}

struct DpopKey(Ed25519KeyPair);

impl DpopKey {
    fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap())
    }

    fn x(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.public_key().as_ref())
    }

    fn thumbprint(&self) -> String {
        hearth::identity::dpop::compute_jwk_thumbprint(&hearth::identity::dpop::DPopJwk {
            kty: "OKP".to_string(),
            crv: Some("Ed25519".to_string()),
            x: Some(self.x()),
            y: None,
            n: None,
            e: None,
        })
        .unwrap()
    }

    fn proof(&self, htu: &str, nonce: &str) -> String {
        let header = serde_json::json!({
            "alg": "EdDSA", "typ": "dpop+jwt",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": self.x()},
        });
        let claims = serde_json::json!({
            "htm": "POST", "htu": htu, "iat": now_secs(),
            "jti": uuid::Uuid::new_v4().to_string(), "nonce": nonce,
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = self.0.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

#[derive(Clone, Copy, Debug)]
enum Route {
    Header,
    Realm,
}

impl Fx {
    fn token_url(&self, route: Route) -> String {
        let base = self.h.base_url().expect("server harness");
        match route {
            Route::Header => format!("{base}/token"),
            Route::Realm => format!("{base}/realms/{}/token", self.realm_name),
        }
    }

    fn token_htu(&self, route: Route) -> String {
        let doc = self.h.identity().oidc_discovery();
        match route {
            Route::Header => doc.token_endpoint,
            Route::Realm => format!("{}/realms/{}/token", doc.issuer, self.realm_name),
        }
    }

    async fn poll(
        &self,
        route: Route,
        client: &ClientId,
        code: &str,
        dpop: Option<&DpopKey>,
    ) -> (u16, serde_json::Value) {
        let http = reqwest::Client::new();
        let url = self.token_url(route);
        let with_realm = |r: reqwest::RequestBuilder| match route {
            Route::Header => r.header("X-Realm-ID", self.realm.as_uuid().to_string()),
            Route::Realm => r,
        };
        let mut req = with_realm(http.post(&url).form(&[
            ("grant_type", DEVICE_GRANT.to_string()),
            ("device_code", code.to_string()),
            ("client_id", client.as_uuid().to_string()),
        ]));
        if let Some(key) = dpop {
            let probe = with_realm(http.post(&url).form(&[("grant_type", "nonce-probe")]))
                .send()
                .await
                .expect("nonce probe");
            let nonce = probe
                .headers()
                .get("DPoP-Nonce")
                .and_then(|v| v.to_str().ok())
                .expect("token responses carry DPoP-Nonce")
                .to_string();
            req = req.header("DPoP", key.proof(&self.token_htu(route), &nonce));
        }
        let resp = req.send().await.expect("token request");
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(serde_json::Value::Null))
    }
}

#[tokio::test]
async fn http_device_poll_with_dpop_returns_a_bound_pair() {
    let fx = fixture(common::TestHarness::server().await.unwrap());
    for route in [Route::Header, Route::Realm] {
        let client = fx.device_client(false);
        let code = fx.approved_device_code(&client);
        let key = DpopKey::new();
        let (status, body) = fx.poll(route, &client, &code, Some(&key)).await;
        assert_eq!(status, 200, "{route:?}: {body}");
        assert_eq!(body["token_type"], "DPoP", "{route:?}: {body}");
        let access = decode_claims(body["access_token"].as_str().unwrap());
        assert_eq!(
            access["cnf"]["jkt"].as_str(),
            Some(key.thumbprint().as_str()),
            "{route:?}: access token bound to the proof key"
        );
        assert_eq!(access["scope"].as_str(), Some(SCOPE), "{route:?}");
    }
}

#[tokio::test]
async fn http_dpop_bound_client_requires_dpop_on_the_device_grant() {
    let fx = fixture(common::TestHarness::server().await.unwrap());
    for route in [Route::Header, Route::Realm] {
        let client = fx.device_client(true);
        let code = fx.approved_device_code(&client);
        let (status, body) = fx.poll(route, &client, &code, None).await;
        assert_eq!(status, 400, "{route:?}: unbound device grant: {body}");
        assert_eq!(body["error"], "invalid_dpop_proof", "{route:?}: {body}");
        assert!(body.get("access_token").is_none(), "{route:?}: {body}");

        let key = DpopKey::new();
        let (status, body) = fx.poll(route, &client, &code, Some(&key)).await;
        assert_eq!(status, 200, "{route:?}: bound retry: {body}");
        assert_eq!(body["token_type"], "DPoP", "{route:?}");
    }
}

#[tokio::test]
async fn http_a_proof_without_a_server_nonce_gets_400_use_dpop_nonce() {
    let fx = fixture(common::TestHarness::server().await.unwrap());
    for route in [Route::Header, Route::Realm] {
        let client = fx.device_client(false);
        let code = fx.approved_device_code(&client);
        let mut req = reqwest::Client::new()
            .post(fx.token_url(route))
            .form(&[
                ("grant_type", DEVICE_GRANT.to_string()),
                ("device_code", code),
                ("client_id", client.as_uuid().to_string()),
            ])
            .header(
                "DPoP",
                DpopKey::new().proof(&fx.token_htu(route), &uuid::Uuid::new_v4().to_string()),
            );
        if let Route::Header = route {
            req = req.header("X-Realm-ID", fx.realm.as_uuid().to_string());
        }
        let resp = req.send().await.expect("token request");
        let status = resp.status().as_u16();
        let nonce = resp.headers().get("DPoP-Nonce").cloned();
        let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        assert_eq!(status, 400, "{route:?}: {body}");
        assert_eq!(body["error"], "use_dpop_nonce", "{route:?}: {body}");
        assert!(nonce.is_some(), "{route:?}: the refusal carries DPoP-Nonce");
    }
}

#[tokio::test]
async fn a_poll_without_the_device_grant_leaves_the_code_usable() {
    let fx = fixture(common::TestHarness::in_process().await.unwrap());
    let client = fx.device_client(false);
    let code = fx.approved_device_code(&client);
    let set_grants = |grants: &[&str]| {
        fx.h.identity()
            .update_client(
                &fx.realm,
                &client,
                &UpdateClientRequest {
                    grant_types: Some(grants.iter().map(ToString::to_string).collect()),
                    redirect_uris: Some(vec!["https://app.example.com/cb".to_string()]),
                    ..UpdateClientRequest::default()
                },
            )
            .expect("change the grants");
    };
    let poll = || {
        fx.h.identity()
            .poll_device_token(&fx.realm, &code, &client, None, None)
    };

    set_grants(&["authorization_code"]);
    let refused = poll().expect_err("the grant was taken away");
    assert!(
        matches!(refused, IdentityError::UnsupportedGrantType),
        "{refused:?}"
    );
    set_grants(&[DEVICE_GRANT]);
    poll().expect("the code is still good");
}

#[tokio::test]
async fn a_device_grant_that_fails_leaves_no_session() {
    let fx = fixture(common::TestHarness::in_process().await.unwrap());
    fx.h.rbac()
        .reconcile_scopes(
            &fx.realm,
            &[ScopeSpec {
                name: "docs".to_string(),
                permissions: Some(vec!["docs.read".to_string()]),
            }],
        )
        .expect("scope");
    let client = fx.device_client(false);
    let code = fx.approved_device_code_for(&client, "docs");

    let refused =
        fx.h.identity()
            .poll_device_token(&fx.realm, &code, &client, None, None)
            .expect_err("the user does not hold the permission");
    assert!(
        matches!(refused, IdentityError::InvalidScope { .. }),
        "{refused:?}"
    );
    let live: Vec<_> =
        fx.h.identity()
            .list_sessions_by_user(&fx.realm, &fx.user, &PageRequest::default())
            .expect("sessions")
            .items
            .into_iter()
            .filter(|s| {
                fx.h.identity()
                    .get_session(&fx.realm, s.id())
                    .expect("session")
                    .is_some()
            })
            .collect();
    assert!(live.is_empty(), "{live:?}");
}
