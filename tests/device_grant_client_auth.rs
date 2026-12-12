#![allow(clippy::unwrap_used)]

mod common;

use hearth::core::RealmId;
use hearth::identity::{CreateRealmRequest, RegisterClientRequest};

const FORM: &str = "application/x-www-form-urlencoded";
const CONFIDENTIAL_SECRET: &str = "device-grant-confidential-secret-32chars";

struct Ctx {
    base: String,
    realm_name: String,
    realm_id: String,
    confidential_client: String,
    public_client: String,
}

async fn setup(harness: &common::TestHarness) -> Ctx {
    let base = harness.base_url().expect("base_url").to_string();
    let realm_name = format!("device-auth-{}", uuid::Uuid::new_v4());
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("create realm");
    let realm_id: RealmId = realm.id().clone();

    let confidential = harness
        .identity()
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "Confidential TV App".to_string(),
                redirect_uris: vec![],
                client_secret: Some(CONFIDENTIAL_SECRET.to_string()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register confidential client");

    let public = harness
        .identity()
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "Public TV App".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register public client");

    Ctx {
        base,
        realm_name,
        realm_id: realm_id.as_uuid().to_string(),
        confidential_client: confidential.client_id().as_uuid().to_string(),
        public_client: public.client_id().as_uuid().to_string(),
    }
}

async fn post_both(ctx: &Ctx, path: &str, body: String) -> (u16, u16) {
    let http = reqwest::Client::new();
    let realm_status = http
        .post(format!("{}/realms/{}/{path}", ctx.base, ctx.realm_name))
        .header("Content-Type", FORM)
        .body(body.clone())
        .send()
        .await
        .expect("realm-scoped request")
        .status()
        .as_u16();
    let header_status = http
        .post(format!("{}/{path}", ctx.base))
        .header("Content-Type", FORM)
        .header("X-Realm-ID", &ctx.realm_id)
        .body(body)
        .send()
        .await
        .expect("header-routed request")
        .status()
        .as_u16();
    (realm_status, header_status)
}

#[tokio::test]
async fn device_authorization_refuses_a_confidential_client_without_its_secret() {
    let harness = common::TestHarness::server().await.expect("server harness");
    let ctx = setup(&harness).await;

    let (realm_status, header_status) = post_both(
        &ctx,
        "device_authorization",
        format!("client_id={}&scope=openid", ctx.confidential_client),
    )
    .await;
    assert_eq!(realm_status, 401, "realm-scoped twin must refuse");
    assert_eq!(header_status, 401, "header-routed twin must refuse");
}

#[tokio::test]
async fn device_authorization_accepts_a_confidential_client_with_its_secret() {
    let harness = common::TestHarness::server().await.expect("server harness");
    let ctx = setup(&harness).await;

    let (realm_status, header_status) = post_both(
        &ctx,
        "device_authorization",
        format!(
            "client_id={}&client_secret={CONFIDENTIAL_SECRET}&scope=openid",
            ctx.confidential_client
        ),
    )
    .await;
    assert_eq!(realm_status, 200, "realm-scoped twin must succeed");
    assert_eq!(header_status, 200, "header-routed twin must succeed");
}

#[tokio::test]
async fn device_authorization_still_serves_a_public_client() {
    let harness = common::TestHarness::server().await.expect("server harness");
    let ctx = setup(&harness).await;

    let (realm_status, header_status) = post_both(
        &ctx,
        "device_authorization",
        format!("client_id={}&scope=openid", ctx.public_client),
    )
    .await;
    assert_eq!(realm_status, 200, "realm-scoped twin must succeed");
    assert_eq!(header_status, 200, "header-routed twin must succeed");
}

#[tokio::test]
async fn device_token_poll_refuses_a_confidential_client_without_its_secret() {
    let harness = common::TestHarness::server().await.expect("server harness");
    let ctx = setup(&harness).await;
    let http = reqwest::Client::new();

    let body: serde_json::Value = http
        .post(format!("{}/device_authorization", ctx.base))
        .header("Content-Type", FORM)
        .header("X-Realm-ID", &ctx.realm_id)
        .body(format!(
            "client_id={}&client_secret={CONFIDENTIAL_SECRET}&scope=openid",
            ctx.confidential_client
        ))
        .send()
        .await
        .expect("device authorization")
        .json()
        .await
        .expect("device authorization body");
    let device_code = body["device_code"]
        .as_str()
        .expect("device_code")
        .to_string();

    let (realm_status, header_status) = post_both(
        &ctx,
        "token",
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={device_code}\
             &client_id={}",
            ctx.confidential_client
        ),
    )
    .await;
    assert_eq!(realm_status, 401, "realm-scoped twin must refuse");
    assert_eq!(header_status, 401, "header-routed twin must refuse");
}

#[tokio::test]
async fn device_authorization_refuses_a_wrong_secret() {
    let harness = common::TestHarness::server().await.expect("server harness");
    let ctx = setup(&harness).await;

    let (realm_ok, header_ok) = post_both(
        &ctx,
        "device_authorization",
        format!(
            "client_id={}&client_secret={CONFIDENTIAL_SECRET}&scope=openid",
            ctx.confidential_client
        ),
    )
    .await;
    assert_eq!((realm_ok, header_ok), (200, 200), "control: right secret");

    let (realm_status, header_status) = post_both(
        &ctx,
        "device_authorization",
        format!(
            "client_id={}&client_secret=not-the-secret&scope=openid",
            ctx.confidential_client
        ),
    )
    .await;
    assert_eq!(realm_status, 401, "realm-scoped twin must refuse");
    assert_eq!(header_status, 401, "header-routed twin must refuse");
}
