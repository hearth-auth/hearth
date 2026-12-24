use hearth_test_support::common;

fn endpoint_path(endpoint: &str) -> String {
    reqwest::Url::parse(endpoint)
        .expect("advertised endpoint is a valid absolute URL")
        .path()
        .to_string()
}

async fn served_discovery(base: &str) -> serde_json::Value {
    let body = reqwest::Client::new()
        .get(format!("{base}/.well-known/openid-configuration"))
        .send()
        .await
        .expect("GET discovery document")
        .text()
        .await
        .expect("discovery body");
    serde_json::from_str(&body).expect("discovery document is valid JSON")
}

#[tokio::test]
async fn authorization_endpoint_answers_get_with_redirect() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");

    let doc = served_discovery(base).await;
    let endpoint = doc["authorization_endpoint"]
        .as_str()
        .expect("authorization_endpoint present");
    let path = endpoint_path(endpoint);

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build non-redirecting client");

    let resp = client
        .get(format!(
            "{base}{path}?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid&state=xyz&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            uuid::Uuid::new_v4()
        ))
        .send()
        .await
        .expect("GET authorization_endpoint");

    let status = resp.status().as_u16();
    assert_ne!(
        status, 405,
        "GET {path} (advertised authorization_endpoint) must not be 405 Method Not Allowed"
    );
    assert!(
        resp.status().is_redirection(),
        "GET {path} must redirect the browser into the consent UI, got {status}"
    );
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        location.starts_with("/ui/oauth/authorize"),
        "redirect Location must target the consent UI, got {location:?}"
    );
}

fn location_query_pairs(location: &str) -> Vec<(String, String)> {
    let url = reqwest::Url::parse(&format!("http://h{location}")).expect("Location is a path");
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn location_path(location: &str) -> &str {
    location.split('?').next().unwrap_or_default()
}

fn browser_authorization_params() -> Vec<(&'static str, String)> {
    vec![
        ("response_type", "code".to_string()),
        ("client_id", uuid::Uuid::new_v4().to_string()),
        ("redirect_uri", "https://app.example/cb?x=1".to_string()),
        ("scope", "openid profile".to_string()),
        ("state", "st-781".to_string()),
        ("nonce", "n-781".to_string()),
    ]
}

async fn status_and_location(req: reqwest::RequestBuilder) -> (u16, String) {
    let resp = req.send().await.expect("send");
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    (resp.status().as_u16(), location)
}

fn non_redirecting_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build non-redirecting client")
}

fn new_realm(h: &common::TestHarness, prefix: &str) -> hearth::identity::Realm {
    h.identity()
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: format!("{prefix}-{}", uuid::Uuid::new_v4().simple()),
            config: None,
        })
        .expect("create realm")
}

#[tokio::test]
async fn form_post_to_the_authorization_endpoint_starts_the_browser_flow() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = new_realm(&h, "post").name().to_string();
    let client = non_redirecting_client();

    let params = browser_authorization_params();
    let expected: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect();
    let form = serde_urlencoded::to_string(&params).expect("form body");

    for (endpoint, ui_page) in [
        ("/authorize".to_string(), "/ui/oauth/authorize".to_string()),
        (
            format!("/realms/{realm}/authorize"),
            format!("/ui/realms/{realm}/oauth/authorize"),
        ),
    ] {
        let (get_status, get_location) =
            status_and_location(client.get(format!("{base}{endpoint}?{form}"))).await;
        assert_eq!(get_status, 303, "control: GET {endpoint}");
        assert_eq!(
            location_path(&get_location),
            ui_page,
            "control: GET {endpoint}"
        );

        let (status, location) = status_and_location(
            client
                .post(format!("{base}{endpoint}"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(form.clone()),
        )
        .await;
        assert_eq!(
            status, 303,
            "a form POST to {endpoint} must redirect the browser into the UI authorize page \
             (got {status}, Location {location:?})"
        );
        assert_eq!(location_path(&location), ui_page, "form POST {endpoint}");
        assert_eq!(
            location_query_pairs(&location),
            expected,
            "form POST {endpoint}: the UI page must get every posted parameter"
        );
        assert_eq!(
            location_query_pairs(&location),
            location_query_pairs(&get_location),
            "form POST {endpoint}: the same parameters as the GET"
        );
    }
}

#[tokio::test]
async fn form_post_with_a_charset_starts_the_browser_flow() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let form = serde_urlencoded::to_string(browser_authorization_params()).expect("form body");

    let (status, location) = status_and_location(
        non_redirecting_client()
            .post(format!("{base}/authorize"))
            .header(
                "Content-Type",
                "Application/X-WWW-Form-Urlencoded; charset=UTF-8",
            )
            .body(form),
    )
    .await;
    assert_eq!(status, 303, "got {status}, Location {location:?}");
    assert_eq!(location_path(&location), "/ui/oauth/authorize");
}

#[tokio::test]
async fn json_post_to_the_authorization_endpoint_keeps_the_json_api() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = new_realm(&h, "json");
    let client = non_redirecting_client();
    let body: serde_json::Map<String, serde_json::Value> = browser_authorization_params()
        .into_iter()
        .map(|(k, v)| (k.to_string(), serde_json::Value::String(v)))
        .collect();

    for req in [
        client
            .post(format!("{base}/authorize"))
            .header("X-Realm-ID", realm.id().as_uuid().to_string()),
        client.post(format!("{base}/realms/{}/authorize", realm.name())),
    ] {
        let resp = req.json(&body).send().await.expect("JSON POST /authorize");
        let status = resp.status().as_u16();
        assert_eq!(status, 401, "a JSON POST without a Bearer token is refused");
        assert!(resp.headers().get(reqwest::header::LOCATION).is_none());
        let json: serde_json::Value = resp.json().await.expect("JSON error body");
        assert!(json.get("error").is_some(), "a JSON error body, got {json}");
    }
}

#[tokio::test]
async fn device_authorization_endpoint_is_served() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = new_realm(&h, "device");

    let doc = served_discovery(base).await;
    let endpoint = doc["device_authorization_endpoint"]
        .as_str()
        .expect("device_authorization_endpoint present");
    let path = endpoint_path(endpoint);

    let resp = reqwest::Client::new()
        .post(format!("{base}{path}"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Realm-ID", realm.id().as_uuid().to_string())
        .body(format!("client_id={}&scope=openid", uuid::Uuid::new_v4()))
        .send()
        .await
        .expect("POST device_authorization_endpoint");

    let status = resp.status().as_u16();
    assert_ne!(
        status, 404,
        "POST {path} (advertised device_authorization_endpoint) must route, got 404 — discovery advertises an unserved path"
    );
    assert_ne!(
        status, 405,
        "POST {path} (advertised device_authorization_endpoint) must accept POST, got 405"
    );
}

#[tokio::test]
async fn discovery_states_which_request_parameters_are_supported() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = format!("disc-{}", uuid::Uuid::new_v4().simple());
    h.identity()
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: realm.clone(),
            config: None,
        })
        .expect("create realm");

    let realm_doc = reqwest::Client::new()
        .get(format!(
            "{base}/realms/{realm}/.well-known/openid-configuration"
        ))
        .send()
        .await
        .expect("GET realm discovery document")
        .json::<serde_json::Value>()
        .await
        .expect("realm discovery document is valid JSON");
    for (which, doc) in [
        ("server", served_discovery(base).await),
        ("realm", realm_doc),
    ] {
        assert_eq!(
            doc["request_parameter_supported"],
            serde_json::Value::Bool(true),
            "{which} document: request_parameter_supported"
        );
        assert_eq!(
            doc["request_uri_parameter_supported"],
            serde_json::Value::Bool(false),
            "{which} document: request_uri_parameter_supported"
        );
    }
}

#[tokio::test]
async fn discovery_lists_the_client_assertion_algorithms() {
    let h = common::TestHarness::server().await.expect("server harness");
    let doc = served_discovery(h.base_url().expect("base_url")).await;
    for endpoint in [
        "token_endpoint",
        "revocation_endpoint",
        "introspection_endpoint",
    ] {
        let methods = &doc[format!("{endpoint}_auth_methods_supported")];
        assert!(
            methods
                .as_array()
                .is_some_and(|m| m.iter().any(|v| v == "private_key_jwt")),
            "control: {endpoint} lists private_key_jwt: {methods}"
        );
        assert_eq!(
            doc[format!("{endpoint}_auth_signing_alg_values_supported")],
            serde_json::json!(["PS256", "ES256", "EdDSA"]),
            "{endpoint}_auth_signing_alg_values_supported"
        );
    }
}
