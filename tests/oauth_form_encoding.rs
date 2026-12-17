use hearth_test_support::common;

use hearth::identity::CreateRealmRequest;

const FORM: &str = "application/x-www-form-urlencoded";

fn make_realm(harness: &common::TestHarness) -> String {
    let name = format!("form-conformance-{}", uuid::Uuid::new_v4());
    harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: name.clone(),
            config: None,
        })
        .expect("create realm");
    name
}

#[tokio::test]
async fn realm_revoke_accepts_form_encoded_body() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = make_realm(&h);
    let client = reqwest::Client::new();

    let status = client
        .post(format!("{base}/realms/{realm}/revoke"))
        .header("Content-Type", FORM)
        .body("token=not-a-real-token&token_type_hint=access_token")
        .send()
        .await
        .expect("form revoke request")
        .status()
        .as_u16();

    assert_eq!(
        status, 401,
        "form-encoded revoke must parse and reach client auth (401), got {status}"
    );

    let json_status = client
        .post(format!("{base}/realms/{realm}/revoke"))
        .json(&serde_json::json!({"token": "not-a-real-token"}))
        .send()
        .await
        .expect("json revoke request")
        .status()
        .as_u16();
    assert_eq!(
        json_status, 401,
        "JSON revoke must still parse and reach client auth, got {json_status}"
    );
}

#[tokio::test]
async fn realm_introspect_accepts_form_encoded_body() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = make_realm(&h);
    let client = reqwest::Client::new();

    let status = client
        .post(format!("{base}/realms/{realm}/introspect"))
        .header("Content-Type", FORM)
        .body("token=not-a-real-token")
        .send()
        .await
        .expect("form introspect request")
        .status()
        .as_u16();
    assert_eq!(
        status, 401,
        "form-encoded introspect must parse and reach client auth (401), got {status}"
    );

    let json_status = client
        .post(format!("{base}/realms/{realm}/introspect"))
        .json(&serde_json::json!({"token": "not-a-real-token"}))
        .send()
        .await
        .expect("json introspect request")
        .status()
        .as_u16();
    assert_eq!(
        json_status, 401,
        "JSON introspect must still parse and reach client auth, got {json_status}"
    );
}

#[tokio::test]
async fn realm_token_accepts_form_encoded_body() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = make_realm(&h);
    let client = reqwest::Client::new();

    let client_id = uuid::Uuid::new_v4();
    let status = client
        .post(format!("{base}/realms/{realm}/token"))
        .header("Content-Type", FORM)
        .body(format!(
            "grant_type=refresh_token&client_id={client_id}&refresh_token=bogus"
        ))
        .send()
        .await
        .expect("form token request")
        .status()
        .as_u16();

    assert_ne!(
        status, 415,
        "form-encoded token request must not be rejected as Unsupported Media Type"
    );
}

#[tokio::test]
async fn global_endpoints_accept_form_encoded_body() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = make_realm(&h);
    let realm_id = h
        .identity()
        .get_realm_by_name(&realm)
        .expect("get realm by name")
        .expect("realm exists")
        .id()
        .as_uuid()
        .to_string();
    let client = reqwest::Client::new();

    let client_id = uuid::Uuid::new_v4();
    for (path, body) in [
        (
            "/token",
            format!("grant_type=refresh_token&client_id={client_id}&refresh_token=bogus"),
        ),
        ("/revoke", format!("token=bogus&client_id={client_id}")),
        ("/introspect", format!("token=bogus&client_id={client_id}")),
    ] {
        let status = client
            .post(format!("{base}{path}"))
            .header("Content-Type", FORM)
            .header("X-Realm-ID", &realm_id)
            .body(body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("form request to {path}: {e}"))
            .status()
            .as_u16();
        assert_ne!(
            status, 415,
            "form-encoded request to {path} must not be rejected as Unsupported Media Type (got {status})"
        );
    }
}

#[tokio::test]
async fn par_accepts_form_encoded_body() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = make_realm(&h);
    let realm_id = h
        .identity()
        .get_realm_by_name(&realm)
        .expect("get realm by name")
        .expect("realm exists")
        .id()
        .as_uuid()
        .to_string();
    let client = reqwest::Client::new();
    let client_id = uuid::Uuid::new_v4();
    let form_body =
        format!("client_id={client_id}&response_type=code&redirect_uri=https://app.example/cb");

    let realm_status = client
        .post(format!("{base}/realms/{realm}/as/par"))
        .header("Content-Type", FORM)
        .body(form_body.clone())
        .send()
        .await
        .expect("form PAR request (realm)")
        .status()
        .as_u16();
    assert_ne!(
        realm_status, 415,
        "form-encoded PAR (realm) must not be 415, got {realm_status}"
    );

    let hdr_status = client
        .post(format!("{base}/as/par"))
        .header("Content-Type", FORM)
        .header("X-Realm-ID", &realm_id)
        .body(form_body)
        .send()
        .await
        .expect("form PAR request (header)")
        .status()
        .as_u16();
    assert_ne!(
        hdr_status, 415,
        "form-encoded PAR (header) must not be 415, got {hdr_status}"
    );
}

#[tokio::test]
async fn device_authorization_accepts_form_encoded_body() {
    let h = common::TestHarness::server().await.expect("server harness");
    let base = h.base_url().expect("base_url");
    let realm = make_realm(&h);
    let realm_id = h
        .identity()
        .get_realm_by_name(&realm)
        .expect("get realm by name")
        .expect("realm exists")
        .id()
        .as_uuid()
        .to_string();
    let client = reqwest::Client::new();
    let client_id = uuid::Uuid::new_v4();

    let realm_status = client
        .post(format!("{base}/realms/{realm}/device_authorization"))
        .header("Content-Type", FORM)
        .body(format!("client_id={client_id}&scope=openid"))
        .send()
        .await
        .expect("form device_authorization request (realm)")
        .status()
        .as_u16();
    assert_ne!(
        realm_status, 415,
        "form-encoded device_authorization (realm) must not be 415, got {realm_status}"
    );

    let hdr_status = client
        .post(format!("{base}/device_authorization"))
        .header("Content-Type", FORM)
        .header("X-Realm-ID", &realm_id)
        .body(format!("client_id={client_id}&scope=openid"))
        .send()
        .await
        .expect("form device_authorization request (header)")
        .status()
        .as_u16();
    assert_ne!(
        hdr_status, 415,
        "form-encoded device_authorization (header) must not be 415, got {hdr_status}"
    );
}
