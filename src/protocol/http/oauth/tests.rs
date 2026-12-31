use super::client_auth::{body_secret_agrees, form_urldecode_lenient};
use super::*;

#[tokio::test]
async fn preflight_identical_for_any_origin() {
    let ask = |origin: Option<&axum::http::HeaderValue>| {
        let origin = origin.map(|o| (axum::http::header::ORIGIN, o.clone()));
        preflight(origin.into_iter().collect())
    };
    let registered = axum::http::HeaderValue::from_static("https://registered.example.com");
    let unregistered = axum::http::HeaderValue::from_static("https://unknown.attacker.com");

    let r_reg = ask(Some(&registered)).await;
    let r_unreg = ask(Some(&unregistered)).await;
    let r_none = ask(None).await;

    assert_eq!(r_reg.status(), StatusCode::NO_CONTENT);
    assert_eq!(r_unreg.status(), StatusCode::NO_CONTENT);
    assert_eq!(r_none.status(), StatusCode::NO_CONTENT);

    for name in &[
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-max-age",
    ] {
        assert_eq!(
            r_reg.headers().get(*name),
            r_unreg.headers().get(*name),
            "header {name} must be identical for registered and unregistered origins"
        );
    }

    assert_eq!(
        r_reg
            .headers()
            .get(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .map(axum::http::HeaderValue::as_bytes),
        Some(registered.as_bytes()),
    );
    assert_eq!(
        r_unreg
            .headers()
            .get(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .map(axum::http::HeaderValue::as_bytes),
        Some(unregistered.as_bytes()),
    );
    assert!(
        r_none
            .headers()
            .get(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "no-origin request must not get Access-Control-Allow-Origin"
    );
}

#[test]
fn form_urldecode_decodes_escapes_and_plus() {
    assert_eq!(
        form_urldecode_lenient("sec+ret%25%2B%3A%26%3D"),
        "sec ret%+:&="
    );
    assert_eq!(form_urldecode_lenient("plain-secret"), "plain-secret");
    assert_eq!(form_urldecode_lenient(""), "");
}

#[test]
fn form_urldecode_passes_invalid_escapes_through() {
    assert_eq!(form_urldecode_lenient("100%legit"), "100%legit");
    assert_eq!(form_urldecode_lenient("trailing%"), "trailing%");
    assert_eq!(form_urldecode_lenient("short%2"), "short%2");
}

#[test]
fn form_urldecode_falls_back_to_raw_on_invalid_utf8() {
    assert_eq!(form_urldecode_lenient("bad%FFseq"), "bad%FFseq");
}

#[test]
fn parse_basic_auth_form_urldecodes_both_credentials() {
    use base64::Engine as _;
    let mut headers = HeaderMap::new();
    let encoded = base64::engine::general_purpose::STANDARD.encode("client%2Did:sec+ret%25end");
    headers.insert(
        axum::http::header::AUTHORIZATION,
        axum::http::HeaderValue::from_str(&format!("Basic {encoded}")).expect("valid header"),
    );
    let (id, secret) = parse_basic_auth(&headers).expect("must parse");
    assert_eq!(id, "client-id");
    assert_eq!(secret, "sec ret%end");
}

fn basic_headers(id: &str, secret: &str) -> HeaderMap {
    use base64::Engine as _;
    let mut headers = HeaderMap::new();
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
    headers.insert(
        axum::http::header::AUTHORIZATION,
        axum::http::HeaderValue::from_str(&format!("Basic {encoded}")).expect("valid header"),
    );
    headers
}

#[test]
fn body_secret_agreement_accepts_a_match_or_an_absent_body() {
    assert!(body_secret_agrees(Some("s3cret-value"), "s3cret-value"));
    assert!(body_secret_agrees(None, "s3cret-value"));
}

#[test]
fn body_secret_agreement_rejects_a_same_length_mismatch() {
    assert!(!body_secret_agrees(Some("s3cret-valuf"), "s3cret-value"));
}

#[test]
fn body_secret_agreement_rejects_a_different_length() {
    assert!(!body_secret_agrees(Some("s3cret-valu"), "s3cret-value"));
    assert!(!body_secret_agrees(Some("s3cret-value0"), "s3cret-value"));
}

#[test]
fn resolve_client_credentials_checks_the_body_secret_against_basic() {
    let headers = basic_headers("cid", "s3cret-value");
    let (id, sec) = resolve_client_credentials(&headers, Some("cid"), Some("s3cret-value"))
        .expect("agreeing Basic and body credentials must resolve");
    assert_eq!(id.as_deref(), Some("cid"));
    assert_eq!(sec.as_deref(), Some("s3cret-value"));

    for wrong in ["s3cret-valuf", "s3cret-valu", "s3cret-value0"] {
        let err = resolve_client_credentials(&headers, Some("cid"), Some(wrong))
            .expect_err("a disagreeing body secret must be refused");
        assert_eq!(err.status(), StatusCode::BAD_REQUEST, "wrong = {wrong}");
    }
}

#[test]
fn an_administrator_may_write_the_permission_mode_in_lower_case() {
    for (written, stored) in [
        ("decision", "Decision"),
        ("INTROSPECTION", "Introspection"),
        ("embedded", "Embedded"),
    ] {
        let request = admin_registration_request(serde_json::json!({
            "client_name": "App",
            "redirect_uris": ["https://app.example.com/cb"],
            "access_token_authorization": written,
        }));
        let mode = request.map(|r| format!("{:?}", r.access_token_authorization));
        assert_eq!(mode.ok().as_deref(), Some(stored), "{written}");
    }
}
