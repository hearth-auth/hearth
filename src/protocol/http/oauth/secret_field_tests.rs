use super::authorize::HttpParRequest;
use super::*;
use crate::core::secrets::assert_zeroize_on_drop;

const CLIENT_AUTH: &str = "client_id=c&client_secret=CANARY-sec\
     &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
     &client_assertion=CANARY-asr";

fn assert_redacted(dbg: &str) {
    assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
}

#[test]
fn revocation_body_is_zeroized_and_redacted() {
    let body: HttpRevocationBody =
        serde_urlencoded::from_str(&format!("token=CANARY-tok&{CLIENT_AUTH}"))
            .expect("form parses");
    assert_zeroize_on_drop(&body.token);
    assert_zeroize_on_drop(&body.client_secret);
    assert_zeroize_on_drop(&body.client_assertion);
    assert_eq!(body.token.expose(), "CANARY-tok");
    let dbg = format!("{body:?}");
    assert_redacted(&dbg);
    assert!(
        dbg.contains("client_id: Some(\"c\")"),
        "shape still prints: {dbg}"
    );
}

#[test]
fn introspection_body_is_zeroized_and_redacted() {
    let body: HttpIntrospectionBody =
        serde_urlencoded::from_str(&format!("token=CANARY-tok&{CLIENT_AUTH}"))
            .expect("form parses");
    assert_zeroize_on_drop(&body.token);
    assert_zeroize_on_drop(&body.client_secret);
    assert_zeroize_on_drop(&body.client_assertion);
    assert_eq!(body.token.expose(), "CANARY-tok");
    assert_redacted(&format!("{body:?}"));
}

#[test]
fn token_request_credentials_are_zeroized_and_redacted() {
    let body: HttpTokenRequest = serde_urlencoded::from_str(&format!(
        "grant_type=password&code=CANARY-code&code_verifier=CANARY-ver\
         &refresh_token=CANARY-rt&device_code=CANARY-dc&assertion=CANARY-jwt&token=CANARY-ml\
         &subject_token=CANARY-st&actor_token=CANARY-at&{CLIENT_AUTH}"
    ))
    .expect("form parses");
    assert_zeroize_on_drop(&body.code);
    assert_zeroize_on_drop(&body.code_verifier);
    assert_zeroize_on_drop(&body.refresh_token);
    assert_zeroize_on_drop(&body.client_secret);
    assert_zeroize_on_drop(&body.device_code);
    assert_zeroize_on_drop(&body.assertion);
    assert_zeroize_on_drop(&body.client_assertion);
    assert_zeroize_on_drop(&body.token);
    assert_zeroize_on_drop(&body.subject_token);
    assert_zeroize_on_drop(&body.actor_token);
    assert_redacted(&format!("{body:?}"));
}

#[test]
fn par_request_client_credentials_are_zeroized() {
    let body: HttpParRequest = serde_urlencoded::from_str(&format!(
        "redirect_uri=https%3A%2F%2Fapp.test%2Fcb&{CLIENT_AUTH}"
    ))
    .expect("form parses");
    assert_zeroize_on_drop(&body.client_secret);
    assert_zeroize_on_drop(&body.client_assertion);
    assert_eq!(
        body.client_secret
            .as_ref()
            .map(crate::core::FormSecret::expose),
        Some("CANARY-sec")
    );
}
