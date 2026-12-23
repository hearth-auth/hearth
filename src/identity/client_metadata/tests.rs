use super::*;
use crate::identity::federation::StubFederationTransport;

const URL: &str = "https://app.example.com/oauth/client.json";

fn fetched(status: u16, body: &str) -> Result<ClientMetadata, IdentityError> {
    let http = StubFederationTransport::new();
    http.stub("GET", URL, status, body);
    fetch(&http, URL)
}

fn reason(result: Result<ClientMetadata, IdentityError>) -> String {
    match result {
        Err(IdentityError::InvalidInput { reason }) => reason,
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("the document was accepted"),
    }
}

#[test]
fn only_a_plain_https_address_names_a_client() {
    for url in [
        URL,
        "https://app.example.com/",
        "https://app.example.com:8443/c",
    ] {
        assert!(client_id_of_url(url).is_some(), "{url}");
    }
    let long = format!("https://app.example.com/{}", "a".repeat(MAX_URL_BYTES));
    for url in [
        "http://app.example.com/c",
        "https://app.example.com",
        "https:///c",
        "https://user@app.example.com/c",
        "https://App.example.com/c",
        "https://app.example.com/c?x=1",
        "https://app.example.com/c#x",
        "https://app.example.com/a/../c",
        "https://app.example.com/%2e%2e/c",
        "https://app.example.com/a\\b",
        "https://app.example.com/a b",
        long.as_str(),
    ] {
        assert_eq!(client_id_of_url(url), None, "{url}");
    }
}

#[test]
fn an_address_always_names_the_same_client_and_another_names_another() {
    assert_eq!(parse_client_id(URL), client_id_of_url(URL));
    assert_ne!(
        client_id_of_url(URL),
        client_id_of_url("https://app.example.com/oauth/client2.json")
    );
}

#[test]
fn a_document_that_does_not_fit_is_refused() {
    let named = |rest: &str| format!(r#"{{"client_id":"{URL}"{rest}}}"#);
    for (status, body, why) in [
        (404, named(""), "did not answer 200"),
        (302, named(""), "did not answer 200"),
        (200, "not json".to_string(), "not valid metadata"),
        (
            200,
            r#"{"client_id":"https://other.example.com/c"}"#.to_string(),
            "not its own address",
        ),
        (
            200,
            named(r#","token_endpoint_auth_method":"client_secret_post""#),
            "must be none",
        ),
        (
            200,
            named(r#","grant_types":["client_credentials"]"#),
            "authorization code flow",
        ),
        (
            200,
            named(&format!(
                r#","client_name":"{}""#,
                "a".repeat(MAX_DOCUMENT_BYTES)
            )),
            "larger than",
        ),
    ] {
        let reason = reason(fetched(status, &body));
        assert!(reason.contains(why), "{why}: {reason}");
    }
}

#[test]
fn the_web_origins_of_a_client_are_those_of_its_redirect_addresses() {
    let uris = [
        "https://app.example.com/cb",
        "https://app.example.com/other?x=1",
        "http://127.0.0.1:8080/cb",
        "com.example.app:/cb",
    ]
    .map(String::from);
    assert_eq!(
        web_origins(&uris),
        ["http://127.0.0.1:8080", "https://app.example.com"]
    );
}

#[test]
fn a_document_without_a_name_is_shown_by_its_host() {
    let metadata = fetched(
        200,
        &format!(r#"{{"client_id":"{URL}","redirect_uris":["https://app.example.com/cb"]}}"#),
    )
    .expect("metadata");
    assert_eq!(metadata.name, "app.example.com");
    assert_eq!(metadata.redirect_uris, ["https://app.example.com/cb"]);
}
