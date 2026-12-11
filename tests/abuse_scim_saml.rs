use hearth::abuse::{MAX_SAML_XML_EVENTS, MAX_SCIM_OPERATIONS};
use hearth::identity::federation::saml::response::parse_response;
use hearth::identity::federation::saml::SamlError;
use hearth::identity::IdentityError;

#[test]
fn a35_a35a_max_scim_operations_is_1000() {
    assert_eq!(
        MAX_SCIM_OPERATIONS, 1_000,
        "constant changed — update all dependent tests"
    );
}

#[test]
fn a35_a35b_normal_saml_response_parses_without_hitting_cap() {
    let xml = include_str!("fixtures/saml_authn_response_minimal.xml");
    let result = parse_response(xml.as_bytes());
    assert!(
        result.is_ok(),
        "minimal SAML response must parse without hitting event cap: {result:?}"
    );
}

#[test]
fn a35_a35b_oversized_saml_xml_rejected() {
    let inner: String =
        "<saml:AttributeValue>x</saml:AttributeValue>".repeat(MAX_SAML_XML_EVENTS + 1);
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
             xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
             ID="_r1" Version="2.0" IssueInstant="2024-01-01T00:00:00Z">
          <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
          {inner}
        </samlp:Response>"#
    );
    let result = parse_response(xml.as_bytes());
    let err = result.expect_err("oversized SAML XML must be rejected, got Ok");
    assert!(
        matches!(err, IdentityError::Saml(SamlError::Parse { .. })),
        "oversized SAML XML must reject as SamlError::Parse, got: {err:?}"
    );
}

#[test]
fn a35_a35c_doctype_in_saml_response_rejected() {
    let xml = b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\
                <samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
                ID=\"_r1\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\">\
                </samlp:Response>";
    let result = parse_response(xml);
    let err = result.expect_err("DOCTYPE in SAML response must be rejected");
    assert!(
        matches!(err, IdentityError::Saml(SamlError::Parse { .. })),
        "DOCTYPE/XXE must reject as SamlError::Parse, got: {err:?}"
    );
}

#[test]
fn a35_a35c_response_without_doctype_parses() {
    let xml = b"<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
                ID=\"_r1\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\">\
                <samlp:Status><samlp:StatusCode \
                Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\
                </samlp:Response>";
    parse_response(xml).expect("clean Response skeleton (no DOCTYPE) must parse");
}

#[test]
fn a35_a35c_external_entity_reference_rejected() {
    let xml = b"<!DOCTYPE samlp:Response [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\
                <samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
                ID=\"_r1\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\">\
                <samlp:Status><samlp:StatusCode Value=\"&xxe;\"/></samlp:Status>\
                </samlp:Response>";
    let err = parse_response(xml).expect_err("external-entity XXE must be rejected");
    assert!(
        matches!(err, IdentityError::Saml(SamlError::Parse { .. })),
        "external-entity XXE must reject as SamlError::Parse, got: {err:?}"
    );
}
