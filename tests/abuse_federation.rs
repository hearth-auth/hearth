use hearth::abuse::MAX_SAML_XML_EVENTS;
use hearth::core::{IdpId, Timestamp};
use hearth::identity::federation::saml::response::{
    build_response_xml, extract_and_validate_assertion, parse_response, ResponseBuilder,
    ValidateParams,
};
use hearth::identity::federation::saml::xml::find_element_range;
use hearth::identity::federation::saml::SamlError;
use hearth::identity::federation::types::ExternalIdentity;
use hearth::identity::federation::verify_iss_param;
use hearth::identity::IdentityError;

use std::collections::BTreeMap;

#[test]
fn a29_a29a_iss_param_matches_expected_ok() {
    verify_iss_param(
        Some("https://accounts.google.com"),
        "https://accounts.google.com",
    )
    .expect("matching iss must be accepted");
}

#[test]
fn a29_a29a_iss_param_mismatch_rejected() {
    let result = verify_iss_param(
        Some("https://attacker.example"),
        "https://accounts.google.com",
    );
    assert!(
        matches!(result, Err(IdentityError::FederationIdpMixup)),
        "mismatched iss must produce FederationIdpMixup, got: {result:?}"
    );
}

#[test]
fn a29_a29a_iss_param_absent_allowed() {
    verify_iss_param(None, "https://accounts.google.com")
        .expect("absent iss must be allowed (fail-open)");
}

#[test]
fn a29_a29a_iss_param_trailing_slash_rejected() {
    let result = verify_iss_param(
        Some("https://accounts.google.com/"),
        "https://accounts.google.com",
    );
    assert!(
        matches!(result, Err(IdentityError::FederationIdpMixup)),
        "trailing-slash near-match must be rejected: {result:?}"
    );
}

#[test]
fn a29_a29a_iss_param_empty_string_rejected() {
    let result = verify_iss_param(Some(""), "https://accounts.google.com");
    assert!(
        matches!(result, Err(IdentityError::FederationIdpMixup)),
        "empty iss must be rejected: {result:?}"
    );
}

#[test]
fn a29_a29a_federation_idp_mixup_display() {
    let display = format!("{}", IdentityError::FederationIdpMixup);
    assert!(!display.is_empty(), "FederationIdpMixup must have Display");
    assert!(
        display.to_lowercase().contains("mixup") || display.to_lowercase().contains("iss"),
        "FederationIdpMixup Display must mention 'mixup' or 'iss': {display}"
    );
}

#[test]
fn a29_a29a_federation_idp_mixup_wire_error_code() {
    assert_eq!(
        IdentityError::FederationIdpMixup.wire_error_code(),
        Some("HEARTH_FEDERATION_IDP_MIXUP"),
        "FederationIdpMixup must carry the correct wire error code"
    );
}

fn sample_identity(verified: bool, email: &str) -> ExternalIdentity {
    ExternalIdentity {
        idp_id: IdpId::generate(),
        issuer: "https://idp.example".to_string(),
        session_until: None,
        authenticated_at: None,
        external_sub: "sub-adversarial-test".to_string(),
        email: email.to_string(),
        email_verified: verified,
        display_name: "Adversary".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        picture_url: None,
    }
}

#[test]
fn a29_a29b_unverified_email_not_linkable_by_email() {
    let identity = sample_identity(false, "victim@example.com");
    assert!(
        !identity.is_linkable_by_email(),
        "email_verified=false must block email-based linking"
    );
}

#[test]
fn a29_a29b_verified_email_is_linkable_by_email() {
    let identity = sample_identity(true, "user@example.com");
    assert!(
        identity.is_linkable_by_email(),
        "email_verified=true with non-empty email must be linkable"
    );
}

#[test]
fn a29_a29b_verified_empty_email_not_linkable() {
    let identity = sample_identity(true, "");
    assert!(
        !identity.is_linkable_by_email(),
        "verified but empty email must not be linkable"
    );
}

#[test]
fn a29_a29b_adversarial_unverified_victim_email_blocked() {
    let attacker_identity = sample_identity(false, "victim@corp.com");
    assert!(
        !attacker_identity.is_linkable_by_email(),
        "unverified email must not be linkable regardless of the email value"
    );
}

fn sample_builder_params() -> (String, BTreeMap<String, Vec<String>>) {
    let attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let xml = build_response_xml(&ResponseBuilder {
        response_id: "_resp1",
        in_response_to: Some("_req1"),
        issue_instant: Timestamp::from_micros(1_700_000_000 * 1_000_000),
        destination: "https://sp.example/acs",
        issuer: "https://idp.example",
        audience: "https://sp.example",
        assertion_id: "_assert1",
        subject_name_id: "alice@example.com",
        subject_name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        session_index: "sess1",
        not_before: Timestamp::from_micros(1_699_999_990 * 1_000_000),
        not_on_or_after: Timestamp::from_micros(1_700_000_300 * 1_000_000),
        attributes: &attrs,
    });
    (xml, attrs)
}

#[test]
fn a29_a29c_saml_multiple_assertions_rejected() {
    let (xml, _) = sample_builder_params();
    let evil = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil_assert">
        <saml:Issuer>https://evil.idp</saml:Issuer>
        <saml:Subject><saml:NameID>attacker@evil.com</saml:NameID></saml:Subject>
    </saml:Assertion>"#;
    let crafted = xml.replace("</samlp:Response>", &format!("{evil}</samlp:Response>"));

    let resp = parse_response(crafted.as_bytes()).expect("parse must succeed for this craft");
    let result = extract_and_validate_assertion(
        &resp,
        &ValidateParams {
            sp_entity_id: "https://sp.example",
            acs_url: "https://sp.example/acs",
            idp_entity_id: "https://idp.example",
            expected_in_response_to: None,
            now: Timestamp::from_micros(1_700_000_000 * 1_000_000),
            clock_skew_secs: 60,
        },
    );
    let err = result.expect_err("multiple assertions must be rejected, got Ok");
    assert!(
        matches!(&err, IdentityError::Saml(SamlError::Parse { reason })
            if reason.contains("multiple assertions")),
        "multi-assertion XSW must reject as SamlError::Parse(multiple assertions), got: {err:?}"
    );
}

#[test]
fn a29_a29c_saml_find_element_range_nonexistent_id_returns_none() {
    let (xml, _) = sample_builder_params();
    let range = find_element_range(
        xml.as_bytes(),
        hearth::identity::federation::saml::xml::ns::SAML,
        "Assertion",
        Some("_id_that_does_not_exist"),
    )
    .expect("find_element_range must not error on valid XML");
    assert!(
        range.is_none(),
        "find_element_range must return None for a non-existent ID"
    );
}

#[test]
fn a29_a29c_saml_find_element_range_finds_correct_assertion() {
    let (xml, _) = sample_builder_params();
    let range = find_element_range(
        xml.as_bytes(),
        hearth::identity::federation::saml::xml::ns::SAML,
        "Assertion",
        Some("_assert1"),
    )
    .expect("find_element_range must not error");
    assert!(
        range.is_some(),
        "find_element_range must find the assertion by its ID"
    );
    let (start, end) = range.expect("range must be Some after is_some assert");
    let found = &xml.as_bytes()[start..end];
    let found_str = std::str::from_utf8(found).expect("valid utf8");
    assert!(
        found_str.contains("_assert1"),
        "found element must contain the expected assertion ID"
    );
}

#[test]
fn a29_a29d_saml_entity_expansion_cap_constant_sentinel() {
    assert_eq!(
        MAX_SAML_XML_EVENTS, 10_000,
        "MAX_SAML_XML_EVENTS changed — update openspec/specs/abuse-prevention/spec.md §A-29d and §A-35b"
    );
}

#[test]
fn a29_a29d_saml_doctype_in_find_element_range_rejected() {
    let xml = b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\
          <samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
          ID=\"_r1\"></samlp:Response>";
    let result = find_element_range(
        xml,
        hearth::identity::federation::saml::xml::ns::SAML,
        "Assertion",
        None,
    );
    let err = result.expect_err("DOCTYPE in XML must be rejected by find_element_range");
    assert!(
        matches!(err, IdentityError::Saml(SamlError::Parse { .. })),
        "DOCTYPE rejection must be SamlError::Parse, got: {err:?}"
    );
}

fn validate_saml_at(
    xml: &str,
    now_secs: i64,
    skew_secs: i64,
    expected_in_response_to: Option<&'static str>,
) -> Result<(), IdentityError> {
    let resp = parse_response(xml.as_bytes()).expect("sample SAML response must parse");
    extract_and_validate_assertion(
        &resp,
        &ValidateParams {
            sp_entity_id: "https://sp.example",
            acs_url: "https://sp.example/acs",
            idp_entity_id: "https://idp.example",
            expected_in_response_to,
            now: Timestamp::from_micros(now_secs * 1_000_000),
            clock_skew_secs: skew_secs,
        },
    )
    .map(|_| ())
}

#[test]
fn a29_a29e_sample_response_validates_in_window() {
    let (xml, _) = sample_builder_params();
    validate_saml_at(&xml, 1_700_000_000, 60, None)
        .expect("assertion inside its validity window must validate");
}

#[test]
fn a29_a29e_not_on_or_after_at_skew_boundary_expired() {
    let (xml, _) = sample_builder_params();
    let res = validate_saml_at(&xml, 1_700_000_360, 60, None);
    assert!(
        matches!(res, Err(IdentityError::Saml(SamlError::Expired))),
        "assertion exactly at NotOnOrAfter+skew must be Expired, got: {res:?}"
    );
}

#[test]
fn a29_a29e_not_on_or_after_just_inside_skew_boundary_ok() {
    let (xml, _) = sample_builder_params();
    validate_saml_at(&xml, 1_700_000_359, 60, None)
        .expect("assertion one second inside NotOnOrAfter+skew must validate");
}

#[test]
fn a29_a29e_in_response_to_match_ok() {
    let (xml, _) = sample_builder_params();
    validate_saml_at(&xml, 1_700_000_000, 60, Some("_req1"))
        .expect("matching InResponseTo must validate");
}

#[test]
fn a29_a29e_in_response_to_forged_rejected() {
    let (xml, _) = sample_builder_params();
    let res = validate_saml_at(&xml, 1_700_000_000, 60, Some("_never_issued"));
    assert!(
        matches!(
            res,
            Err(IdentityError::Saml(SamlError::InvalidAuthnRequest { .. }))
        ),
        "forged InResponseTo must be rejected, got: {res:?}"
    );
}

#[test]
fn a29_a29e_unsolicited_response_rejected_when_request_expected() {
    let attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let xml = build_response_xml(&ResponseBuilder {
        response_id: "_resp1",
        in_response_to: None,
        issue_instant: Timestamp::from_micros(1_700_000_000 * 1_000_000),
        destination: "https://sp.example/acs",
        issuer: "https://idp.example",
        audience: "https://sp.example",
        assertion_id: "_assert1",
        subject_name_id: "alice@example.com",
        subject_name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        session_index: "sess1",
        not_before: Timestamp::from_micros(1_699_999_990 * 1_000_000),
        not_on_or_after: Timestamp::from_micros(1_700_000_300 * 1_000_000),
        attributes: &attrs,
    });
    let res = validate_saml_at(&xml, 1_700_000_000, 60, Some("_req1"));
    assert!(
        matches!(
            res,
            Err(IdentityError::Saml(SamlError::InvalidAuthnRequest { .. }))
        ),
        "unsolicited Response must be rejected when a request ID was expected, got: {res:?}"
    );
}
