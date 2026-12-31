use hearth_test_support::common;

use std::collections::BTreeMap;

use common::TestHarness;
use hearth::core::{Clock, SystemClock};
use hearth::core::{IdpId, Timestamp};
use hearth::identity::federation::saml::{
    build_response_xml, sign_element, verify_signed_element, ResponseBuilder, SamlError,
    SamlIdpConfig, SamlNameIdFormat, SamlSpOutcome, SamlSpService,
};
use hearth::identity::tokens::RsaSigningKey;
use hearth::identity::{CreateRealmRequest, IdentityError};

fn cert_der_to_pem(der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    let b64 = B64.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is valid utf8"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[tokio::test]
async fn sp_happy_path_accepts_well_formed_assertion() {
    let h = TestHarness::in_process().await.expect("harness");

    let _realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "acme".into(),
            config: None,
        })
        .expect("create realm");

    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cert_pem = cert_der_to_pem(idp_key.cert_der());

    let idp_id = IdpId::generate();
    let sp_entity_id = "https://hearth.example/ui/realms/acme";
    let acs_url = "https://hearth.example/ui/realms/acme/federation/saml/acs";
    let idp_cfg = SamlIdpConfig {
        idp_id: idp_id.clone(),
        name: "test-idp".into(),
        entity_id: "https://idp.example".into(),
        sso_url: "https://idp.example/sso".into(),
        slo_url: None,
        idp_certificates_pem: vec![idp_cert_pem],
        sign_authn_requests: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        attribute_map: {
            let mut m = BTreeMap::new();
            m.insert("email".into(), "NameID".into());
            m
        },
    };

    let now = Timestamp::from_micros(1_700_000_000 * 1_000_000);
    let response_id = "_r1";
    let xml = build_response_xml(&ResponseBuilder {
        response_id,
        in_response_to: Some("_req1"),
        issue_instant: now,
        destination: acs_url,
        issuer: "https://idp.example",
        audience: sp_entity_id,
        assertion_id: "_a1",
        subject_name_id: "alice@example.com",
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "sess1",
        not_before: Timestamp::from_micros((1_700_000_000 - 10) * 1_000_000),
        not_on_or_after: Timestamp::from_micros((1_700_000_000 + 300) * 1_000_000),
        attributes: &BTreeMap::new(),
    });
    let signed = sign_element(xml.as_bytes(), response_id, &idp_key).expect("sign");

    let outcome =
        SamlSpService::complete(&idp_cfg, sp_entity_id, acs_url, Some("_req1"), now, &signed);
    match outcome {
        SamlSpOutcome::Accepted { identity, .. } => {
            assert_eq!(identity.email, "alice@example.com");
        }
        SamlSpOutcome::Rejected { error } => panic!("expected accept, got {error:?}"),
    }
}

#[tokio::test]
async fn sp_rejects_tampered_assertion() {
    let _h = TestHarness::in_process().await.expect("harness");
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let cert_pem = cert_der_to_pem(idp_key.cert_der());

    let idp_cfg = SamlIdpConfig {
        idp_id: IdpId::generate(),
        name: "idp".into(),
        entity_id: "https://idp.example".into(),
        sso_url: "https://idp.example/sso".into(),
        slo_url: None,
        idp_certificates_pem: vec![cert_pem],
        sign_authn_requests: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        attribute_map: BTreeMap::new(),
    };

    let now = Timestamp::from_micros(1_700_000_000 * 1_000_000);
    let xml = build_response_xml(&ResponseBuilder {
        response_id: "_r",
        in_response_to: Some("_req"),
        issue_instant: now,
        destination: "https://sp/acs",
        issuer: "https://idp.example",
        audience: "https://sp",
        assertion_id: "_a",
        subject_name_id: "a@example.com",
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "s",
        not_before: Timestamp::from_micros((1_700_000_000 - 10) * 1_000_000),
        not_on_or_after: Timestamp::from_micros((1_700_000_000 + 300) * 1_000_000),
        attributes: &BTreeMap::new(),
    });
    let mut signed = sign_element(xml.as_bytes(), "_r", &idp_key).expect("sign");

    let pos = signed
        .windows(1)
        .position(|w| w == b"a")
        .expect("byte found");
    signed[pos] = b'X';

    let outcome = SamlSpService::complete(
        &idp_cfg,
        "https://sp",
        "https://sp/acs",
        Some("_req"),
        now,
        &signed,
    );
    assert!(matches!(outcome, SamlSpOutcome::Rejected { .. }));
}

#[tokio::test]
async fn sp_rejects_audience_mismatch() {
    let _h = TestHarness::in_process().await.expect("harness");
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let cert_pem = cert_der_to_pem(idp_key.cert_der());

    let idp_cfg = SamlIdpConfig {
        idp_id: IdpId::generate(),
        name: "idp".into(),
        entity_id: "https://idp.example".into(),
        sso_url: "https://idp.example/sso".into(),
        slo_url: None,
        idp_certificates_pem: vec![cert_pem],
        sign_authn_requests: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        attribute_map: BTreeMap::new(),
    };

    let now = Timestamp::from_micros(1_700_000_000 * 1_000_000);
    let xml = build_response_xml(&ResponseBuilder {
        response_id: "_r",
        in_response_to: Some("_req"),
        issue_instant: now,
        destination: "https://sp/acs",
        issuer: "https://idp.example",
        audience: "https://wrong-sp",
        assertion_id: "_a",
        subject_name_id: "a@example.com",
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "s",
        not_before: Timestamp::from_micros((1_700_000_000 - 10) * 1_000_000),
        not_on_or_after: Timestamp::from_micros((1_700_000_000 + 300) * 1_000_000),
        attributes: &BTreeMap::new(),
    });
    let signed = sign_element(xml.as_bytes(), "_r", &idp_key).expect("sign");

    let outcome = SamlSpService::complete(
        &idp_cfg,
        "https://sp",
        "https://sp/acs",
        Some("_req"),
        now,
        &signed,
    );
    match outcome {
        SamlSpOutcome::Rejected { error } => {
            assert!(matches!(
                error,
                hearth::identity::IdentityError::Saml(
                    hearth::identity::federation::saml::SamlError::AudienceMismatch
                )
            ));
        }
        SamlSpOutcome::Accepted { .. } => panic!("expected rejection"),
    }
}

#[tokio::test]
async fn engine_replay_protection_works() {
    let h = TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "acme".into(),
            config: None,
        })
        .expect("create");
    let idp = IdpId::generate();
    let expires_at_secs = 4_102_444_800;
    h.identity()
        .mark_saml_assertion_consumed(realm.id(), &idp, "_a1", expires_at_secs)
        .expect("first");
    let err = h
        .identity()
        .mark_saml_assertion_consumed(realm.id(), &idp, "_a1", expires_at_secs)
        .expect_err("second should reject");
    assert!(matches!(
        err,
        hearth::identity::IdentityError::Saml(
            hearth::identity::federation::saml::SamlError::Replay
        )
    ));
}

#[tokio::test]
async fn engine_lazy_creates_saml_signing_key() {
    let h = TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "acme".into(),
            config: None,
        })
        .expect("create");
    let k1 = h
        .identity()
        .get_or_create_saml_signing_key(realm.id(), "https://hearth/realms/acme")
        .expect("k1");
    let k2 = h
        .identity()
        .get_or_create_saml_signing_key(realm.id(), "https://hearth/realms/acme")
        .expect("k2");
    assert_eq!(k1.cert_der(), k2.cert_der());
    assert_eq!(k1.key_id(), k2.key_id());
}

fn extract_assertion(response_xml: &str) -> String {
    let start = response_xml
        .find("<saml:Assertion ")
        .expect("assertion start");
    let end = response_xml
        .find("</saml:Assertion>")
        .expect("assertion end")
        + "</saml:Assertion>".len();
    response_xml[start..end].to_string()
}

fn with_saml_ns(assertion: &str) -> String {
    assert!(
        assertion.starts_with("<saml:Assertion "),
        "not an assertion"
    );
    assertion.replacen(
        "<saml:Assertion ",
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" "#,
        1,
    )
}

fn assertion_for(id: &str, subject: &str, audience: &str, acs_url: &str, now: Timestamp) -> String {
    let response = build_response_xml(&ResponseBuilder {
        response_id: "_ignored",
        in_response_to: Some("_req1"),
        issue_instant: now,
        destination: acs_url,
        issuer: "https://idp.example",
        audience,
        assertion_id: id,
        subject_name_id: subject,
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "sess1",
        not_before: Timestamp::from_micros((1_700_000_000 - 10) * 1_000_000),
        not_on_or_after: Timestamp::from_micros((1_700_000_000 + 300) * 1_000_000),
        attributes: &BTreeMap::new(),
    });
    with_saml_ns(&extract_assertion(&response))
}

#[test]
fn sp_rejects_wrapped_assertion_signed_elsewhere_in_the_document() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cert_pem = cert_der_to_pem(idp_key.cert_der());

    let sp_entity_id = "https://hearth.example/ui/realms/acme";
    let acs_url = "https://hearth.example/ui/realms/acme/federation/saml/acs";
    let idp_cfg = SamlIdpConfig {
        idp_id: IdpId::generate(),
        name: "test-idp".into(),
        entity_id: "https://idp.example".into(),
        sso_url: "https://idp.example/sso".into(),
        slo_url: None,
        idp_certificates_pem: vec![idp_cert_pem],
        sign_authn_requests: false,
        want_assertions_signed: true,
        trust_asserted_email: false,
        attribute_map: {
            let mut m = BTreeMap::new();
            m.insert("email".into(), "NameID".into());
            m
        },
    };

    let now = Timestamp::from_micros(1_700_000_000 * 1_000_000);

    let honest = assertion_for(
        "_signed1",
        "mallory@corp.example",
        sp_entity_id,
        acs_url,
        now,
    );
    let signed_assertion =
        sign_element(honest.as_bytes(), "_signed1", &idp_key).expect("sign assertion");
    let signed_assertion = String::from_utf8(signed_assertion).expect("utf8");

    let evil = assertion_for("_evil1", "ceo@corp.example", sp_entity_id, acs_url, now);

    let wrapped = signed_assertion.replace("</ds:Signature>", &format!("{evil}</ds:Signature>"));
    assert!(
        wrapped.contains("_evil1"),
        "wrapping step did not inject the forged assertion"
    );

    let carrier = build_response_xml(&ResponseBuilder {
        response_id: "_r1",
        in_response_to: Some("_req1"),
        issue_instant: now,
        destination: acs_url,
        issuer: "https://idp.example",
        audience: sp_entity_id,
        assertion_id: "_signed1",
        subject_name_id: "mallory@corp.example",
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "sess1",
        not_before: Timestamp::from_micros((1_700_000_000 - 10) * 1_000_000),
        not_on_or_after: Timestamp::from_micros((1_700_000_000 + 300) * 1_000_000),
        attributes: &BTreeMap::new(),
    });
    let original = extract_assertion(&carrier);
    let attack = carrier.replace(&original, &wrapped);

    match SamlSpService::complete(
        &idp_cfg,
        sp_entity_id,
        acs_url,
        Some("_req1"),
        now,
        carrier.replace(&original, &signed_assertion).as_bytes(),
    ) {
        SamlSpOutcome::Accepted { identity, .. } => {
            assert_eq!(identity.email, "mallory@corp.example", "control identity");
        }
        SamlSpOutcome::Rejected { error } => panic!("control rejected: {error:?}"),
    }

    let outcome = SamlSpService::complete(
        &idp_cfg,
        sp_entity_id,
        acs_url,
        Some("_req1"),
        now,
        attack.as_bytes(),
    );

    match outcome {
        SamlSpOutcome::Rejected { .. } => {}
        SamlSpOutcome::Accepted {
            identity, assertion, ..
        } => panic!(
            "XSW -> ACCEPTED  consumed assertion.id={}  identity.email={}  (IdP signed mallory@corp.example)",
            assertion.id, identity.email
        ),
    }
}

fn signed_response_with_rewritten_confirmation(
    key: &RsaSigningKey,
    rewrite: &[(&str, &str)],
) -> Vec<u8> {
    let now = Timestamp::from_micros(1_700_000_000 * 1_000_000);
    let mut xml = build_response_xml(&ResponseBuilder {
        response_id: "_r1",
        in_response_to: Some("_req1"),
        issue_instant: now,
        destination: "https://sp.example/acs",
        issuer: "https://idp.example",
        audience: "https://sp.example",
        assertion_id: "_a1",
        subject_name_id: "alice@example.com",
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "sess1",
        not_before: Timestamp::from_micros((1_700_000_000 - 10) * 1_000_000),
        not_on_or_after: Timestamp::from_micros((1_700_000_000 + 300) * 1_000_000),
        attributes: &BTreeMap::new(),
    });
    for (from, to) in rewrite {
        assert!(xml.contains(from), "fixture must contain {from}");
        xml = xml.replace(from, to);
    }
    sign_element(xml.as_bytes(), "_r1", key).expect("sign")
}

fn signed_response_with_closed_bearer_window(key: &RsaSigningKey) -> Vec<u8> {
    const MARKER: &str = r#"<saml:SubjectConfirmationData NotOnOrAfter=""#;
    let now = Timestamp::from_micros(1_700_000_000 * 1_000_000);
    let xml = build_response_xml(&ResponseBuilder {
        response_id: "_r1",
        in_response_to: Some("_req1"),
        issue_instant: now,
        destination: "https://sp.example/acs",
        issuer: "https://idp.example",
        audience: "https://sp.example",
        assertion_id: "_a1",
        subject_name_id: "alice@example.com",
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "sess1",
        not_before: Timestamp::from_micros((1_700_000_000 - 10) * 1_000_000),
        not_on_or_after: Timestamp::from_micros((1_700_000_000 + 300) * 1_000_000),
        attributes: &BTreeMap::new(),
    });
    let start = xml.find(MARKER).expect("fixture has a bearer confirmation") + MARKER.len();
    let end = start + xml[start..].find('"').expect("closing quote");
    let mut rewritten = String::with_capacity(xml.len());
    rewritten.push_str(&xml[..start]);
    rewritten.push_str("2023-11-13T00:00:00.000000000Z");
    rewritten.push_str(&xml[end..]);
    assert!(
        rewritten.contains("<saml:Conditions NotBefore="),
        "Conditions must be untouched"
    );
    sign_element(rewritten.as_bytes(), "_r1", key).expect("sign")
}

fn sp_idp_config(cert_pem: String) -> SamlIdpConfig {
    SamlIdpConfig {
        idp_id: IdpId::generate(),
        name: "corp".into(),
        entity_id: "https://idp.example".into(),
        sso_url: "https://idp.example/sso".into(),
        slo_url: None,
        idp_certificates_pem: vec![cert_pem],
        sign_authn_requests: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        attribute_map: BTreeMap::new(),
    }
}

#[tokio::test]
async fn sp_accepts_well_bound_subject_confirmation() {
    let _h = TestHarness::in_process().await.expect("harness");
    let key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("key");
    let signed = signed_response_with_rewritten_confirmation(&key, &[]);
    let outcome = SamlSpService::complete(
        &sp_idp_config(cert_der_to_pem(key.cert_der())),
        "https://sp.example",
        "https://sp.example/acs",
        Some("_req1"),
        Timestamp::from_micros(1_700_000_000 * 1_000_000),
        &signed,
    );
    assert!(
        matches!(outcome, SamlSpOutcome::Accepted { .. }),
        "a correctly bound bearer assertion must be accepted"
    );
}

#[tokio::test]
async fn sp_rejects_assertion_minted_for_another_recipient() {
    let _h = TestHarness::in_process().await.expect("harness");
    let key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("key");
    let signed = signed_response_with_rewritten_confirmation(
        &key,
        &[(
            r#"Recipient="https://sp.example/acs""#,
            r#"Recipient="https://other-sp.example/acs""#,
        )],
    );
    let outcome = SamlSpService::complete(
        &sp_idp_config(cert_der_to_pem(key.cert_der())),
        "https://sp.example",
        "https://sp.example/acs",
        Some("_req1"),
        Timestamp::from_micros(1_700_000_000 * 1_000_000),
        &signed,
    );
    match outcome {
        SamlSpOutcome::Rejected { error } => assert!(
            matches!(
                error,
                hearth::identity::IdentityError::Saml(
                    hearth::identity::federation::saml::SamlError::DestinationMismatch
                )
            ),
            "expected a Recipient/destination rejection, got {error:?}"
        ),
        SamlSpOutcome::Accepted { .. } => {
            panic!("an assertion minted for another SP's ACS was accepted")
        }
    }
}

#[tokio::test]
async fn sp_rejects_closed_bearer_window() {
    let _h = TestHarness::in_process().await.expect("harness");
    let key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("key");
    let signed = signed_response_with_closed_bearer_window(&key);
    let outcome = SamlSpService::complete(
        &sp_idp_config(cert_der_to_pem(key.cert_der())),
        "https://sp.example",
        "https://sp.example/acs",
        Some("_req1"),
        Timestamp::from_micros(1_700_000_000 * 1_000_000),
        &signed,
    );
    match outcome {
        SamlSpOutcome::Rejected { error } => assert!(
            matches!(
                error,
                hearth::identity::IdentityError::Saml(
                    hearth::identity::federation::saml::SamlError::Expired
                )
            ),
            "expected an Expired rejection from the bearer window, got {error:?}"
        ),
        SamlSpOutcome::Accepted { .. } => {
            panic!("an assertion whose bearer window had closed was accepted")
        }
    }
}

#[tokio::test]
async fn sp_rejects_signed_in_response_to_mismatch() {
    let _h = TestHarness::in_process().await.expect("harness");
    let key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("key");
    let signed = signed_response_with_rewritten_confirmation(
        &key,
        &[(
            r#"Recipient="https://sp.example/acs" InResponseTo="_req1""#,
            r#"Recipient="https://sp.example/acs" InResponseTo="_attacker""#,
        )],
    );
    let outcome = SamlSpService::complete(
        &sp_idp_config(cert_der_to_pem(key.cert_der())),
        "https://sp.example",
        "https://sp.example/acs",
        Some("_req1"),
        Timestamp::from_micros(1_700_000_000 * 1_000_000),
        &signed,
    );
    match outcome {
        SamlSpOutcome::Rejected { error } => assert!(
            matches!(
                error,
                hearth::identity::IdentityError::Saml(
                    hearth::identity::federation::saml::SamlError::InvalidAuthnRequest { .. }
                )
            ),
            "expected an InResponseTo rejection, got {error:?}"
        ),
        SamlSpOutcome::Accepted { .. } => {
            panic!("a signed InResponseTo mismatch was accepted")
        }
    }
}

fn count_saml_state_rows(h: &TestHarness, realm: &hearth::core::RealmId) -> usize {
    h.storage()
        .scan(realm, b"saml:state:", b"saml:state;")
        .expect("scan saml state")
        .len()
}

#[tokio::test]
async fn the_cleanup_reclaims_expired_saml_state_bags() {
    use hearth::identity::federation::saml::SamlStateBag;

    let h = TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: "saml-cap".into(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();
    let idp_id = IdpId::generate();

    let now_micros = SystemClock.now().as_micros();

    h.identity()
        .put_saml_state(&SamlStateBag {
            token: "abandoned".into(),
            request_id: "_req-abandoned".into(),
            realm_id: realm_id.clone(),
            idp_id: idp_id.clone(),
            return_to: None,
            created_at: Timestamp::from_micros(now_micros - 3_600 * 1_000_000),
            fresh: None,
            replaces: None,
        })
        .expect("seed abandoned bag");
    assert_eq!(
        count_saml_state_rows(&h, &realm_id),
        1,
        "the seeded bag must be visible under the saml:state: prefix — if this \
         is 0 the key format drifted and the reclamation check below would be \
         vacuous"
    );

    h.identity()
        .put_saml_state(&SamlStateBag {
            token: "in-flight".into(),
            request_id: "_req-in-flight".into(),
            realm_id: realm_id.clone(),
            idp_id,
            return_to: None,
            created_at: Timestamp::from_micros(now_micros),
            fresh: None,
            replaces: None,
        })
        .expect("write fresh bag");
    h.identity().sweep_expired(&realm_id).expect("cleanup");

    assert_eq!(
        count_saml_state_rows(&h, &realm_id),
        1,
        "the abandoned bag must have been reclaimed, leaving only the live one"
    );
    h.identity()
        .take_saml_state(&realm_id, "in-flight")
        .expect("the live bag is the survivor");
}

#[tokio::test]
async fn many_open_saml_sign_ins_do_not_stop_the_next_one() {
    use hearth::identity::federation::saml::SamlStateBag;

    let h = TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: "saml-many".into(),
            config: None,
        })
        .expect("create realm");
    let bag = |token: String| SamlStateBag {
        request_id: format!("_req-{token}"),
        token,
        realm_id: realm.id().clone(),
        idp_id: IdpId::generate(),
        return_to: None,
        created_at: SystemClock.now(),
        fresh: None,
        replaces: None,
    };
    let rows: Vec<_> = (0..10_000)
        .map(|i| {
            let bag = bag(format!("open-{i}"));
            let value = serde_json::to_vec(&bag).expect("bag");
            (format!("saml:state:{}", bag.token).into_bytes(), value)
        })
        .collect();
    h.storage()
        .put_batch(realm.id(), &rows)
        .expect("10,000 sign-ins that somebody started and left");

    h.identity()
        .put_saml_state(&bag("a-user".into()))
        .expect("the next user can start a sign-in");
    h.identity()
        .take_saml_state(realm.id(), "a-user")
        .expect("and finish it");
}

#[tokio::test]
async fn saml_confirm_link_is_reachable_only_when_the_asserted_email_is_trusted() {
    use hearth::identity::federation::{
        FederationOutcome, FederationService, LinkMode, StubFederationTransport,
    };
    use hearth::identity::CreateUserRequest;
    use std::sync::Arc;

    let h = TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("saml-link-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    h.identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                ..Default::default()
            },
        )
        .expect("create user");

    let service = FederationService::new(
        &hearth::identity::IdentityFacade::new(h.identity_arc()),
        Arc::new(StubFederationTransport::new()),
        "https://hearth.example/federation/callback".to_string(),
    );

    for trust in [false, true] {
        let identity = saml_identity_for("alice@example.com", trust);
        assert_eq!(
            identity.is_linkable_by_email(),
            trust,
            "trust_asserted_email is what makes a SAML identity linkable at all"
        );

        h.identity()
            .register_idp(&hearth::identity::federation::IdpConfig {
                disabled: false,
                id: identity.idp_id.clone(),
                realm_id: realm.id().clone(),
                name: format!("corp-{trust}"),
                kind: hearth::identity::federation::IdpKind::Saml,
                display_name: "Corp".to_string(),
                issuer: identity.issuer.clone(),
                authorization_endpoint: "https://idp.example/sso".to_string(),
                token_endpoint: String::new(),
                userinfo_endpoint: None,
                jwks_uri: None,
                scopes: Vec::new(),
                client_id: String::new(),
                client_secret: hearth::identity::federation::FederationSecret::new(String::new()),
                claim_mappings: BTreeMap::new(),
                leeway_seconds: 60,
                sign_authn_requests: false,
                portal_sign_in: false,
                want_assertions_signed: false,
                trust_asserted_email: trust,
                allow_new_users: true,
                apple: None,
                created_at: Timestamp::from_micros(0),
                updated_at: Timestamp::from_micros(0),
            })
            .expect("register the connector");

        let outcome = service
            .resolve_identity(
                realm.id(),
                identity,
                LinkMode::Confirm,
                "/ui/account",
                Timestamp::from_micros(1_700_000_000 * 1_000_000),
            )
            .expect("resolve identity");

        if trust {
            assert!(
                matches!(outcome, FederationOutcome::ConfirmLinkRequired(_)),
                "with the asserted email trusted, an existing local account must \
                 be offered confirm-to-link; got a different outcome"
            );
        } else {
            assert!(
                matches!(outcome, FederationOutcome::JitProvision(_)),
                "the default must stay as it was: no linking, JIT provisioning"
            );
        }
    }
}

fn saml_identity_for(
    email: &str,
    trust_asserted_email: bool,
) -> hearth::identity::federation::ExternalIdentity {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cert_pem = cert_der_to_pem(idp_key.cert_der());
    let sp_entity_id = "https://hearth.example/ui/realms/acme";
    let acs_url = "https://hearth.example/ui/realms/acme/federation/saml/acs";

    let idp_cfg = SamlIdpConfig {
        idp_id: IdpId::generate(),
        name: "test-idp".into(),
        entity_id: "https://idp.example".into(),
        sso_url: "https://idp.example/sso".into(),
        slo_url: None,
        idp_certificates_pem: vec![idp_cert_pem],
        sign_authn_requests: false,
        want_assertions_signed: false,
        trust_asserted_email,
        attribute_map: {
            let mut m = BTreeMap::new();
            m.insert("email".into(), "NameID".into());
            m
        },
    };

    let now = Timestamp::from_micros(1_700_000_000 * 1_000_000);
    let response_id = "_link1";
    let xml = build_response_xml(&ResponseBuilder {
        response_id,
        in_response_to: Some("_req1"),
        issue_instant: now,
        destination: acs_url,
        issuer: "https://idp.example",
        audience: sp_entity_id,
        assertion_id: "_alink1",
        subject_name_id: email,
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "sess1",
        not_before: Timestamp::from_micros((1_700_000_000 - 10) * 1_000_000),
        not_on_or_after: Timestamp::from_micros((1_700_000_000 + 300) * 1_000_000),
        attributes: &BTreeMap::new(),
    });
    let signed = sign_element(xml.as_bytes(), response_id, &idp_key).expect("sign");

    match SamlSpService::complete(&idp_cfg, sp_entity_id, acs_url, Some("_req1"), now, &signed) {
        SamlSpOutcome::Accepted { identity, .. } => identity,
        SamlSpOutcome::Rejected { error } => panic!("expected accept, got {error:?}"),
    }
}

const XSW_SP_ENTITY_ID: &str = "https://hearth.example/ui/realms/acme";
const XSW_ACS_URL: &str = "https://hearth.example/ui/realms/acme/federation/saml/acs";

const XSW_VICTIM_SUBJECT: &str =
    "<saml:Subject><saml:NameID>ceo@corp.example</saml:NameID></saml:Subject>";

fn xsw_now() -> Timestamp {
    Timestamp::from_micros(1_700_000_000 * 1_000_000)
}

fn xsw_extra_signature(inner: &str) -> String {
    format!(r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{inner}</ds:Signature>"#)
}

fn xsw_insert_before(xml: &str, anchor: &str, insert: &str) -> String {
    assert!(xml.contains(anchor), "anchor {anchor:?} not present");
    xml.replacen(anchor, &format!("{insert}{anchor}"), 1)
}

fn xsw_insert_after(xml: &str, anchor: &str, insert: &str) -> String {
    assert!(xml.contains(anchor), "anchor {anchor:?} not present");
    xml.replacen(anchor, &format!("{anchor}{insert}"), 1)
}

fn xsw_idp_config(
    idp_key: &RsaSigningKey,
    email_source: &str,
    want_assertions_signed: bool,
) -> SamlIdpConfig {
    SamlIdpConfig {
        idp_id: IdpId::generate(),
        name: "test-idp".into(),
        entity_id: "https://idp.example".into(),
        sso_url: "https://idp.example/sso".into(),
        slo_url: None,
        idp_certificates_pem: vec![cert_der_to_pem(idp_key.cert_der())],
        sign_authn_requests: false,
        want_assertions_signed,
        trust_asserted_email: false,
        attribute_map: BTreeMap::from([("email".to_string(), email_source.to_string())]),
    }
}

fn xsw_response_for_mallory(attributes: &BTreeMap<String, Vec<String>>) -> String {
    build_response_xml(&ResponseBuilder {
        response_id: "_r1",
        in_response_to: Some("_req1"),
        issue_instant: xsw_now(),
        destination: XSW_ACS_URL,
        issuer: "https://idp.example",
        audience: XSW_SP_ENTITY_ID,
        assertion_id: "_signed1",
        subject_name_id: "mallory@corp.example",
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "sess1",
        not_before: Timestamp::from_micros((1_700_000_000 - 10) * 1_000_000),
        not_on_or_after: Timestamp::from_micros((1_700_000_000 + 300) * 1_000_000),
        attributes,
    })
}

fn xsw_assertion_signed_for_mallory(
    idp_key: &RsaSigningKey,
    attributes: &BTreeMap<String, Vec<String>>,
) -> (String, String) {
    let response = xsw_response_for_mallory(attributes);
    let assertion = extract_assertion(&response);
    let signed = sign_element(with_saml_ns(&assertion).as_bytes(), "_signed1", idp_key)
        .expect("sign assertion");
    let signed = String::from_utf8(signed).expect("utf8");
    (response.replace(&assertion, &signed), signed)
}

fn xsw_split_signature(signed: &str) -> (String, String) {
    let start = signed.find("<ds:Signature").expect("signature start");
    let end = signed.find("</ds:Signature>").expect("signature end") + "</ds:Signature>".len();
    let without = format!("{}{}", &signed[..start], &signed[end..]);
    (without, signed[start..end].to_string())
}

fn xsw_complete(idp_cfg: &SamlIdpConfig, xml: &str) -> SamlSpOutcome {
    SamlSpService::complete(
        idp_cfg,
        XSW_SP_ENTITY_ID,
        XSW_ACS_URL,
        Some("_req1"),
        xsw_now(),
        xml.as_bytes(),
    )
}

fn xsw_assert_accepted_as_mallory(idp_cfg: &SamlIdpConfig, xml: &str, case: &str) {
    match xsw_complete(idp_cfg, xml) {
        SamlSpOutcome::Accepted { identity, .. } => {
            assert_eq!(identity.email, "mallory@corp.example", "{case}: identity");
        }
        SamlSpOutcome::Rejected { error } => panic!("{case}: rejected: {error:?}"),
    }
}

fn xsw_assert_rejected(idp_cfg: &SamlIdpConfig, xml: &str, case: &str) {
    match xsw_complete(idp_cfg, xml) {
        SamlSpOutcome::Rejected { error } => assert!(
            matches!(error, IdentityError::Saml(SamlError::Signature)),
            "{case}: rejected for the wrong reason: {error:?}"
        ),
        SamlSpOutcome::Accepted {
            identity,
            assertion,
            ..
        } => panic!(
            "{case}: XSW ACCEPTED — consumed assertion.id={} identity.email={} \
             not_on_or_after={:?} (IdP signed mallory@corp.example)",
            assertion.id, identity.email, assertion.not_on_or_after
        ),
    }
}

#[test]
fn sp_rejects_second_signature_carrying_a_forged_name_id() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let (response, _) = xsw_assertion_signed_for_mallory(&idp_key, &BTreeMap::new());
    xsw_assert_accepted_as_mallory(&idp_cfg, &response, "control");

    let attack = xsw_insert_before(
        &response,
        "</saml:Assertion>",
        &xsw_extra_signature(XSW_VICTIM_SUBJECT),
    );
    xsw_assert_rejected(&idp_cfg, &attack, "second <ds:Signature> carrying a NameID");
}

#[test]
fn sp_rejects_second_signature_carrying_a_forged_attribute() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "mail", true);
    let attrs = BTreeMap::from([("mail".to_string(), vec!["mallory@corp.example".to_string()])]);
    let (response, _) = xsw_assertion_signed_for_mallory(&idp_key, &attrs);
    xsw_assert_accepted_as_mallory(&idp_cfg, &response, "control");

    let forged = concat!(
        r#"<saml:AttributeStatement><saml:Attribute Name="mail">"#,
        "<saml:AttributeValue>ceo@corp.example</saml:AttributeValue>",
        "</saml:Attribute></saml:AttributeStatement>",
    );
    let attack = xsw_insert_before(&response, "</saml:Assertion>", &xsw_extra_signature(forged));
    xsw_assert_rejected(
        &idp_cfg,
        &attack,
        "second <ds:Signature> carrying an attribute",
    );
}

#[test]
fn sp_rejects_second_signature_carrying_extended_conditions() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let (response, _) = xsw_assertion_signed_for_mallory(&idp_key, &BTreeMap::new());
    xsw_assert_accepted_as_mallory(&idp_cfg, &response, "control");

    let conditions = format!(
        concat!(
            r#"<saml:Conditions NotBefore="2023-11-14T22:13:10Z" NotOnOrAfter="2099-01-01T00:00:00Z">"#,
            "<saml:AudienceRestriction><saml:Audience>{}</saml:Audience>",
            "</saml:AudienceRestriction></saml:Conditions>",
        ),
        XSW_SP_ENTITY_ID
    );
    let attack = xsw_insert_before(
        &response,
        "</saml:Assertion>",
        &xsw_extra_signature(&conditions),
    );
    xsw_assert_rejected(
        &idp_cfg,
        &attack,
        "second <ds:Signature> carrying Conditions",
    );
}

#[test]
fn sp_rejects_moved_signature_with_elements_after_key_info() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let (response, signed) = xsw_assertion_signed_for_mallory(&idp_key, &BTreeMap::new());
    xsw_assert_accepted_as_mallory(&idp_cfg, &response, "control");

    let (unsigned, signature) = xsw_split_signature(&signed);
    let signature = xsw_insert_after(&signature, "</ds:KeyInfo>", XSW_VICTIM_SUBJECT);
    let moved = xsw_insert_before(&unsigned, "</saml:Assertion>", &signature);
    let attack = response.replace(&signed, &moved);
    xsw_assert_rejected(
        &idp_cfg,
        &attack,
        "moved signature with a Subject after KeyInfo",
    );
}

#[test]
fn sp_never_reads_saml_elements_hidden_inside_the_verified_signature() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let (response, signed) = xsw_assertion_signed_for_mallory(&idp_key, &BTreeMap::new());

    let (unsigned, signature) = xsw_split_signature(&signed);
    let signature = xsw_insert_before(&signature, "</ds:KeyInfo>", XSW_VICTIM_SUBJECT);
    let moved = xsw_insert_before(&unsigned, "</saml:Assertion>", &signature);
    let attack = response.replace(&signed, &moved);
    assert!(attack.contains("ceo@corp.example"), "injection missing");

    xsw_assert_accepted_as_mallory(&idp_cfg, &attack, "Subject hidden inside KeyInfo");
}

#[test]
fn sp_rejects_second_signature_on_a_response_level_signature() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", false);
    let unsigned = xsw_response_for_mallory(&BTreeMap::new());
    let signed = sign_element(unsigned.as_bytes(), "_r1", &idp_key).expect("sign response");
    let signed = String::from_utf8(signed).expect("utf8");
    xsw_assert_accepted_as_mallory(&idp_cfg, &signed, "control");

    let attack = xsw_insert_before(
        &signed,
        "</samlp:Response>",
        &xsw_extra_signature(XSW_VICTIM_SUBJECT),
    );
    xsw_assert_rejected(
        &idp_cfg,
        &attack,
        "Response with two direct-child signatures",
    );
}

const XSW_SAMLP_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const XSW_SAML_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const XSW_DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";

#[test]
fn sp_accepts_an_assertion_signed_by_any_configured_idp_certificate() {
    let old_key = RsaSigningKey::generate("idp-old", 365, SystemClock.now()).expect("old key");
    let new_key = RsaSigningKey::generate("idp-new", 365, SystemClock.now()).expect("new key");
    let mut idp_cfg = xsw_idp_config(&old_key, "NameID", true);
    idp_cfg
        .idp_certificates_pem
        .push(cert_der_to_pem(new_key.cert_der()));

    let (by_old, _) = xsw_assertion_signed_for_mallory(&old_key, &BTreeMap::new());
    xsw_assert_accepted_as_mallory(&idp_cfg, &by_old, "signed by the first certificate");
    let (by_new, _) = xsw_assertion_signed_for_mallory(&new_key, &BTreeMap::new());
    xsw_assert_accepted_as_mallory(&idp_cfg, &by_new, "signed by the second certificate");

    let stranger = RsaSigningKey::generate("idp-stranger", 365, SystemClock.now()).expect("key");
    let (by_stranger, _) = xsw_assertion_signed_for_mallory(&stranger, &BTreeMap::new());
    xsw_assert_rejected(&idp_cfg, &by_stranger, "signed by an unlisted key");
    let wrapped = xsw_insert_before(
        &by_new,
        "</saml:Assertion>",
        &xsw_extra_signature(XSW_VICTIM_SUBJECT),
    );
    xsw_assert_rejected(&idp_cfg, &wrapped, "second signature with two certificates");
}

#[test]
fn sp_accepts_a_response_level_signature_by_the_second_idp_certificate() {
    let old_key = RsaSigningKey::generate("idp-old", 365, SystemClock.now()).expect("old key");
    let new_key = RsaSigningKey::generate("idp-new", 365, SystemClock.now()).expect("new key");
    let mut idp_cfg = xsw_idp_config(&old_key, "NameID", false);
    idp_cfg
        .idp_certificates_pem
        .push(cert_der_to_pem(new_key.cert_der()));

    let unsigned = xsw_response_for_mallory(&BTreeMap::new());
    let signed = sign_element(unsigned.as_bytes(), "_r1", &new_key).expect("sign response");
    let signed = String::from_utf8(signed).expect("utf8");
    xsw_assert_accepted_as_mallory(
        &idp_cfg,
        &signed,
        "Response signed by the second certificate",
    );
}

fn entra_assertion(id: &str, subject: &str) -> String {
    format!(
        concat!(
            r#"<Assertion xmlns="{saml}" ID="{id}" Version="2.0" IssueInstant="2023-11-14T22:13:20Z">"#,
            "<Issuer>https://idp.example</Issuer>",
            "<Subject><NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{subject}</NameID>",
            r#"<SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
            r#"<SubjectConfirmationData InResponseTo="_req1" NotOnOrAfter="2023-11-14T22:18:20Z" Recipient="{acs}"/>"#,
            "</SubjectConfirmation></Subject>",
            r#"<Conditions NotBefore="2023-11-14T22:13:10Z" NotOnOrAfter="2023-11-14T22:18:20Z">"#,
            "<AudienceRestriction><Audience>{sp}</Audience></AudienceRestriction></Conditions>",
            r#"<AuthnStatement AuthnInstant="2023-11-14T22:13:20Z" SessionIndex="sess1">"#,
            "<AuthnContext><AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password",
            "</AuthnContextClassRef></AuthnContext></AuthnStatement></Assertion>",
        ),
        saml = XSW_SAML_NS,
        id = id,
        subject = subject,
        acs = XSW_ACS_URL,
        sp = XSW_SP_ENTITY_ID,
    )
}

fn entra_response(assertion: &str) -> String {
    format!(
        concat!(
            r#"<samlp:Response xmlns:samlp="{samlp}" ID="_r1" Version="2.0" "#,
            r#"IssueInstant="2023-11-14T22:13:20Z" Destination="{acs}" InResponseTo="_req1">"#,
            r#"<Issuer xmlns="{saml}">https://idp.example</Issuer>"#,
            r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>"#,
            "</samlp:Status>{assertion}</samlp:Response>",
        ),
        samlp = XSW_SAMLP_NS,
        saml = XSW_SAML_NS,
        acs = XSW_ACS_URL,
        assertion = assertion,
    )
}

fn sign_with_default_namespace_signature(element: &str, id: &str, key: &RsaSigningKey) -> String {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use hearth::identity::federation::saml::c14n::{canonicalize, EnvelopedSignature};
    use sha2::{Digest, Sha256};

    let exc = "http://www.w3.org/2001/10/xml-exc-c14n#";
    let canonical = canonicalize(element.as_bytes(), EnvelopedSignature::Keep).expect("c14n");
    let digest = B64.encode(Sha256::digest(&canonical));
    let signed_info = format!(
        concat!(
            r#"<SignedInfo xmlns="{ds}"><CanonicalizationMethod Algorithm="{exc}"></CanonicalizationMethod>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>"#,
            r##"<Reference URI="#{id}"><Transforms>"##,
            r#"<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></Transform>"#,
            r#"<Transform Algorithm="{exc}"></Transform></Transforms>"#,
            r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>"#,
            "<DigestValue>{digest}</DigestValue></Reference></SignedInfo>",
        ),
        ds = XSW_DSIG_NS,
        exc = exc,
        id = id,
        digest = digest,
    );
    let canonical_si =
        canonicalize(signed_info.as_bytes(), EnvelopedSignature::Keep).expect("c14n si");
    let signature_value = B64.encode(key.sign(&canonical_si).expect("sign"));
    let in_document = signed_info.replacen(&format!(r#" xmlns="{XSW_DSIG_NS}""#), "", 1);
    let signature = format!(
        concat!(
            r#"<Signature xmlns="{ds}">{si}<SignatureValue>{sv}</SignatureValue>"#,
            "<KeyInfo><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo>",
            "</Signature>",
        ),
        ds = XSW_DSIG_NS,
        si = in_document,
        sv = signature_value,
        cert = B64.encode(key.cert_der()),
    );
    xsw_insert_after(element, "</Issuer>", &signature)
}

#[test]
fn verifier_accepts_a_default_namespace_signature() {
    let idp_key = RsaSigningKey::generate("entra", 365, SystemClock.now()).expect("key");
    let signed = sign_with_default_namespace_signature(
        &entra_assertion("_e1", "mallory@corp.example"),
        "_e1",
        &idp_key,
    );
    assert!(
        signed.contains("<SignedInfo>"),
        "fixture must be unprefixed"
    );
    match verify_signed_element(
        entra_response(&signed).as_bytes(),
        "Assertion",
        &cert_der_to_pem(idp_key.cert_der()),
    ) {
        Ok(verified) => assert_eq!(verified.id, "_e1"),
        Err(error) => panic!("default-namespace signature rejected: {error:?}"),
    }
}

#[test]
fn sp_accepts_an_entra_style_default_namespace_response() {
    let idp_key = RsaSigningKey::generate("entra", 365, SystemClock.now()).expect("key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let signed = sign_with_default_namespace_signature(
        &entra_assertion("_signed1", "mallory@corp.example"),
        "_signed1",
        &idp_key,
    );
    xsw_assert_accepted_as_mallory(&idp_cfg, &entra_response(&signed), "Entra-shaped response");
}

#[test]
fn sp_rejects_a_second_default_namespace_signature() {
    let idp_key = RsaSigningKey::generate("entra", 365, SystemClock.now()).expect("key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let signed = sign_with_default_namespace_signature(
        &entra_assertion("_signed1", "mallory@corp.example"),
        "_signed1",
        &idp_key,
    );
    xsw_assert_accepted_as_mallory(&idp_cfg, &entra_response(&signed), "control");

    let forged = format!(
        r#"<Signature xmlns="{XSW_DSIG_NS}"><Subject xmlns="{XSW_SAML_NS}"><NameID>ceo@corp.example</NameID></Subject></Signature>"#
    );
    let attack = xsw_insert_before(&signed, "</Assertion>", &forged);
    xsw_assert_rejected(
        &idp_cfg,
        &entra_response(&attack),
        "second default-namespace <Signature>",
    );
}

#[test]
fn sp_rejects_a_moved_default_namespace_signature_with_content_after_key_info() {
    let idp_key = RsaSigningKey::generate("entra", 365, SystemClock.now()).expect("key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let signed = sign_with_default_namespace_signature(
        &entra_assertion("_signed1", "mallory@corp.example"),
        "_signed1",
        &idp_key,
    );
    xsw_assert_accepted_as_mallory(&idp_cfg, &entra_response(&signed), "control");
    let start = signed.find("<Signature ").expect("signature");
    let end = signed.find("</Signature>").expect("end") + "</Signature>".len();
    let signature = xsw_insert_after(
        &signed[start..end],
        "</KeyInfo>",
        &format!(r#"<Subject xmlns="{XSW_SAML_NS}"><NameID>ceo@corp.example</NameID></Subject>"#),
    );
    let without = format!("{}{}", &signed[..start], &signed[end..]);
    let attack = xsw_insert_before(&without, "</Assertion>", &signature);
    xsw_assert_rejected(
        &idp_cfg,
        &entra_response(&attack),
        "moved default-namespace signature",
    );
}

#[test]
fn sp_accepts_an_assertion_whose_prefix_is_declared_on_the_response() {
    let idp_key = RsaSigningKey::generate("keycloak", 365, SystemClock.now()).expect("key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let response = xsw_response_for_mallory(&BTreeMap::new());
    let assertion = extract_assertion(&response);
    let decl = format!(r#" xmlns:saml="{XSW_SAML_NS}""#);
    let signed =
        sign_element(with_saml_ns(&assertion).as_bytes(), "_signed1", &idp_key).expect("sign");
    let signed = String::from_utf8(signed)
        .expect("utf8")
        .replacen(&decl, "", 1);
    assert!(!signed.starts_with(&format!("<saml:Assertion{decl}")));
    xsw_assert_accepted_as_mallory(
        &idp_cfg,
        &response.replace(&assertion, &signed),
        "prefix declared on the Response",
    );
}

fn victim_copy_of(signed_assertion: &str) -> String {
    let (unsigned, _) = xsw_split_signature(signed_assertion);
    let forged = unsigned.replace("mallory@corp.example", "ceo@corp.example");
    assert_ne!(forged, unsigned, "fixture must name mallory");
    forged
}

fn assert_refused(idp_cfg: &SamlIdpConfig, xml: &str, case: &str) {
    match xsw_complete(idp_cfg, xml) {
        SamlSpOutcome::Rejected { error } => assert!(
            matches!(error, IdentityError::Saml(_)),
            "{case}: rejected for a non-SAML reason: {error:?}"
        ),
        SamlSpOutcome::Accepted { identity, .. } => panic!(
            "{case}: ACCEPTED as {} — the strict profile must refuse it",
            identity.email
        ),
    }
}

#[test]
fn strict_profile_rejects_a_doctype_at_the_acs() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let (response, _) = xsw_assertion_signed_for_mallory(&idp_key, &BTreeMap::new());
    xsw_assert_accepted_as_mallory(&idp_cfg, &response, "control");
    assert_refused(
        &idp_cfg,
        &format!("<!DOCTYPE samlp:Response []>{response}"),
        "doctype",
    );
}

#[test]
fn strict_profile_rejects_a_second_assertion_in_any_position() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let (response, signed) = xsw_assertion_signed_for_mallory(&idp_key, &BTreeMap::new());
    let forged = victim_copy_of(&signed);
    for (case, xml) in [
        (
            "sibling before",
            xsw_insert_before(&response, &signed, &forged),
        ),
        (
            "sibling after",
            xsw_insert_after(&response, &signed, &forged),
        ),
        (
            "inside Extensions",
            xsw_insert_before(
                &response,
                "<samlp:Status>",
                &format!("<samlp:Extensions>{forged}</samlp:Extensions>"),
            ),
        ),
    ] {
        assert_refused(&idp_cfg, &xml, case);
    }
}

#[test]
fn strict_profile_rejects_a_signature_outside_its_two_allowed_places() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let (response, _) = xsw_assertion_signed_for_mallory(&idp_key, &BTreeMap::new());
    xsw_assert_accepted_as_mallory(&idp_cfg, &response, "control");
    let stray = xsw_extra_signature("");
    for (case, xml) in [
        (
            "inside Subject",
            xsw_insert_after(&response, "<saml:Subject>", &stray),
        ),
        (
            "inside Status",
            xsw_insert_after(&response, "<samlp:Status>", &stray),
        ),
        (
            "inside the verified signature's KeyInfo",
            xsw_insert_after(&response, "<ds:KeyInfo>", &stray),
        ),
    ] {
        assert_refused(&idp_cfg, &xml, case);
    }
}

#[test]
fn strict_profile_accepts_a_response_and_an_assertion_each_signed_once() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let (response, _) = xsw_assertion_signed_for_mallory(&idp_key, &BTreeMap::new());
    let both = sign_element(response.as_bytes(), "_r1", &idp_key).expect("sign response");
    let both = String::from_utf8(both).expect("utf8");
    let signatures =
        both.matches("<ds:Signature ").count() + both.matches("<ds:Signature>").count();
    assert_eq!(signatures, 2, "fixture signs twice");
    xsw_assert_accepted_as_mallory(&idp_cfg, &both, "response + assertion signed");
}

fn response_signed_for_mallory(idp_key: &RsaSigningKey) -> String {
    let response = xsw_response_for_mallory(&BTreeMap::new());
    String::from_utf8(sign_element(response.as_bytes(), "_r1", idp_key).expect("sign"))
        .expect("utf8")
}

#[test]
fn strict_profile_refuses_the_eight_published_xsw_variants() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let assertion_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let response_cfg = xsw_idp_config(&idp_key, "NameID", false);

    let signed_resp = response_signed_for_mallory(&idp_key);
    xsw_assert_accepted_as_mallory(&response_cfg, &signed_resp, "response-signed control");
    let (resp_unsigned, resp_sig) = xsw_split_signature(&signed_resp);
    let forged_response = resp_unsigned
        .replace("mallory@corp.example", "ceo@corp.example")
        .replacen(r#"ID="_r1""#, r#"ID="_evil""#, 1);
    let sig_with_original = resp_sig.replacen(
        "</ds:Signature>",
        &format!("<ds:Object>{signed_resp}</ds:Object></ds:Signature>"),
        1,
    );
    let xsw1 = xsw_insert_after(&forged_response, "</saml:Issuer>", &sig_with_original);
    let xsw2 = xsw_insert_after(
        &forged_response,
        "</saml:Issuer>",
        &format!("{signed_resp}{resp_sig}"),
    );

    let (response, signed) = xsw_assertion_signed_for_mallory(&idp_key, &BTreeMap::new());
    let (_, sig) = xsw_split_signature(&signed);
    let evil = victim_copy_of(&signed).replacen(r#"ID="_signed1""#, r#"ID="_evil""#, 1);
    let evil_open_end = evil.find('>').expect("evil open tag") + 1;
    let (evil_open, evil_rest) = evil.split_at(evil_open_end);
    let xsw3 = xsw_insert_before(&response, &signed, &evil);
    let xsw4 = response.replace(&signed, &format!("{evil_open}{signed}{evil_rest}"));
    let (signed_unsigned, _) = xsw_split_signature(&signed);
    let evil_with_sig = format!("{evil_open}{sig}{evil_rest}");
    let xsw5 = response.replace(&signed, &format!("{evil_with_sig}{signed_unsigned}"));
    let sig_holding_original = sig.replacen(
        "</ds:Signature>",
        &format!("<ds:Object>{signed}</ds:Object></ds:Signature>"),
        1,
    );
    let xsw6 = response.replace(
        &signed,
        &format!("{evil_open}{sig_holding_original}{evil_rest}"),
    );
    let xsw7 = xsw_insert_before(
        &response.replace(&signed, &evil),
        "<samlp:Status>",
        &format!("<samlp:Extensions>{signed}</samlp:Extensions>"),
    );
    let sig_holding_unsigned = sig.replacen(
        "</ds:Signature>",
        &format!("<ds:Object>{signed_unsigned}</ds:Object></ds:Signature>"),
        1,
    );
    let xsw8 = response.replace(
        &signed,
        &format!("{evil_open}{sig_holding_unsigned}{evil_rest}"),
    );

    for (case, cfg, xml) in [
        ("XSW1", &response_cfg, &xsw1),
        ("XSW2", &response_cfg, &xsw2),
        ("XSW3", &assertion_cfg, &xsw3),
        ("XSW4", &assertion_cfg, &xsw4),
        ("XSW5", &assertion_cfg, &xsw5),
        ("XSW6", &assertion_cfg, &xsw6),
        ("XSW7", &assertion_cfg, &xsw7),
        ("XSW8", &assertion_cfg, &xsw8),
    ] {
        assert!(
            xml.contains("ceo@corp.example"),
            "{case}: fixture plants the victim"
        );
        assert_refused(cfg, xml, case);
    }
}

fn response_with_signed_rewritten_assertion(
    idp_key: &RsaSigningKey,
    rewrite: impl Fn(&str) -> String,
) -> String {
    let response = xsw_response_for_mallory(&BTreeMap::new());
    let assertion = extract_assertion(&response);
    let rewritten = rewrite(&with_saml_ns(&assertion));
    let signed = sign_element(rewritten.as_bytes(), "_signed1", idp_key).expect("sign assertion");
    let signed = String::from_utf8(signed).expect("utf8");
    response.replace(&assertion, &signed)
}

fn assert_rejected_with(
    idp_cfg: &SamlIdpConfig,
    xml: &str,
    case: &str,
    want: fn(&IdentityError) -> bool,
) {
    match xsw_complete(idp_cfg, xml) {
        SamlSpOutcome::Rejected { error } => {
            assert!(
                want(&error),
                "{case}: rejected for the wrong reason: {error:?}"
            );
        }
        SamlSpOutcome::Accepted { identity, .. } => panic!(
            "{case}: accepted as external_sub={:?} email={:?}",
            identity.external_sub, identity.email
        ),
    }
}

#[test]
fn sp_rejects_assertion_issued_by_another_entity() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);

    let control = response_with_signed_rewritten_assertion(&idp_key, str::to_string);
    xsw_assert_accepted_as_mallory(&idp_cfg, &control, "unchanged assertion");

    let xml = response_with_signed_rewritten_assertion(&idp_key, |a| {
        let idp_issuer = "<saml:Issuer>https://idp.example</saml:Issuer>";
        assert!(a.contains(idp_issuer), "assertion names the IdP");
        a.replacen(
            idp_issuer,
            "<saml:Issuer>https://other-idp.example</saml:Issuer>",
            1,
        )
    });
    assert!(
        xml.contains("<saml:Issuer>https://idp.example</saml:Issuer><samlp:Status>"),
        "the Response-level Issuer still names the registered IdP"
    );
    assert_rejected_with(&idp_cfg, &xml, "assertion issuer mismatch", |e| {
        matches!(e, IdentityError::Saml(SamlError::IssuerMismatch))
    });
}

#[test]
fn sp_rejects_encrypted_subject() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);

    let xml = response_with_signed_rewritten_assertion(&idp_key, |a| {
        let start = a.find("<saml:NameID").expect("NameID start");
        let end = a.find("</saml:NameID>").expect("NameID end") + "</saml:NameID>".len();
        format!(
            "{}<saml:EncryptedID><xenc:EncryptedData \
             xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"/></saml:EncryptedID>{}",
            &a[..start],
            &a[end..]
        )
    });
    assert!(!xml.contains("<saml:NameID"), "fixture carries no NameID");
    assert_rejected_with(&idp_cfg, &xml, "encrypted subject", |e| {
        matches!(e, IdentityError::Saml(SamlError::Parse { .. }))
    });
}

const ENCRYPTED_ASSERTION: &str = "<saml:EncryptedAssertion><xenc:EncryptedData \
     xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"/></saml:EncryptedAssertion>";

#[test]
fn sp_rejects_encrypted_assertion_only() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", false);
    let response = xsw_response_for_mallory(&BTreeMap::new());
    let assertion = extract_assertion(&response);
    let unsigned = response.replace(&assertion, ENCRYPTED_ASSERTION);
    let xml = String::from_utf8(sign_element(unsigned.as_bytes(), "_r1", &idp_key).expect("sign"))
        .expect("utf8");
    for xml in [&unsigned, &xml] {
        assert_rejected_with(&idp_cfg, xml, "encrypted assertion only", |e| {
            e.to_string().contains("encrypted")
        });
    }
}

fn answer_without_assertion(status: &str) -> String {
    let response = xsw_response_for_mallory(&BTreeMap::new());
    let bare = response.replace(&extract_assertion(&response), "");
    let start = bare.find("<samlp:Status>").expect("status");
    let end = bare.find("</samlp:Response>").expect("end");
    let (before, after) = (&bare[..start], &bare[end..]);
    format!("{before}<samlp:Status>{status}</samlp:Status>{after}")
}

#[test]
fn a_refusal_of_the_provider_is_reported_with_its_status() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let code = |value: &str| format!(r#"<samlp:StatusCode Value="{value}"/>"#);
    let requester = r#"<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Requester">"#;
    let policy = code("urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy");
    let long = format!("urn:oasis:names:tc:SAML:2.0:status:{}", "a".repeat(41));
    let cases = [
        (
            code("urn:oasis:names:tc:SAML:2.0:status:Responder"),
            "Responder",
        ),
        (
            format!("{requester}{policy}</samlp:StatusCode>"),
            "Requester, InvalidNameIDPolicy",
        ),
        (
            code("urn:oasis:names:tc:SAML:2.0:status:a&#10;b"),
            "unknown status",
        ),
        (code("urn:other:Requester"), "unknown status"),
        (code(&long), "unknown status"),
    ];
    for (status, reported) in cases {
        let xml = answer_without_assertion(&status);
        let SamlSpOutcome::Rejected { error } = xsw_complete(&idp_cfg, &xml) else {
            panic!("accepted: {xml}");
        };
        let IdentityError::Saml(error) = error else {
            panic!("{error:?}");
        };
        assert_eq!(error.category(), "provider_refused", "{error:?}");
        let expected = format!("the identity provider refused the sign-in: {reported}");
        assert_eq!(error.to_string(), expected);
    }

    let success = code("urn:oasis:names:tc:SAML:2.0:status:Success");
    let xml = answer_without_assertion(&success);
    assert_rejected_with(&idp_cfg, &xml, "success without an assertion", |e| {
        e.to_string().contains("no assertion")
    });
}

#[test]
fn sp_rejects_encrypted_assertion_beside_a_signed_assertion() {
    let idp_key = RsaSigningKey::generate("test-idp", 365, SystemClock.now()).expect("idp key");
    let idp_cfg = xsw_idp_config(&idp_key, "NameID", true);
    let control = response_with_signed_rewritten_assertion(&idp_key, str::to_string);
    xsw_assert_accepted_as_mallory(&idp_cfg, &control, "unchanged assertion");

    let xml = control.replacen(
        "</samlp:Response>",
        &format!("{ENCRYPTED_ASSERTION}</samlp:Response>"),
        1,
    );
    assert_rejected_with(&idp_cfg, &xml, "encrypted assertion beside", |e| {
        matches!(e, IdentityError::Saml(SamlError::Parse { .. }))
    });
}
