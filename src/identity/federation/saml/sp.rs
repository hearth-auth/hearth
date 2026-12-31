use super::response::{
    extract_and_validate_assertion, parse_response, with_signed_assertion, Assertion,
    ValidateParams,
};
use super::signature::verify_signed_element_with_any;
use super::types::{AttributeMap, SamlIdpConfig};
use super::xml::{check_signature_placement, count_elements, ns};
use crate::core::Timestamp;
use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;
use crate::identity::federation::types::ExternalIdentity;

pub enum SamlSpOutcome {
    Accepted {
        identity: ExternalIdentity,
        session_index: Option<String>,
        assertion: Box<Assertion>,
    },
    Rejected {
        error: IdentityError,
    },
}

pub struct SamlSpService;

impl SamlSpService {
    pub fn complete(
        idp: &SamlIdpConfig,
        sp_entity_id: &str,
        acs_url: &str,
        expected_in_response_to: Option<&str>,
        now: Timestamp,
        xml: &[u8],
    ) -> SamlSpOutcome {
        match Self::complete_inner(
            idp,
            sp_entity_id,
            acs_url,
            expected_in_response_to,
            now,
            xml,
        ) {
            Ok((identity, session_index, assertion)) => SamlSpOutcome::Accepted {
                identity,
                session_index,
                assertion: Box::new(assertion),
            },
            Err(error) => SamlSpOutcome::Rejected { error },
        }
    }

    fn complete_inner(
        idp: &SamlIdpConfig,
        sp_entity_id: &str,
        acs_url: &str,
        expected_in_response_to: Option<&str>,
        now: Timestamp,
        xml: &[u8],
    ) -> Result<(ExternalIdentity, Option<String>, Assertion), IdentityError> {
        let certs = idp.idp_certificates_pem.as_slice();
        if certs.is_empty() {
            return Err(IdentityError::Saml(SamlError::Signature));
        }

        let assertions = count_elements(xml, ns::SAML, "Assertion")?;
        if assertions == 0 {
            parse_response(xml)?.assertions_of_success()?;
        }
        if assertions != 1 {
            return Err(IdentityError::Saml(SamlError::Signature));
        }

        check_signature_placement(xml)?;

        let resp = match verify_signed_element_with_any(xml, "Assertion", certs) {
            Ok(signed) => with_signed_assertion(parse_response(xml)?, &signed.canonical)?,
            Err(error) if idp.want_assertions_signed => return Err(error),
            Err(assertion_error) => {
                let signed =
                    verify_signed_element_with_any(xml, "Response", certs).map_err(|error| {
                        match error {
                            IdentityError::Saml(SamlError::Signature) => assertion_error,
                            other => other,
                        }
                    })?;
                parse_response(&signed.canonical)?
            }
        };
        let assertion = extract_and_validate_assertion(
            &resp,
            &ValidateParams {
                sp_entity_id,
                acs_url,
                idp_entity_id: &idp.entity_id,
                expected_in_response_to,
                now,
                clock_skew_secs: 60,
            },
        )?;

        let mut identity = assertion_to_external_identity(
            idp.idp_id.clone(),
            &assertion,
            &idp.attribute_map,
            idp.trust_asserted_email,
        )?;
        identity.authenticated_at = identity.authenticated_at.map(|at| at.min(now));
        let session_index = assertion.session_index.clone();
        Ok((identity, session_index, assertion))
    }
}

const TRANSIENT_NAME_ID: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

fn assertion_to_external_identity(
    idp_id: crate::core::IdpId,
    a: &Assertion,
    map: &AttributeMap,
    trust_asserted_email: bool,
) -> Result<ExternalIdentity, IdentityError> {
    if let Some(name) = map
        .values()
        .find(|name| a.repeated_attributes.contains(*name))
    {
        return Err(IdentityError::Saml(SamlError::Parse {
            reason: format!("attribute {name} is mapped to a user field and occurs more than once"),
        }));
    }
    let nameid = a
        .subject_name_id
        .as_deref()
        .filter(|n| !n.trim().is_empty())
        .ok_or(IdentityError::FederationInvalidState)?
        .to_string();

    let email = resolve(map, "email", a, &nameid).unwrap_or_else(|| nameid.clone());
    let first_name = resolve(map, "first_name", a, &nameid).unwrap_or_default();
    let last_name = resolve(map, "last_name", a, &nameid).unwrap_or_default();
    let display_name = resolve(map, "display_name", a, &nameid)
        .unwrap_or_else(|| format!("{first_name} {last_name}").trim().to_string());
    let mapped_sub = resolve(map, "external_sub", a, &nameid);
    if let (None, Some(attribute)) = (&mapped_sub, map.get("external_sub")) {
        return Err(IdentityError::Saml(SamlError::UserIdMissing {
            attribute: attribute.clone(),
        }));
    }
    let changes = a.subject_name_id_format.as_deref() == Some(TRANSIENT_NAME_ID);
    let from_name = mapped_sub.is_none() || map.get("external_sub").is_some_and(|s| s == "NameID");
    if changes && from_name {
        return Err(IdentityError::Saml(SamlError::Parse {
            reason: "the NameID is transient, so it changes at each sign-in: map external_sub to \
                     an attribute that stays the same"
                .to_string(),
        }));
    }
    let external_sub = mapped_sub.unwrap_or_else(|| nameid.clone());
    if external_sub.trim().is_empty() {
        return Err(IdentityError::FederationInvalidState);
    }

    Ok(ExternalIdentity {
        idp_id,
        issuer: a.issuer.clone(),
        session_until: a.session_until,
        authenticated_at: a.authenticated_at,
        external_sub,
        email,
        email_verified: trust_asserted_email,
        display_name,
        first_name,
        last_name,
        picture_url: None,
    })
}

fn resolve(map: &AttributeMap, field: &str, a: &Assertion, nameid: &str) -> Option<String> {
    let src = map.get(field)?;
    if src == "NameID" {
        return Some(nameid.to_string());
    }
    a.attributes.get(src).and_then(|vs| vs.first()).cloned()
}

const _SAML_NS: &str = ns::SAML;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Clock, SystemClock};

    #[test]
    fn attribute_map_name_id_fallback() {
        use crate::core::IdpId;
        use std::collections::BTreeMap;
        let mut m = BTreeMap::new();
        m.insert("email".to_string(), "NameID".to_string());

        let a = Assertion {
            id: "a1".into(),
            issuer: "idp".into(),
            subject_name_id: Some("alice@example.com".into()),
            subject_name_id_format: None,
            not_before: None,
            not_on_or_after: None,
            audience_restrictions: Vec::new(),
            attributes: BTreeMap::new(),
            repeated_attributes: std::collections::BTreeSet::new(),
            in_response_to: None,
            session_index: None,
            session_until: None,
            authenticated_at: None,
            destination: None,
            bearer_confirmations: Vec::new(),
        };
        let ext = assertion_to_external_identity(IdpId::generate(), &a, &m, false).expect("map");
        assert_eq!(ext.email, "alice@example.com");
    }

    #[test]
    fn a_name_without_a_mapped_display_name_is_put_together() {
        use std::collections::BTreeMap;
        let attributes = [("fn", "Zoë"), ("ln", "Ñúñez"), ("dn", "Z. Ñúñez")];
        let a = Assertion {
            id: "a1".into(),
            issuer: "idp".into(),
            subject_name_id: Some("zoe".into()),
            subject_name_id_format: None,
            not_before: None,
            not_on_or_after: None,
            audience_restrictions: Vec::new(),
            attributes: attributes
                .map(|(name, value)| (name.to_string(), vec![value.to_string()]))
                .into(),
            repeated_attributes: std::collections::BTreeSet::new(),
            in_response_to: None,
            session_index: None,
            session_until: None,
            authenticated_at: None,
            destination: None,
            bearer_confirmations: Vec::new(),
        };
        let name = |fields: &[(&str, &str)]| {
            let map: BTreeMap<_, _> = fields
                .iter()
                .map(|(field, source)| ((*field).to_string(), (*source).to_string()))
                .collect();
            let idp = crate::core::IdpId::generate();
            assertion_to_external_identity(idp, &a, &map, false)
                .expect("map")
                .display_name
        };
        let (first, last) = (("first_name", "fn"), ("last_name", "ln"));
        assert_eq!(name(&[first, last]), "Zoë Ñúñez");
        assert_eq!(name(&[last]), "Ñúñez");
        assert_eq!(name(&[first, last, ("display_name", "dn")]), "Z. Ñúñez");
        assert_eq!(name(&[]), "");
    }

    #[test]
    fn assertion_without_subject_name_id_rejected() {
        use crate::core::IdpId;
        use std::collections::BTreeMap;

        let assertion = |name_id: Option<&str>| Assertion {
            id: "a1".into(),
            issuer: "idp".into(),
            subject_name_id: name_id.map(str::to_string),
            subject_name_id_format: None,
            not_before: None,
            not_on_or_after: None,
            audience_restrictions: Vec::new(),
            attributes: BTreeMap::new(),
            repeated_attributes: std::collections::BTreeSet::new(),
            in_response_to: None,
            session_index: None,
            session_until: None,
            authenticated_at: None,
            destination: None,
            bearer_confirmations: Vec::new(),
        };

        let mut mapped = BTreeMap::new();
        mapped.insert("external_sub".to_string(), "uid".to_string());

        for (case, name_id, map) in [
            ("missing NameID", None, BTreeMap::new()),
            ("empty NameID", Some(""), BTreeMap::new()),
            ("blank NameID", Some("  "), BTreeMap::new()),
            ("missing NameID, unmapped external_sub", None, mapped),
        ] {
            let res =
                assertion_to_external_identity(IdpId::generate(), &assertion(name_id), &map, false);
            assert!(
                matches!(res, Err(IdentityError::FederationInvalidState)),
                "{case}: {res:?}"
            );
        }
    }

    #[test]
    fn a_changing_name_is_refused_unless_a_stable_attribute_is_mapped() {
        use std::collections::BTreeMap;
        let mut assertion = Assertion {
            id: "a1".into(),
            issuer: "idp".into(),
            subject_name_id: Some("_random".into()),
            subject_name_id_format: Some(
                "urn:oasis:names:tc:SAML:2.0:nameid-format:transient".into(),
            ),
            not_before: None,
            not_on_or_after: None,
            audience_restrictions: Vec::new(),
            attributes: BTreeMap::new(),
            repeated_attributes: std::collections::BTreeSet::new(),
            in_response_to: None,
            session_index: None,
            session_until: None,
            authenticated_at: None,
            destination: None,
            bearer_confirmations: Vec::new(),
        };
        let subject = |a: &Assertion, map: &AttributeMap| {
            let idp = crate::core::IdpId::generate();
            assertion_to_external_identity(idp, a, map, false).map(|i| i.external_sub)
        };
        let mapped = BTreeMap::from([("external_sub".to_string(), "uid".to_string())]);
        let to_name_id = BTreeMap::from([("external_sub".to_string(), "NameID".to_string())]);

        for (case, map) in [
            ("nothing mapped", &BTreeMap::new()),
            ("mapped to the name itself", &to_name_id),
        ] {
            let got = subject(&assertion, map);
            assert!(
                matches!(&got, Err(IdentityError::Saml(SamlError::Parse { reason })) if reason.contains("external_sub")),
                "{case}: {got:?}"
            );
        }
        assertion.subject_name_id_format = None;
        for (case, values) in [("absent", None), ("without a value", Some(Vec::new()))] {
            assertion.attributes = values
                .map(|values| ("uid".to_string(), values))
                .into_iter()
                .collect();
            let got = subject(&assertion, &mapped);
            assert!(
                matches!(&got, Err(IdentityError::Saml(SamlError::UserIdMissing { attribute })) if attribute == "uid"),
                "{case}: {got:?}"
            );
        }
        assertion
            .attributes
            .insert("uid".to_string(), vec!["u-7".to_string()]);
        assert_eq!(subject(&assertion, &mapped).expect("stable"), "u-7");
    }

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

    fn response_signed_but_assertion_unsigned() -> (Vec<u8>, String) {
        use super::super::response::{build_response_xml, ResponseBuilder};
        use super::super::signature::sign_element;
        use crate::core::Timestamp;
        use crate::identity::tokens::RsaSigningKey;
        use std::collections::BTreeMap;

        let key = RsaSigningKey::generate("hearth-test", 365, SystemClock.now()).expect("key");
        let cert_pem = cert_der_to_pem(key.cert_der());

        let attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let unsigned = build_response_xml(&ResponseBuilder {
            response_id: "_r1",
            in_response_to: None,
            issue_instant: Timestamp::from_micros(1_700_000_000 * 1_000_000),
            destination: "https://sp.example/acs",
            issuer: "https://idp.example",
            audience: "https://sp.example",
            assertion_id: "_a1",
            subject_name_id: "alice@example.com",
            subject_name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            session_index: "sess1",
            not_before: Timestamp::from_micros(1_699_999_990 * 1_000_000),
            not_on_or_after: Timestamp::from_micros(1_700_000_300 * 1_000_000),
            attributes: &attrs,
        });

        let signed = sign_element(unsigned.as_bytes(), "_r1", &key).expect("sign response");
        (signed, cert_pem)
    }

    fn idp_config(cert_pem: String, want_assertions_signed: bool) -> SamlIdpConfig {
        use crate::core::IdpId;
        use std::collections::BTreeMap;
        SamlIdpConfig {
            idp_id: IdpId::generate(),
            name: "corp".to_string(),
            entity_id: "https://idp.example".to_string(),
            sso_url: "https://idp.example/sso".to_string(),
            slo_url: None,
            idp_certificates_pem: vec![cert_pem],
            sign_authn_requests: false,
            want_assertions_signed,
            trust_asserted_email: false,
            attribute_map: BTreeMap::new(),
        }
    }

    #[test]
    fn want_assertions_signed_rejects_response_only_signature() {
        let (xml, cert_pem) = response_signed_but_assertion_unsigned();
        let idp = idp_config(cert_pem, true);
        let now = Timestamp::from_micros(1_700_000_100 * 1_000_000);

        let outcome = SamlSpService::complete(
            &idp,
            "https://sp.example",
            "https://sp.example/acs",
            None,
            now,
            &xml,
        );
        match outcome {
            SamlSpOutcome::Rejected { error } => assert!(
                matches!(error, IdentityError::Saml(SamlError::Signature)),
                "expected Signature rejection, got {error:?}"
            ),
            SamlSpOutcome::Accepted { .. } => {
                panic!("unsigned assertion accepted despite want_assertions_signed=true")
            }
        }
    }

    #[test]
    fn response_level_signature_accepted_when_assertions_not_required() {
        let (xml, cert_pem) = response_signed_but_assertion_unsigned();
        let idp = idp_config(cert_pem, false);
        let now = Timestamp::from_micros(1_700_000_100 * 1_000_000);

        let outcome = SamlSpService::complete(
            &idp,
            "https://sp.example",
            "https://sp.example/acs",
            None,
            now,
            &xml,
        );
        match outcome {
            SamlSpOutcome::Accepted { identity, .. } => {
                assert_eq!(identity.external_sub, "alice@example.com");
            }
            SamlSpOutcome::Rejected { error } => {
                panic!("response-level signature must be accepted when assertion signing is not required, got {error:?}")
            }
        }
    }
}
