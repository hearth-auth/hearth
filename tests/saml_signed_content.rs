use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hearth::core::{IdpId, Timestamp};
use hearth::identity::federation::saml::c14n::{canonicalize, EnvelopedSignature};
use hearth::identity::federation::saml::{SamlError, SamlIdpConfig, SamlSpOutcome, SamlSpService};
use hearth::identity::IdentityError;
use sha2::{Digest, Sha256};

const SP: &str = "https://hearth.example/ui/realms/acme";
const ACS: &str = "https://hearth.example/ui/realms/acme/federation/saml/acs";
const OKTA: &str = include_str!("fixtures/saml/okta-form.xml");
const KEYCLOAK: &str = include_str!("fixtures/saml/keycloak-form.xml");
const CERT: &str = include_str!("fixtures/saml/idp-cert.pem");
const XS_NS: &str = "http://www.w3.org/2001/XMLSchema";
const SAML_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";

struct Form {
    name: &'static str,
    xml: &'static str,
    saml: &'static str,
    ds: &'static str,
}

const FORMS: [Form; 2] = [
    Form {
        name: "okta",
        xml: OKTA,
        saml: "saml2",
        ds: "ds",
    },
    Form {
        name: "keycloak",
        xml: KEYCLOAK,
        saml: "saml",
        ds: "dsig",
    },
];

fn complete_with(xml: &str, email_source: &str) -> SamlSpOutcome {
    complete_for(xml, email_source, true)
}

fn complete_for(xml: &str, email_source: &str, want_assertions_signed: bool) -> SamlSpOutcome {
    let config = SamlIdpConfig {
        idp_id: IdpId::generate(),
        name: "idp".into(),
        entity_id: "https://idp.example".into(),
        sso_url: "https://idp.example/sso".into(),
        slo_url: None,
        idp_certificates_pem: vec![CERT.to_string()],
        sign_authn_requests: false,
        want_assertions_signed,
        trust_asserted_email: false,
        attribute_map: BTreeMap::from([("email".to_string(), email_source.to_string())]),
    };
    let now = Timestamp::from_micros(1_700_000_000 * 1_000_000);
    SamlSpService::complete(&config, SP, ACS, Some("_req1"), now, xml.as_bytes())
}

fn refusal(xml: &str, case: &str) -> SamlError {
    match complete_with(xml, "email") {
        SamlSpOutcome::Rejected {
            error: IdentityError::Saml(error),
        } => error,
        SamlSpOutcome::Rejected { error } => panic!("{case}: not a SAML refusal: {error:?}"),
        SamlSpOutcome::Accepted { identity, .. } => {
            panic!("{case}: accepted as {}", identity.external_sub)
        }
    }
}

fn replace_once(xml: &str, from: &str, to: &str) -> String {
    assert_eq!(xml.matches(from).count(), 1, "{from:?} must occur once");
    xml.replacen(from, to, 1)
}

fn slice<'a>(xml: &'a str, open: &str, close: &str) -> &'a str {
    let start = xml.find(open).expect("open tag");
    let end = xml.find(close).expect("close tag") + close.len();
    &xml[start..end]
}

impl Form {
    fn altered(&self) -> (String, [String; 2]) {
        let (saml, ds) = (self.saml, self.ds);
        let altered = self.xml.replace("mallory@corp.example", "ceo@corp.example");
        let assertion = slice(
            &altered,
            &format!("<{saml}:Assertion"),
            &format!("</{saml}:Assertion>"),
        );
        let signature = slice(
            assertion,
            &format!("<{ds}:Signature "),
            &format!("</{ds}:Signature>"),
        );
        let unsigned = assertion.replace(signature, "");
        let mut standalone = unsigned.clone();
        if !unsigned.contains(&format!("xmlns:{saml}=")) {
            standalone = unsigned.replacen(
                &format!("<{saml}:Assertion"),
                &format!(r#"<{saml}:Assertion xmlns:{saml}="{SAML_NS}""#),
                1,
            );
        }
        let canonical =
            canonicalize(standalone.as_bytes(), EnvelopedSignature::Keep).expect("canonicalize");
        let canonical = String::from_utf8(canonical).expect("utf8");
        let listed = canonical.replacen(" ID=", &format!(r#" xmlns:xs="{XS_NS}" ID="#), 1);
        let digests = [canonical, listed].map(|form| B64.encode(Sha256::digest(form)));
        (altered, digests)
    }
}

#[test]
fn independently_signed_responses_are_accepted() {
    for form in &FORMS {
        match complete_with(form.xml, "email") {
            SamlSpOutcome::Accepted {
                identity,
                assertion,
                ..
            } => {
                assert_eq!(identity.email, "mallory@corp.example", "{}", form.name);
                assert_eq!(assertion.id, "_assertion", "{}", form.name);
            }
            SamlSpOutcome::Rejected { error } => panic!("{}: refused: {error:?}", form.name),
        }
    }
}

#[test]
fn a_repeated_attribute_collects_its_values() {
    match complete_with(KEYCLOAK, "email") {
        SamlSpOutcome::Accepted { assertion, .. } => {
            assert_eq!(assertion.attributes["Role"], ["editor", "viewer"]);
        }
        SamlSpOutcome::Rejected { error } => panic!("refused: {error:?}"),
    }
}

#[test]
fn a_repeated_attribute_is_never_the_users_identity() {
    match complete_with(KEYCLOAK, "Role") {
        SamlSpOutcome::Rejected {
            error: IdentityError::Saml(SamlError::Parse { reason }),
        } => assert!(reason.contains("more than once"), "{reason}"),
        SamlSpOutcome::Rejected { error } => panic!("wrong refusal: {error:?}"),
        SamlSpOutcome::Accepted { identity, .. } => panic!("accepted as {}", identity.email),
    }
}

#[test]
fn altered_content_is_refused_whatever_sits_beside_the_signed_digest() {
    for (form, which) in FORMS.iter().flat_map(|form| [(form, 0), (form, 1)]) {
        let ds = form.ds;
        let (altered, digests) = form.altered();
        let digest = &digests[which];
        let open = format!("<{ds}:DigestValue>");
        let extra = format!("{open}{digest}</{ds}:DigestValue>");
        let plain = format!("<DigestValue>{digest}</DigestValue>");
        let usual = format!("<ds:DigestValue>{digest}</ds:DigestValue>");
        let own = slice(form.xml, &open, &format!("</{ds}:DigestValue>")).to_string();
        let reference = slice(
            form.xml,
            &format!("<{ds}:Reference "),
            &format!("</{ds}:Reference>"),
        )
        .to_string();
        let forged_reference = reference.replace(&own, &extra);
        let cases = [
            ("nothing", own.clone()),
            ("comment", format!("<!--{extra}-->{own}")),
            ("comment, no prefix", format!("<!--{plain}-->{own}")),
            ("comment, ds prefix", format!("<!--{usual}-->{own}")),
            ("instruction", format!("<?x {extra}?>{own}")),
            ("instruction, ds prefix", format!("<?x {usual}?>{own}")),
            ("second element", format!("{extra}{own}")),
            ("second element after", format!("{own}{extra}")),
            ("replaced", extra.clone()),
            (
                "comment inside the value",
                own.replace(&open, &format!("{open}<!--{digest}-->")),
            ),
            (
                "attribute",
                own.replace(&open, &format!("<{ds}:DigestValue a=\"{digest}\">")),
            ),
        ];
        for (case, digest_part) in cases {
            let case = format!("{}: {case}", form.name);
            let error = refusal(&replace_once(&altered, &own, &digest_part), &case);
            assert!(
                matches!(error, SamlError::Signature | SamlError::Parse { .. }),
                "{case}: {error:?}"
            );
        }
        for (case, references) in [
            ("reference before", format!("{forged_reference}{reference}")),
            ("reference after", format!("{reference}{forged_reference}")),
            (
                "reference in comment",
                format!("<!--{forged_reference}-->{reference}"),
            ),
            (
                "reference in instruction",
                format!("<?x {forged_reference}?>{reference}"),
            ),
        ] {
            let case = format!("{}: {case}", form.name);
            let error = refusal(&replace_once(&altered, &reference, &references), &case);
            assert!(
                matches!(error, SamlError::Signature | SamlError::Parse { .. }),
                "{case}: {error:?}"
            );
        }
    }
}

#[test]
fn signed_info_with_a_comment_or_an_instruction_is_refused() {
    for form in &FORMS {
        let anchor = format!("<{}:SignatureMethod", form.ds);
        for extra in ["<!-- note -->", "<?note x?>"] {
            let case = format!("{}: {extra}", form.name);
            let xml = replace_once(form.xml, &anchor, &format!("{extra}{anchor}"));
            let error = refusal(&xml, &case);
            assert!(
                matches!(error, SamlError::Parse { .. }),
                "{case}: {error:?}"
            );
        }
    }
}

#[test]
fn a_comment_does_not_shorten_the_subject() {
    let xml = KEYCLOAK.replace("mallory@corp.example", "mallory@<!-- x -->corp.example");
    match complete_with(&xml, "NameID") {
        SamlSpOutcome::Accepted { identity, .. } => {
            assert_eq!(identity.external_sub, "mallory@corp.example");
        }
        SamlSpOutcome::Rejected { error } => panic!("refused: {error:?}"),
    }
}

#[test]
fn an_instruction_in_signed_content_is_refused() {
    for instruction in ["<?x?>", "<?xml version=\"1.0\"?>"] {
        let subject = format!("mallory@{instruction}corp.example");
        let xml = KEYCLOAK.replace("mallory@corp.example", &subject);
        let error = refusal(&xml, instruction);
        assert!(
            matches!(error, SamlError::Parse { .. }),
            "{instruction}: {error:?}"
        );
    }
}

#[test]
fn the_reason_of_a_refusal_does_not_depend_on_want_assertions_signed() {
    let sha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    let sha1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    let weak = replace_once(KEYCLOAK, sha256, sha1);
    let method = "<dsig:SignatureMethod";
    let commented = replace_once(KEYCLOAK, method, &format!("<!-- note -->{method}"));
    for (xml, category) in [(weak, "algorithm"), (commented, "parse")] {
        for want_assertions_signed in [true, false] {
            match complete_for(&xml, "email", want_assertions_signed) {
                SamlSpOutcome::Rejected {
                    error: IdentityError::Saml(error),
                } => assert_eq!(error.category(), category, "{want_assertions_signed}"),
                SamlSpOutcome::Rejected { error } => panic!("not a SAML refusal: {error:?}"),
                SamlSpOutcome::Accepted { .. } => panic!("{category}: accepted"),
            }
        }
    }
}

#[test]
fn namespace_declarations_are_capped() {
    let mut many = String::new();
    for i in 0..200 {
        let _ = write!(many, r#" xmlns:n{i}="u""#);
    }
    let long = format!(r#" xmlns:n="{}""#, "u".repeat(10_000));
    for (case, declarations) in [("many", many), ("long", long)] {
        let xml = KEYCLOAK.replacen(
            "<samlp:Response",
            &format!("<samlp:Response{declarations}"),
            1,
        );
        match refusal(&xml, case) {
            SamlError::Parse { reason } => assert!(reason.contains("namespace"), "{reason}"),
            other => panic!("{case}: {other:?}"),
        }
    }
}
