use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::authn_request::{format_xsd_datetime, parse_xsd_datetime};
use super::xml::{
    escape_attr, escape_text, ns, parse_err, walk_outside_signatures, ElementRef, XmlStep,
};
use crate::core::Timestamp;
use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;

const CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

#[derive(Debug, Clone, Default)]
pub struct BearerConfirmation {
    pub recipient: Option<String>,
    pub not_on_or_after: Option<Timestamp>,
    pub in_response_to: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Assertion {
    pub id: String,
    pub issuer: String,
    pub subject_name_id: Option<String>,
    pub subject_name_id_format: Option<String>,
    pub not_before: Option<Timestamp>,
    pub not_on_or_after: Option<Timestamp>,
    pub audience_restrictions: Vec<Vec<String>>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub repeated_attributes: BTreeSet<String>,
    pub in_response_to: Option<String>,
    pub session_index: Option<String>,
    pub session_until: Option<Timestamp>,
    pub authenticated_at: Option<Timestamp>,
    pub destination: Option<String>,
    pub bearer_confirmations: Vec<BearerConfirmation>,
}

#[derive(Debug, Clone)]
pub struct SamlResponse {
    pub id: String,
    pub in_response_to: Option<String>,
    pub issue_instant: String,
    pub destination: Option<String>,
    pub issuer: String,
    pub status_code: String,
    pub status_detail: Option<String>,
    pub assertions: Vec<Assertion>,
}

pub struct ResponseBuilder<'a> {
    pub response_id: &'a str,
    pub in_response_to: Option<&'a str>,
    pub issue_instant: Timestamp,
    pub destination: &'a str,
    pub issuer: &'a str,
    pub audience: &'a str,
    pub assertion_id: &'a str,
    pub subject_name_id: &'a str,
    pub subject_name_id_format: &'a str,
    pub session_index: &'a str,
    pub not_before: Timestamp,
    pub not_on_or_after: Timestamp,
    pub attributes: &'a BTreeMap<String, Vec<String>>,
}

#[must_use]
pub fn build_response_xml(b: &ResponseBuilder<'_>) -> String {
    let mut attrs_xml = String::new();
    for (name, values) in b.attributes {
        let _ = write!(
            attrs_xml,
            r#"<saml:Attribute Name="{n}">"#,
            n = escape_attr(name)
        );
        for v in values {
            let _ = write!(
                attrs_xml,
                r"<saml:AttributeValue>{v}</saml:AttributeValue>",
                v = escape_text(v)
            );
        }
        attrs_xml.push_str("</saml:Attribute>");
    }
    let attrs_block = if attrs_xml.is_empty() {
        String::new()
    } else {
        format!("<saml:AttributeStatement>{attrs_xml}</saml:AttributeStatement>")
    };

    let in_response = b
        .in_response_to
        .map(|v| format!(r#" InResponseTo="{}""#, escape_attr(v)))
        .unwrap_or_default();
    let subj_in_response = b
        .in_response_to
        .map(|v| format!(r#" InResponseTo="{}""#, escape_attr(v)))
        .unwrap_or_default();

    let ts_resp = format_xsd_datetime(b.issue_instant);
    let ts_nb = format_xsd_datetime(b.not_before);
    let ts_noa = format_xsd_datetime(b.not_on_or_after);

    format!(
        r#"<samlp:Response xmlns:samlp="{samlp}" xmlns:saml="{saml}" ID="{rid}" Version="2.0" IssueInstant="{ts}" Destination="{dest}"{inrt}><saml:Issuer>{iss}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status><saml:Assertion ID="{aid}" Version="2.0" IssueInstant="{ts}"><saml:Issuer>{iss}</saml:Issuer><saml:Subject><saml:NameID Format="{nidf}">{nid}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="{dest}"{subj_in}></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{nb}" NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{ts}" SessionIndex="{sidx}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>{attrs}</saml:Assertion></samlp:Response>"#,
        samlp = ns::SAMLP,
        saml = ns::SAML,
        rid = escape_attr(b.response_id),
        ts = escape_attr(&ts_resp),
        dest = escape_attr(b.destination),
        inrt = in_response,
        iss = escape_text(b.issuer),
        aid = escape_attr(b.assertion_id),
        nidf = escape_attr(b.subject_name_id_format),
        nid = escape_text(b.subject_name_id),
        noa = escape_attr(&ts_noa),
        nb = escape_attr(&ts_nb),
        subj_in = subj_in_response,
        aud = escape_text(b.audience),
        sidx = escape_attr(b.session_index),
        attrs = attrs_block,
    )
}

pub fn parse_response(xml: &[u8]) -> Result<SamlResponse, IdentityError> {
    let mut parser = ResponseParser::default();
    parser.read(xml)?;
    parser.finish()
}

pub fn with_signed_assertion(
    mut envelope: SamlResponse,
    signed_assertion: &[u8],
) -> Result<SamlResponse, IdentityError> {
    if envelope.assertions.len() != 1 {
        return Err(parse_err("Response must hold exactly one assertion"));
    }
    let mut parser = ResponseParser {
        in_response_to: envelope.in_response_to.clone(),
        destination: envelope.destination.clone(),
        ..ResponseParser::default()
    };
    parser.read(signed_assertion)?;
    envelope.assertions = parser.assertions;
    Ok(envelope)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Node {
    Response,
    Status,
    StatusCode,
    StatusDetail,
    ResponseIssuer,
    Assertion,
    AssertionIssuer,
    Subject,
    NameId,
    SubjectConfirmation { bearer: bool },
    Conditions,
    AudienceRestriction,
    Audience,
    AttributeStatement,
    Attribute,
    AttributeValue,
    Encrypted,
    Other,
}

impl Node {
    fn classify(parent: Option<Node>, e: ElementRef<'_>) -> Node {
        let is = |namespace: &str, local: &str| e.is(namespace, local);
        match parent {
            None if is(ns::SAMLP, "Response") => Node::Response,
            None if is(ns::SAML, "Assertion") => Node::Assertion,
            Some(Node::Response) if is(ns::SAMLP, "Status") => Node::Status,
            Some(Node::Response) if is(ns::SAML, "Issuer") => Node::ResponseIssuer,
            Some(Node::Response) if is(ns::SAML, "Assertion") => Node::Assertion,
            Some(Node::Response) if is(ns::SAML, "EncryptedAssertion") => Node::Encrypted,
            Some(Node::Status) if is(ns::SAMLP, "StatusCode") => Node::StatusCode,
            Some(Node::StatusCode) if is(ns::SAMLP, "StatusCode") => Node::StatusDetail,
            Some(Node::Assertion) if is(ns::SAML, "Issuer") => Node::AssertionIssuer,
            Some(Node::Assertion) if is(ns::SAML, "Subject") => Node::Subject,
            Some(Node::Assertion) if is(ns::SAML, "Conditions") => Node::Conditions,
            Some(Node::Assertion) if is(ns::SAML, "AttributeStatement") => Node::AttributeStatement,
            Some(Node::Subject) if is(ns::SAML, "NameID") => Node::NameId,
            Some(Node::Subject) if is(ns::SAML, "EncryptedID") => Node::Encrypted,
            Some(Node::Subject) if is(ns::SAML, "SubjectConfirmation") => {
                Node::SubjectConfirmation {
                    bearer: e.attr("Method").is_some_and(|m| m.trim() == CM_BEARER),
                }
            }
            Some(Node::Conditions) if is(ns::SAML, "AudienceRestriction") => {
                Node::AudienceRestriction
            }
            Some(Node::AudienceRestriction) if is(ns::SAML, "Audience") => Node::Audience,
            Some(Node::AttributeStatement) if is(ns::SAML, "Attribute") => Node::Attribute,
            Some(Node::AttributeStatement) if is(ns::SAML, "EncryptedAttribute") => Node::Encrypted,
            Some(Node::Attribute) if is(ns::SAML, "AttributeValue") => Node::AttributeValue,
            _ => Node::Other,
        }
    }

    fn captures_text(self) -> bool {
        matches!(
            self,
            Node::ResponseIssuer
                | Node::AssertionIssuer
                | Node::NameId
                | Node::Audience
                | Node::AttributeValue
        )
    }
}

struct AssertionInProgress {
    assertion: Assertion,
    seen_issuer: bool,
    seen_subject: bool,
    seen_name_id: bool,
    seen_conditions: bool,
    attribute_names: BTreeSet<String>,
}

fn once(seen: &mut bool, what: &str) -> Result<(), IdentityError> {
    if std::mem::replace(seen, true) {
        return Err(parse_err(format!("duplicate {what}")));
    }
    Ok(())
}

#[derive(Default)]
struct ResponseParser {
    stack: Vec<Node>,
    response_id: Option<String>,
    in_response_to: Option<String>,
    issue_instant: Option<String>,
    destination: Option<String>,
    response_issuer: Option<String>,
    status_code: Option<String>,
    status_detail: Option<String>,
    seen_response_issuer: bool,
    seen_status: bool,
    seen_status_code: bool,
    assertions: Vec<Assertion>,
    current: Option<AssertionInProgress>,
    text: String,
    attr_name: Option<String>,
    attr_values: Vec<String>,
}

impl ResponseParser {
    fn read(&mut self, xml: &[u8]) -> Result<(), IdentityError> {
        walk_outside_signatures(xml, |step| match step {
            XmlStep::Open { element, .. } => self.open(element),
            XmlStep::Text { text, .. } => {
                self.text(text);
                Ok(())
            }
            XmlStep::Close { .. } => {
                self.close();
                Ok(())
            }
        })
    }

    fn open(&mut self, e: ElementRef<'_>) -> Result<(), IdentityError> {
        let node = Node::classify(self.stack.last().copied(), e);
        if node.captures_text() {
            self.text.clear();
        }
        match node {
            Node::Response => {
                self.response_id = e.attr("ID");
                self.in_response_to = e.attr("InResponseTo");
                self.issue_instant = e.attr("IssueInstant");
                self.destination = e.attr("Destination");
            }
            Node::Status => once(&mut self.seen_status, "<samlp:Status> in Response")?,
            Node::StatusCode => {
                once(&mut self.seen_status_code, "<samlp:StatusCode> in Status")?;
                self.status_code = e.attr("Value");
            }
            Node::StatusDetail => self.status_detail = e.attr("Value"),
            Node::ResponseIssuer => {
                once(&mut self.seen_response_issuer, "<saml:Issuer> in Response")?;
            }
            Node::Encrypted => {
                return Err(parse_err("encrypted SAML content is not supported"));
            }
            Node::Assertion => {
                self.current = Some(AssertionInProgress {
                    assertion: Assertion {
                        id: e.attr("ID").unwrap_or_default(),
                        issuer: String::new(),
                        subject_name_id: None,
                        subject_name_id_format: None,
                        not_before: None,
                        not_on_or_after: None,
                        audience_restrictions: Vec::new(),
                        attributes: BTreeMap::new(),
                        repeated_attributes: BTreeSet::new(),
                        in_response_to: self.in_response_to.clone(),
                        session_index: None,
                        session_until: None,
                        authenticated_at: None,
                        destination: self.destination.clone(),
                        bearer_confirmations: Vec::new(),
                    },
                    seen_issuer: false,
                    seen_subject: false,
                    seen_name_id: false,
                    seen_conditions: false,
                    attribute_names: BTreeSet::new(),
                });
            }
            Node::Other => self.open_other(e)?,
            _ => self.open_in_assertion(node, e)?,
        }
        self.stack.push(node);
        Ok(())
    }

    fn open_other(&mut self, e: ElementRef<'_>) -> Result<(), IdentityError> {
        let parent = self.stack.last().copied();
        let Some(ref mut cur) = self.current else {
            return Ok(());
        };
        let a = &mut cur.assertion;
        match parent {
            Some(Node::SubjectConfirmation { bearer: true })
                if e.is(ns::SAML, "SubjectConfirmationData") =>
            {
                a.bearer_confirmations.push(BearerConfirmation {
                    recipient: e.attr("Recipient"),
                    not_on_or_after: e.attr("NotOnOrAfter").and_then(|s| parse_xsd_datetime(&s)),
                    in_response_to: e.attr("InResponseTo"),
                });
            }
            Some(Node::Assertion) if e.is(ns::SAML, "AuthnStatement") => {
                a.session_index = e.attr("SessionIndex");
                if let Some(at) = e
                    .attr("AuthnInstant")
                    .and_then(|at| parse_xsd_datetime(&at))
                {
                    let oldest = a.authenticated_at.map_or(at, |other| other.min(at));
                    a.authenticated_at = Some(oldest);
                }
                if let Some(end) = e.attr("SessionNotOnOrAfter") {
                    let end = parse_xsd_datetime(&end)
                        .ok_or_else(|| parse_err("SessionNotOnOrAfter is not a date and time"))?;
                    a.session_until = Some(a.session_until.map_or(end, |other| other.min(end)));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn open_in_assertion(&mut self, node: Node, e: ElementRef<'_>) -> Result<(), IdentityError> {
        let Some(ref mut cur) = self.current else {
            return Ok(());
        };
        match node {
            Node::AssertionIssuer => once(&mut cur.seen_issuer, "<saml:Issuer> in Assertion")?,
            Node::Subject => once(&mut cur.seen_subject, "<saml:Subject> in Assertion")?,
            Node::NameId => {
                once(&mut cur.seen_name_id, "<saml:NameID> in Subject")?;
                cur.assertion.subject_name_id_format = e.attr("Format");
            }
            Node::Conditions => {
                once(&mut cur.seen_conditions, "<saml:Conditions> in Assertion")?;
                cur.assertion.not_before = e.attr("NotBefore").and_then(|s| parse_xsd_datetime(&s));
                cur.assertion.not_on_or_after =
                    e.attr("NotOnOrAfter").and_then(|s| parse_xsd_datetime(&s));
            }
            Node::AudienceRestriction => cur.assertion.audience_restrictions.push(Vec::new()),
            Node::Attribute => {
                self.attr_name = e.attr("Name");
                self.attr_values.clear();
                if let Some(ref name) = self.attr_name {
                    if !cur.attribute_names.insert(name.clone()) {
                        cur.assertion.repeated_attributes.insert(name.clone());
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn text(&mut self, t: &str) {
        if self.stack.last().is_some_and(|n| n.captures_text()) {
            self.text.push_str(t);
        }
    }

    fn close(&mut self) {
        let Some(node) = self.stack.pop() else {
            return;
        };
        if node == Node::Assertion {
            if let Some(c) = self.current.take() {
                self.assertions.push(c.assertion);
            }
            return;
        }
        let value = if node.captures_text() && !self.text.is_empty() {
            Some(std::mem::take(&mut self.text))
        } else {
            None
        };
        match (node, value, self.current.as_mut()) {
            (Node::ResponseIssuer, Some(v), _) => self.response_issuer = Some(v),
            (Node::AssertionIssuer, Some(v), Some(c)) => c.assertion.issuer = v,
            (Node::NameId, Some(v), Some(c)) => c.assertion.subject_name_id = Some(v),
            (Node::Audience, Some(v), Some(c)) => {
                if let Some(restriction) = c.assertion.audience_restrictions.last_mut() {
                    restriction.push(v);
                }
            }
            (Node::AttributeValue, Some(v), _) => self.attr_values.push(v),
            (Node::Attribute, _, Some(c)) => {
                let values = std::mem::take(&mut self.attr_values);
                if let Some(name) = self.attr_name.take() {
                    if !values.is_empty() {
                        c.assertion
                            .attributes
                            .entry(name)
                            .or_default()
                            .extend(values);
                    }
                }
            }
            _ => {}
        }
    }

    fn finish(self) -> Result<SamlResponse, IdentityError> {
        Ok(SamlResponse {
            id: self
                .response_id
                .ok_or_else(|| parse_err("Response missing ID"))?,
            in_response_to: self.in_response_to,
            issue_instant: self
                .issue_instant
                .ok_or_else(|| parse_err("missing IssueInstant"))?,
            destination: self.destination,
            issuer: self.response_issuer.unwrap_or_default(),
            status_code: self
                .status_code
                .ok_or_else(|| parse_err("missing StatusCode"))?,
            status_detail: self.status_detail,
            assertions: self.assertions,
        })
    }
}

pub struct ValidateParams<'a> {
    pub sp_entity_id: &'a str,
    pub acs_url: &'a str,
    pub idp_entity_id: &'a str,
    pub expected_in_response_to: Option<&'a str>,
    pub now: Timestamp,
    pub clock_skew_secs: i64,
}

impl SamlResponse {
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.status_code == "urn:oasis:names:tc:SAML:2.0:status:Success"
    }

    #[must_use]
    pub fn refusal(&self) -> Option<SamlError> {
        if self.is_success() {
            return None;
        }
        let codes = [Some(&self.status_code), self.status_detail.as_ref()];
        let names: Vec<&str> = codes
            .into_iter()
            .flatten()
            .map(|c| status_name(c))
            .collect();
        Some(SamlError::ProviderRefused {
            status: names.join(", "),
        })
    }

    pub(super) fn assertions_of_success(&self) -> Result<&[Assertion], IdentityError> {
        if let Some(refusal) = self.refusal() {
            return Err(IdentityError::Saml(refusal));
        }
        if self.assertions.is_empty() {
            return Err(parse_err("no assertion in Response"));
        }
        Ok(&self.assertions)
    }
}

fn status_name(code: &str) -> &str {
    code.strip_prefix("urn:oasis:names:tc:SAML:2.0:status:")
        .filter(|name| {
            (1..=40).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        .unwrap_or("unknown status")
}

pub fn extract_and_validate_assertion(
    resp: &SamlResponse,
    p: &ValidateParams<'_>,
) -> Result<Assertion, IdentityError> {
    let [a] = resp.assertions_of_success()? else {
        return Err(parse_err("multiple assertions not supported"));
    };
    let a = a.clone();

    if let Some(ref d) = resp.destination {
        if d != p.acs_url {
            return Err(IdentityError::Saml(SamlError::DestinationMismatch));
        }
    }

    if a.issuer != p.idp_entity_id || (!resp.issuer.is_empty() && resp.issuer != p.idp_entity_id) {
        return Err(IdentityError::Saml(SamlError::IssuerMismatch));
    }

    let addressed_to_us = !a.audience_restrictions.is_empty()
        && a.audience_restrictions
            .iter()
            .all(|restriction| restriction.iter().any(|aud| aud == p.sp_entity_id));
    if !addressed_to_us {
        return Err(IdentityError::Saml(SamlError::AudienceMismatch));
    }

    let now_micros = p.now.as_micros();
    let skew = p.clock_skew_secs * 1_000_000;
    if let Some(nb) = a.not_before {
        if nb.as_micros() > now_micros + skew {
            return Err(IdentityError::Saml(SamlError::Expired));
        }
    }
    let noa = a
        .not_on_or_after
        .ok_or(IdentityError::Saml(SamlError::Expired))?;
    if noa.as_micros() <= now_micros - skew {
        return Err(IdentityError::Saml(SamlError::Expired));
    }

    if let Some(expected) = p.expected_in_response_to {
        match &resp.in_response_to {
            Some(got) if got == expected => {}
            _ => {
                return Err(IdentityError::Saml(SamlError::InvalidAuthnRequest {
                    reason: "InResponseTo mismatch".to_string(),
                }))
            }
        }
    }

    let confirmation = match a.bearer_confirmations.as_slice() {
        [one] => one,
        [] => {
            return Err(IdentityError::Saml(SamlError::InvalidAuthnRequest {
                reason: "assertion carries no bearer SubjectConfirmationData".to_string(),
            }))
        }
        _ => {
            return Err(IdentityError::Saml(SamlError::InvalidAuthnRequest {
                reason: "multiple bearer SubjectConfirmationData elements".to_string(),
            }));
        }
    };

    match &confirmation.recipient {
        Some(r) if r == p.acs_url => {}
        _ => return Err(IdentityError::Saml(SamlError::DestinationMismatch)),
    }

    let bearer_noa = confirmation
        .not_on_or_after
        .ok_or(IdentityError::Saml(SamlError::Expired))?;
    if bearer_noa.as_micros() <= now_micros - skew {
        return Err(IdentityError::Saml(SamlError::Expired));
    }

    if let Some(expected) = p.expected_in_response_to {
        match confirmation.in_response_to.as_deref() {
            Some(got) if got == expected => {}
            _ => {
                return Err(IdentityError::Saml(SamlError::InvalidAuthnRequest {
                    reason: "SubjectConfirmationData InResponseTo mismatch".to_string(),
                }))
            }
        }
    }

    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_builder() -> ResponseBuilder<'static> {
        static AUD: &str = "https://sp.example";
        static ATTRS: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let attrs: &'static BTreeMap<String, Vec<String>> = &ATTRS;
        ResponseBuilder {
            response_id: "_r1",
            in_response_to: Some("_req1"),
            issue_instant: Timestamp::from_micros(1_700_000_000 * 1_000_000),
            destination: "https://sp.example/acs",
            issuer: "https://idp.example",
            audience: AUD,
            assertion_id: "_a1",
            subject_name_id: "alice@example.com",
            subject_name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            session_index: "sess1",
            not_before: Timestamp::from_micros(1_699_999_990 * 1_000_000),
            not_on_or_after: Timestamp::from_micros(1_700_000_300 * 1_000_000),
            attributes: attrs,
        }
    }

    #[test]
    fn build_parse_roundtrip() {
        let xml = build_response_xml(&sample_builder());
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        assert_eq!(parsed.id, "_r1");
        assert_eq!(parsed.assertions.len(), 1);
        let a = &parsed.assertions[0];
        assert_eq!(a.id, "_a1");
        assert_eq!(a.subject_name_id.as_deref(), Some("alice@example.com"));
        assert_eq!(a.audience_restrictions, [["https://sp.example"]]);
    }

    #[test]
    fn the_earliest_session_end_counts() {
        let xml = build_response_xml(&sample_builder());
        let ends = [
            "2023-11-14T03:00:00Z",
            "2023-11-14T01:00:00Z",
            "2023-11-14T02:00:00Z",
        ];
        let statements = ends.map(|end| {
            format!(r#"<saml:AuthnStatement SessionNotOnOrAfter="{end}"></saml:AuthnStatement>"#)
        });
        let xml = xml.replace(
            "</saml:Assertion>",
            &format!("{}</saml:Assertion>", statements.concat()),
        );
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        assert_eq!(
            parsed.assertions[0].session_until,
            parse_xsd_datetime(ends[1])
        );
    }

    #[test]
    fn parse_preserves_escaped_entities_in_text() {
        let xml = concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" "#,
            r#"IssueInstant="2023-11-14T00:00:00Z">"#,
            r#"<saml:Issuer>https://idp.example/sso?a=1&amp;b=2</saml:Issuer>"#,
            r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
            r#"<saml:Assertion ID="_a1">"#,
            r#"<saml:Issuer>https://idp.example/sso?a=1&amp;b=2</saml:Issuer>"#,
            r#"<saml:Subject><saml:NameID "#,
            r#"Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">"#,
            r#"a&amp;b@example.com</saml:NameID></saml:Subject>"#,
            r#"<saml:Conditions NotBefore="2023-11-14T00:00:00Z" NotOnOrAfter="2023-11-14T01:00:00Z">"#,
            r#"<saml:AudienceRestriction><saml:Audience>https://sp.example/?x=1&amp;y=2</saml:Audience>"#,
            r#"</saml:AudienceRestriction></saml:Conditions>"#,
            r#"<saml:AttributeStatement><saml:Attribute Name="dept">"#,
            r#"<saml:AttributeValue>R&amp;D &lt;core&gt;</saml:AttributeValue>"#,
            r#"</saml:Attribute></saml:AttributeStatement>"#,
            r#"</saml:Assertion></samlp:Response>"#,
        );
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        assert_eq!(parsed.issuer, "https://idp.example/sso?a=1&b=2");
        let a = &parsed.assertions[0];
        assert_eq!(a.issuer, "https://idp.example/sso?a=1&b=2");
        assert_eq!(a.subject_name_id.as_deref(), Some("a&b@example.com"));
        assert_eq!(a.audience_restrictions, [["https://sp.example/?x=1&y=2"]]);
        assert_eq!(
            a.attributes.get("dept").map(Vec::as_slice),
            Some(["R&D <core>".to_string()].as_slice())
        );
    }

    #[test]
    fn validate_audience_mismatch() {
        let xml = build_response_xml(&sample_builder());
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        let res = extract_and_validate_assertion(
            &parsed,
            &ValidateParams {
                sp_entity_id: "https://OTHER.example",
                acs_url: "https://sp.example/acs",
                idp_entity_id: "https://idp.example",
                expected_in_response_to: None,
                now: Timestamp::from_micros(1_700_000_000 * 1_000_000),
                clock_skew_secs: 60,
            },
        );
        assert!(matches!(
            res,
            Err(IdentityError::Saml(SamlError::AudienceMismatch))
        ));
    }

    #[test]
    fn validate_expired_rejected() {
        let xml = build_response_xml(&sample_builder());
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        let res = extract_and_validate_assertion(
            &parsed,
            &ValidateParams {
                sp_entity_id: "https://sp.example",
                acs_url: "https://sp.example/acs",
                idp_entity_id: "https://idp.example",
                expected_in_response_to: None,
                now: Timestamp::from_micros(1_800_000_000 * 1_000_000),
                clock_skew_secs: 60,
            },
        );
        assert!(matches!(res, Err(IdentityError::Saml(SamlError::Expired))));
    }

    #[test]
    fn validate_rejects_assertion_missing_not_on_or_after() {
        let xml = concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" "#,
            r#"IssueInstant="2023-11-14T00:00:00Z">"#,
            r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
            r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
            r#"<saml:Assertion ID="_a1">"#,
            r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
            r#"<saml:Subject><saml:NameID "#,
            r#"Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">"#,
            r#"alice@example.com</saml:NameID></saml:Subject>"#,
            r#"<saml:Conditions>"#,
            r#"<saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience>"#,
            r#"</saml:AudienceRestriction></saml:Conditions>"#,
            r#"</saml:Assertion></samlp:Response>"#,
        );
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        assert!(
            parsed.assertions[0].not_on_or_after.is_none(),
            "fixture must lack NotOnOrAfter"
        );
        let res = extract_and_validate_assertion(
            &parsed,
            &ValidateParams {
                sp_entity_id: "https://sp.example",
                acs_url: "https://sp.example/acs",
                idp_entity_id: "https://idp.example",
                expected_in_response_to: None,
                now: Timestamp::from_micros(1_700_000_000 * 1_000_000),
                clock_skew_secs: 60,
            },
        );
        assert!(
            matches!(res, Err(IdentityError::Saml(SamlError::Expired))),
            "assertion without NotOnOrAfter must be rejected, got {res:?}"
        );
    }

    #[test]
    fn parse_response_rejects_doctype() {
        let xml = b"<!DOCTYPE foo [<!ENTITY x \"x\">]><samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_r\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\"></samlp:Response>";
        let result = parse_response(xml);
        assert!(result.is_err(), "DOCTYPE in SAML Response must be rejected");
    }

    fn response_with_subject_confirmation(scd_attrs: &str) -> Vec<u8> {
        format!(
            concat!(
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
                r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" "#,
                r#"IssueInstant="2023-11-14T00:00:00Z" InResponseTo="_req1" "#,
                r#"Destination="https://sp.example/acs">"#,
                r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
                r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
                r#"<saml:Assertion ID="_a1">"#,
                r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
                r#"<saml:Subject>"#,
                r#"<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">"#,
                r#"alice@example.com</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData {scd}/>"#,
                r#"</saml:SubjectConfirmation></saml:Subject>"#,
                r#"<saml:Conditions NotBefore="2023-11-14T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z">"#,
                r#"<saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience>"#,
                r#"</saml:AudienceRestriction></saml:Conditions>"#,
                r#"</saml:Assertion></samlp:Response>"#,
            ),
            scd = scd_attrs,
        )
        .into_bytes()
    }

    fn validate_fixture(
        scd_attrs: &str,
        expected_in_response_to: Option<&str>,
    ) -> Result<Assertion, IdentityError> {
        let xml = response_with_subject_confirmation(scd_attrs);
        let parsed = parse_response(&xml).expect("parse");
        extract_and_validate_assertion(
            &parsed,
            &ValidateParams {
                sp_entity_id: "https://sp.example",
                acs_url: "https://sp.example/acs",
                idp_entity_id: "https://idp.example",
                expected_in_response_to,
                now: Timestamp::from_micros(1_700_000_000 * 1_000_000),
                clock_skew_secs: 60,
            },
        )
    }

    #[test]
    fn validate_accepts_well_formed_bearer_subject_confirmation() {
        let res = validate_fixture(
            r#"InResponseTo="_req1" Recipient="https://sp.example/acs" NotOnOrAfter="2099-01-01T00:00:00Z""#,
            Some("_req1"),
        );
        assert!(
            res.is_ok(),
            "a correctly bound bearer confirmation must be accepted, got {res:?}"
        );
    }

    #[test]
    fn validate_rejects_subject_confirmation_recipient_mismatch() {
        let res = validate_fixture(
            r#"InResponseTo="_req1" Recipient="https://other-sp.example/acs" NotOnOrAfter="2099-01-01T00:00:00Z""#,
            Some("_req1"),
        );
        assert!(
            matches!(
                res,
                Err(IdentityError::Saml(SamlError::DestinationMismatch))
            ),
            "SubjectConfirmationData Recipient naming another SP must be refused, got {res:?}"
        );
    }

    #[test]
    fn validate_rejects_expired_bearer_subject_confirmation() {
        let res = validate_fixture(
            r#"InResponseTo="_req1" Recipient="https://sp.example/acs" NotOnOrAfter="2023-11-13T00:00:00Z""#,
            Some("_req1"),
        );
        assert!(
            matches!(res, Err(IdentityError::Saml(SamlError::Expired))),
            "an expired bearer SubjectConfirmationData must be refused, got {res:?}"
        );
    }

    #[test]
    fn validate_rejects_bearer_confirmation_without_not_on_or_after() {
        let res = validate_fixture(
            r#"InResponseTo="_req1" Recipient="https://sp.example/acs""#,
            Some("_req1"),
        );
        assert!(
            matches!(res, Err(IdentityError::Saml(SamlError::Expired))),
            "a bearer confirmation with no NotOnOrAfter must be refused, got {res:?}"
        );
    }

    #[test]
    fn validate_rejects_subject_confirmation_in_response_to_mismatch() {
        let res = validate_fixture(
            r#"InResponseTo="_attacker" Recipient="https://sp.example/acs" NotOnOrAfter="2099-01-01T00:00:00Z""#,
            Some("_req1"),
        );
        assert!(
            matches!(
                res,
                Err(IdentityError::Saml(SamlError::InvalidAuthnRequest { .. }))
            ),
            "SubjectConfirmationData InResponseTo mismatch must be refused, got {res:?}"
        );
    }

    #[test]
    fn validate_rejects_bearer_confirmation_missing_in_response_to() {
        let res = validate_fixture(
            r#"Recipient="https://sp.example/acs" NotOnOrAfter="2099-01-01T00:00:00Z""#,
            Some("_req1"),
        );
        assert!(
            matches!(
                res,
                Err(IdentityError::Saml(SamlError::InvalidAuthnRequest { .. }))
            ),
            "a bearer confirmation with no InResponseTo must be refused when a \
             request ID was expected, got {res:?}"
        );
    }

    #[test]
    fn validate_rejects_assertion_without_bearer_subject_confirmation() {
        let xml = concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" "#,
            r#"IssueInstant="2023-11-14T00:00:00Z" Destination="https://sp.example/acs">"#,
            r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
            r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
            r#"<saml:Assertion ID="_a1">"#,
            r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
            r#"<saml:Subject><saml:NameID "#,
            r#"Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">"#,
            r#"alice@example.com</saml:NameID></saml:Subject>"#,
            r#"<saml:Conditions NotBefore="2023-11-14T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z">"#,
            r#"<saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience>"#,
            r#"</saml:AudienceRestriction></saml:Conditions>"#,
            r#"</saml:Assertion></samlp:Response>"#,
        );
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        let res = extract_and_validate_assertion(
            &parsed,
            &ValidateParams {
                sp_entity_id: "https://sp.example",
                acs_url: "https://sp.example/acs",
                idp_entity_id: "https://idp.example",
                expected_in_response_to: None,
                now: Timestamp::from_micros(1_700_000_000 * 1_000_000),
                clock_skew_secs: 60,
            },
        );
        assert!(
            matches!(
                res,
                Err(IdentityError::Saml(SamlError::InvalidAuthnRequest { .. }))
            ),
            "an assertion with no bearer SubjectConfirmation must be refused, got {res:?}"
        );
    }

    #[test]
    fn validate_rejects_multiple_bearer_subject_confirmations() {
        let xml = concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" "#,
            r#"IssueInstant="2023-11-14T00:00:00Z" Destination="https://sp.example/acs">"#,
            r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
            r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
            r#"<saml:Assertion ID="_a1">"#,
            r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
            r#"<saml:Subject><saml:NameID "#,
            r#"Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">"#,
            r#"alice@example.com</saml:NameID>"#,
            r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
            r#"<saml:SubjectConfirmationData Recipient="https://other-sp.example/acs" "#,
            r#"NotOnOrAfter="2099-01-01T00:00:00Z"/></saml:SubjectConfirmation>"#,
            r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
            r#"<saml:SubjectConfirmationData Recipient="https://sp.example/acs" "#,
            r#"NotOnOrAfter="2099-01-01T00:00:00Z"/></saml:SubjectConfirmation>"#,
            r#"</saml:Subject>"#,
            r#"<saml:Conditions NotBefore="2023-11-14T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z">"#,
            r#"<saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience>"#,
            r#"</saml:AudienceRestriction></saml:Conditions>"#,
            r#"</saml:Assertion></samlp:Response>"#,
        );
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        let res = extract_and_validate_assertion(
            &parsed,
            &ValidateParams {
                sp_entity_id: "https://sp.example",
                acs_url: "https://sp.example/acs",
                idp_entity_id: "https://idp.example",
                expected_in_response_to: None,
                now: Timestamp::from_micros(1_700_000_000 * 1_000_000),
                clock_skew_secs: 60,
            },
        );
        assert!(
            matches!(
                res,
                Err(IdentityError::Saml(SamlError::InvalidAuthnRequest { .. }))
            ),
            "two bearer SubjectConfirmations must be refused as ambiguous, got {res:?}"
        );
    }

    #[test]
    fn parse_refuses_a_destination_that_cannot_be_read() {
        let xml = build_response_xml(&sample_builder());
        for bad in ["&#xFFFF;", "&#0;", "&foo;"] {
            let damaged = xml.replacen("Destination=\"", &format!("Destination=\"{bad}"), 1);
            assert_ne!(damaged, xml);
            let res = parse_response(damaged.as_bytes());
            assert!(
                matches!(res, Err(IdentityError::Saml(SamlError::Parse { .. }))),
                "{bad} must refuse the response, not read as no Destination, got {res:?}"
            );
        }
    }

    #[test]
    fn parse_reads_cdata_and_line_ends_in_a_value() {
        let xml = build_response_xml(&sample_builder())
            .replace("alice@example.com", "a<![CDATA[<b>&amp;]]>\r\nc&amp;d");
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        assert_eq!(
            parsed.assertions[0].subject_name_id.as_deref(),
            Some("a<b>&amp;\nc&d")
        );
    }

    #[test]
    fn parse_reads_an_attribute_by_its_whole_name() {
        let xml = build_response_xml(&sample_builder()).replacen(
            "Destination=\"",
            "saml:Destination=\"https://other.example\" Destination=\"",
            1,
        );
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        assert_eq!(
            parsed.destination.as_deref(),
            Some("https://sp.example/acs")
        );
    }

    #[test]
    fn parse_refuses_an_attribute_without_a_value() {
        let xml = build_response_xml(&sample_builder()).replacen(
            "Destination=",
            "broken Destination=",
            1,
        );
        let res = parse_response(xml.as_bytes());
        assert!(
            matches!(res, Err(IdentityError::Saml(SamlError::Parse { .. }))),
            "a tag that is not XML must refuse the response, got {res:?}"
        );
    }

    fn response_with_assertion_tail(extra: &str) -> String {
        let xml = build_response_xml(&sample_builder());
        assert!(xml.contains("</saml:Assertion>"));
        xml.replacen("</saml:Assertion>", &format!("{extra}</saml:Assertion>"), 1)
    }

    #[test]
    fn parse_never_reads_inside_a_signature() {
        let xml = response_with_assertion_tail(concat!(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
            "<saml:Issuer>https://evil.example</saml:Issuer>",
            "<saml:Subject><saml:NameID>ceo@example.com</saml:NameID></saml:Subject>",
            r#"<saml:Conditions NotOnOrAfter="2099-01-01T00:00:00Z">"#,
            "<saml:AudienceRestriction><saml:Audience>https://evil.example</saml:Audience>",
            "</saml:AudienceRestriction></saml:Conditions>",
            r#"<saml:AuthnStatement SessionIndex="evil"/>"#,
            r#"<saml:AttributeStatement><saml:Attribute Name="mail">"#,
            "<saml:AttributeValue>ceo@example.com</saml:AttributeValue>",
            "</saml:Attribute></saml:AttributeStatement>",
            "<ds:KeyInfo><saml:Subject><saml:NameID>deeper@example.com</saml:NameID>",
            "</saml:Subject></ds:KeyInfo>",
            "</ds:Signature>",
        ));
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        let a = &parsed.assertions[0];
        assert_eq!(a.subject_name_id.as_deref(), Some("alice@example.com"));
        assert_eq!(a.issuer, "https://idp.example");
        assert_eq!(a.audience_restrictions, [["https://sp.example"]]);
        assert_eq!(
            a.not_on_or_after,
            Some(Timestamp::from_micros(1_700_000_300 * 1_000_000))
        );
        assert_eq!(a.session_index.as_deref(), Some("sess1"));
        assert!(a.attributes.is_empty(), "attributes: {:?}", a.attributes);
    }

    #[test]
    fn parse_rejects_duplicate_single_valued_fields() {
        let cases = [
            (
                "second Subject",
                "<saml:Subject><saml:NameID>ceo@example.com</saml:NameID></saml:Subject>",
            ),
            (
                "second Issuer",
                "<saml:Issuer>https://idp.example</saml:Issuer>",
            ),
            (
                "second Conditions",
                r#"<saml:Conditions NotOnOrAfter="2099-01-01T00:00:00Z"></saml:Conditions>"#,
            ),
        ];
        for (case, extra) in cases {
            let xml = response_with_assertion_tail(extra);
            let err = parse_response(xml.as_bytes())
                .err()
                .unwrap_or_else(|| panic!("{case}: must be rejected"));
            assert!(
                matches!(&err, IdentityError::Saml(SamlError::Parse { reason }) if reason.contains("duplicate")),
                "{case}: wrong error: {err:?}"
            );
        }
    }

    #[test]
    fn parse_collects_and_marks_a_repeated_attribute() {
        let xml = response_with_assertion_tail(concat!(
            r#"<saml:AttributeStatement><saml:Attribute Name="mail">"#,
            "<saml:AttributeValue>a@example.com</saml:AttributeValue></saml:Attribute>",
            r#"</saml:AttributeStatement><saml:AttributeStatement><saml:Attribute Name="mail">"#,
            "<saml:AttributeValue>b@example.com</saml:AttributeValue></saml:Attribute>",
            "</saml:AttributeStatement>",
        ));
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        let a = &parsed.assertions[0];
        assert_eq!(a.attributes["mail"], ["a@example.com", "b@example.com"]);
        assert!(a.repeated_attributes.contains("mail"));
    }

    #[test]
    fn parse_rejects_duplicate_subject_name_id() {
        let xml = build_response_xml(&sample_builder()).replacen(
            "</saml:NameID>",
            "</saml:NameID><saml:NameID>ceo@example.com</saml:NameID>",
            1,
        );
        let err = parse_response(xml.as_bytes())
            .expect_err("two NameIDs in one Subject must be rejected");
        assert!(
            matches!(&err, IdentityError::Saml(SamlError::Parse { reason }) if reason.contains("NameID")),
            "wrong error: {err:?}"
        );
    }

    #[test]
    fn parse_rejects_duplicate_response_level_fields() {
        let base = build_response_xml(&sample_builder());
        let cases = [
            (
                "second Response Issuer",
                "<samlp:Status>",
                "<saml:Issuer>https://evil.example</saml:Issuer><samlp:Status>",
            ),
            (
                "second Status",
                "<saml:Assertion ",
                concat!(
                    "<samlp:Status><samlp:StatusCode ",
                    r#"Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
                    "<saml:Assertion ",
                ),
            ),
        ];
        for (case, anchor, replacement) in cases {
            assert!(base.contains(anchor), "{case}: anchor missing");
            let xml = base.replacen(anchor, replacement, 1);
            let err = parse_response(xml.as_bytes())
                .err()
                .unwrap_or_else(|| panic!("{case}: must be rejected"));
            assert!(
                matches!(&err, IdentityError::Saml(SamlError::Parse { reason }) if reason.contains("duplicate")),
                "{case}: wrong error: {err:?}"
            );
        }
    }

    #[test]
    fn only_the_exact_success_status_is_a_success() {
        const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
        let base = build_response_xml(&sample_builder());
        for (status, accepted) in [
            (SUCCESS, true),
            ("urn:example:status:Success", false),
            ("status:Success", false),
            ("urn:oasis:names:tc:SAML:2.0:status:NoSuccess", false),
        ] {
            let xml = base.replacen(SUCCESS, status, 1);
            let response = parse_response(xml.as_bytes()).expect("parse");
            assert_eq!(response.refusal().is_none(), accepted, "{status}");
        }
    }

    #[test]
    fn parse_takes_the_subject_name_id_only_from_subject() {
        let xml = response_with_assertion_tail(concat!(
            r#"<saml:AttributeStatement><saml:Attribute Name="targeted-id">"#,
            "<saml:AttributeValue><saml:NameID>opaque-123</saml:NameID></saml:AttributeValue>",
            "</saml:Attribute></saml:AttributeStatement>",
        ));
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        assert_eq!(
            parsed.assertions[0].subject_name_id.as_deref(),
            Some("alice@example.com")
        );
    }

    #[test]
    fn parse_rejects_a_second_root_element() {
        let xml = format!(
            "{}{}",
            build_response_xml(&sample_builder()),
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_evil"/>"#
        );
        let err = parse_response(xml.as_bytes()).expect_err("two root elements must be rejected");
        assert!(
            matches!(&err, IdentityError::Saml(SamlError::Parse { reason }) if reason.contains("root")),
            "wrong error: {err:?}"
        );
    }

    const OTHER_SP: &str = "https://other-sp.example";
    const THIS_SP: &str = "https://sp.example";

    fn validate_audiences(restrictions: &[&[&str]]) -> Result<Assertion, IdentityError> {
        let conditions: String = restrictions.iter().fold(String::new(), |mut out, r| {
            out.push_str("<saml:AudienceRestriction>");
            for a in *r {
                write!(out, "<saml:Audience>{a}</saml:Audience>").expect("write to a String");
            }
            out.push_str("</saml:AudienceRestriction>");
            out
        });
        let xml = format!(
            concat!(
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
                r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" "#,
                r#"IssueInstant="2023-11-14T00:00:00Z" Destination="https://sp.example/acs">"#,
                r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
                r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
                r#"<saml:Assertion ID="_a1"><saml:Issuer>https://idp.example</saml:Issuer>"#,
                r#"<saml:Subject><saml:NameID>alice@example.com</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData Recipient="https://sp.example/acs" "#,
                r#"NotOnOrAfter="2099-01-01T00:00:00Z"/></saml:SubjectConfirmation></saml:Subject>"#,
                r#"<saml:Conditions NotBefore="2023-11-14T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z">"#,
                "{conditions}</saml:Conditions></saml:Assertion></samlp:Response>",
            ),
            conditions = conditions,
        );
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        extract_and_validate_assertion(
            &parsed,
            &ValidateParams {
                sp_entity_id: THIS_SP,
                acs_url: "https://sp.example/acs",
                idp_entity_id: "https://idp.example",
                expected_in_response_to: None,
                now: Timestamp::from_micros(1_700_000_000 * 1_000_000),
                clock_skew_secs: 60,
            },
        )
    }

    fn assert_audience_mismatch(res: &Result<Assertion, IdentityError>, case: &str) {
        assert!(
            matches!(res, Err(IdentityError::Saml(SamlError::AudienceMismatch))),
            "{case}: expected AudienceMismatch, got {res:?}"
        );
    }

    #[test]
    fn audience_restriction_accepts_this_sp_anywhere_in_the_list() {
        validate_audiences(&[&[OTHER_SP, THIS_SP]]).expect("[other, sp] must be accepted");
        validate_audiences(&[&[THIS_SP, OTHER_SP]]).expect("[sp, other] must be accepted");
    }

    #[test]
    fn audience_restriction_without_this_sp_rejected() {
        assert_audience_mismatch(&validate_audiences(&[&[OTHER_SP]]), "[other]");
    }

    #[test]
    fn every_audience_restriction_must_name_this_sp() {
        assert_audience_mismatch(
            &validate_audiences(&[&[THIS_SP], &[OTHER_SP]]),
            "[sp], [other]",
        );
        assert_audience_mismatch(
            &validate_audiences(&[&[OTHER_SP], &[THIS_SP]]),
            "[other], [sp]",
        );
        validate_audiences(&[&[THIS_SP], &[OTHER_SP, THIS_SP]])
            .expect("two restrictions that both name this SP must be accepted");
    }

    #[test]
    fn missing_or_empty_audience_restriction_rejected() {
        assert_audience_mismatch(&validate_audiences(&[]), "no restriction");
        assert_audience_mismatch(&validate_audiences(&[&[]]), "empty restriction");
    }

    #[test]
    fn parse_ignores_subject_confirmation_outside_any_assertion() {
        let xml = concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" "#,
            r#"IssueInstant="2023-11-14T00:00:00Z" Destination="https://sp.example/acs">"#,
            r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
            r#"<saml:Subject><saml:SubjectConfirmation "#,
            r#"Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
            r#"<saml:SubjectConfirmationData Recipient="https://sp.example/acs" "#,
            r#"NotOnOrAfter="2099-01-01T00:00:00Z"/></saml:SubjectConfirmation></saml:Subject>"#,
            r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
            r#"<saml:Assertion ID="_a1">"#,
            r#"<saml:Issuer>https://idp.example</saml:Issuer>"#,
            r#"<saml:Subject><saml:NameID "#,
            r#"Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">"#,
            r#"alice@example.com</saml:NameID></saml:Subject>"#,
            r#"<saml:Conditions NotBefore="2023-11-14T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z">"#,
            r#"<saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience>"#,
            r#"</saml:AudienceRestriction></saml:Conditions>"#,
            r#"</saml:Assertion></samlp:Response>"#,
        );
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        assert!(
            parsed.assertions[0].bearer_confirmations.is_empty(),
            "a SubjectConfirmationData outside every <Assertion> must not be \
             attributed to the assertion"
        );
    }

    const WELL_BOUND_SCD: &str = r#"InResponseTo="_req1" Recipient="https://sp.example/acs" NotOnOrAfter="2099-01-01T00:00:00Z""#;
    const IDP_ISSUER: &str = "<saml:Issuer>https://idp.example</saml:Issuer>";
    const OTHER_ISSUER: &str = "<saml:Issuer>https://other-idp.example</saml:Issuer>";

    fn validate_with_issuers(
        response_issuer: &str,
        assertion_issuer: &str,
    ) -> Result<Assertion, IdentityError> {
        let xml = String::from_utf8(response_with_subject_confirmation(WELL_BOUND_SCD))
            .expect("fixture is UTF-8");
        let (head, tail) = xml
            .split_once("<saml:Assertion ")
            .expect("fixture has an assertion");
        assert_eq!(head.matches(IDP_ISSUER).count(), 1, "one Response Issuer");
        assert_eq!(tail.matches(IDP_ISSUER).count(), 1, "one Assertion Issuer");
        let xml = format!(
            "{}<saml:Assertion {}",
            head.replacen(IDP_ISSUER, response_issuer, 1),
            tail.replacen(IDP_ISSUER, assertion_issuer, 1),
        );
        let parsed = parse_response(xml.as_bytes()).expect("parse");
        extract_and_validate_assertion(
            &parsed,
            &ValidateParams {
                sp_entity_id: "https://sp.example",
                acs_url: "https://sp.example/acs",
                idp_entity_id: "https://idp.example",
                expected_in_response_to: Some("_req1"),
                now: Timestamp::from_micros(1_700_000_000 * 1_000_000),
                clock_skew_secs: 60,
            },
        )
    }

    fn assert_issuer_mismatch(res: &Result<Assertion, IdentityError>, case: &str) {
        assert!(
            matches!(res, Err(IdentityError::Saml(SamlError::IssuerMismatch))),
            "{case}: expected IssuerMismatch, got {res:?}"
        );
    }

    #[test]
    fn issuer_both_registered_idp_accepted() {
        let a = validate_with_issuers(IDP_ISSUER, IDP_ISSUER).expect("both issuers match");
        assert_eq!(a.issuer, "https://idp.example");
    }

    #[test]
    fn issuer_absent_response_issuer_accepted() {
        let a = validate_with_issuers("", IDP_ISSUER).expect("Response Issuer is optional");
        assert_eq!(a.issuer, "https://idp.example");
    }

    #[test]
    fn issuer_both_other_entity_rejected() {
        assert_issuer_mismatch(
            &validate_with_issuers(OTHER_ISSUER, OTHER_ISSUER),
            "both issuers name another entity",
        );
    }

    #[test]
    fn issuer_assertion_must_match_even_when_response_matches() {
        assert_issuer_mismatch(
            &validate_with_issuers(IDP_ISSUER, OTHER_ISSUER),
            "assertion issuer names another entity",
        );
    }

    #[test]
    fn issuer_present_response_issuer_must_match() {
        assert_issuer_mismatch(
            &validate_with_issuers(OTHER_ISSUER, IDP_ISSUER),
            "Response issuer names another entity",
        );
    }

    #[test]
    fn issuer_assertion_issuer_required() {
        assert_issuer_mismatch(
            &validate_with_issuers(IDP_ISSUER, ""),
            "assertion has no issuer",
        );
    }

    fn assert_encrypted_rejected(xml: &str, case: &str) {
        let err = parse_response(xml.as_bytes())
            .err()
            .unwrap_or_else(|| panic!("{case}: must be rejected"));
        assert!(
            matches!(&err, IdentityError::Saml(SamlError::Parse { reason }) if reason.contains("encrypted")),
            "{case}: wrong error: {err:?}"
        );
    }

    #[test]
    fn parse_rejects_encrypted_assertion() {
        let base = build_response_xml(&sample_builder());
        let (head, _) = base
            .split_once("<saml:Assertion ")
            .expect("fixture has an assertion");
        let xml = format!(
            "{head}<saml:EncryptedAssertion><xenc:EncryptedData \
             xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"/></saml:EncryptedAssertion>\
             </samlp:Response>"
        );
        assert_encrypted_rejected(&xml, "EncryptedAssertion only");

        let alongside = base.replacen(
            "</samlp:Response>",
            "<saml:EncryptedAssertion/></samlp:Response>",
            1,
        );
        assert_encrypted_rejected(&alongside, "EncryptedAssertion beside an Assertion");
    }

    #[test]
    fn parse_rejects_encrypted_subject_id() {
        let base = build_response_xml(&sample_builder());
        let start = base.find("<saml:NameID").expect("fixture has a NameID");
        let end =
            base.find("</saml:NameID>").expect("fixture closes NameID") + "</saml:NameID>".len();
        let xml = format!(
            "{}<saml:EncryptedID><xenc:EncryptedData \
             xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"/></saml:EncryptedID>{}",
            &base[..start],
            &base[end..]
        );
        assert_encrypted_rejected(&xml, "EncryptedID instead of NameID");
    }

    #[test]
    fn parse_rejects_encrypted_attribute() {
        let xml = response_with_assertion_tail(concat!(
            "<saml:AttributeStatement><saml:EncryptedAttribute>",
            r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>"#,
            "</saml:EncryptedAttribute></saml:AttributeStatement>",
        ));
        assert_encrypted_rejected(&xml, "EncryptedAttribute");
    }
}
