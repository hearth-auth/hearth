use quick_xml::escape::{resolve_predefined_entity, unescape};
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesRef, BytesStart, BytesText, Event};
use quick_xml::Reader;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::BufRead;

use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;

pub mod ns {
    pub const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
    pub const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
    pub const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
    pub const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
    pub const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
    pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
}

pub mod alg {
    pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    pub const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
    pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
    pub const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

    pub const RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    pub const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
}

pub(super) fn byte_offset<R>(reader: &Reader<R>) -> usize {
    usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX)
}

pub fn make_reader<R: BufRead>(reader: R) -> Reader<R> {
    let mut r = Reader::from_reader(reader);
    let cfg = r.config_mut();
    cfg.expand_empty_elements = true;
    cfg.trim_text(false);
    r
}

pub type Namespaces = BTreeMap<Vec<u8>, Vec<u8>>;

const MAX_NAMESPACES_IN_SCOPE: usize = 64;
const MAX_NAMESPACE_BYTES_IN_SCOPE: usize = 4096;

pub(super) struct NsScope {
    declared: Vec<(Vec<u8>, Vec<u8>)>,
    elements: Vec<usize>,
}

impl NsScope {
    pub(super) fn new(inherited: &Namespaces) -> Self {
        Self {
            declared: inherited
                .iter()
                .map(|(prefix, uri)| (prefix.clone(), uri.clone()))
                .collect(),
            elements: Vec::new(),
        }
    }

    pub(super) fn current(&self) -> Namespaces {
        self.declared.iter().cloned().collect()
    }

    pub(super) fn get(&self, prefix: &[u8]) -> Option<&[u8]> {
        self.declared
            .iter()
            .rev()
            .find(|(declared, _)| declared == prefix)
            .map(|(_, uri)| uri.as_slice())
    }

    pub(super) fn open(&mut self) {
        self.elements.push(self.declared.len());
    }

    pub(super) fn declare(&mut self, prefix: &[u8], uri: Vec<u8>) -> Result<(), IdentityError> {
        self.declared.push((prefix.to_vec(), uri));
        let bytes: usize = self.declared.iter().map(|(p, u)| p.len() + u.len()).sum();
        if self.declared.len() > MAX_NAMESPACES_IN_SCOPE || bytes > MAX_NAMESPACE_BYTES_IN_SCOPE {
            return Err(parse_err("too many XML namespace declarations in scope"));
        }
        Ok(())
    }

    pub(super) fn enter(&mut self, e: &BytesStart<'_>) -> Result<(), IdentityError> {
        self.open();
        for a in e.attributes().with_checks(false) {
            let a = a.map_err(|err| parse_err(format!("bad attribute: {err}")))?;
            if let Some(prefix) = declared_prefix(a.key.as_ref()) {
                self.declare(prefix, unescape_attr_value(&a)?.into_bytes())?;
            }
        }
        Ok(())
    }

    pub(super) fn leave(&mut self) {
        if let Some(declared) = self.elements.pop() {
            self.declared.truncate(declared);
        }
    }

    fn is(&self, e: &BytesStart<'_>, namespace_uri: &str, local: &str) -> bool {
        e.local_name().as_ref() == local.as_bytes()
            && element_namespace(self, e) == Some(namespace_uri.as_bytes())
    }
}

pub(super) fn declared_prefix(attribute: &[u8]) -> Option<&[u8]> {
    if attribute == b"xmlns" {
        Some(&attribute[..0])
    } else {
        attribute.strip_prefix(b"xmlns:")
    }
}

pub(super) fn prefix_of(qname: &[u8]) -> &[u8] {
    qname
        .iter()
        .position(|&b| b == b':')
        .map_or(&[], |colon| &qname[..colon])
}

fn element_namespace<'s>(scope: &'s NsScope, e: &BytesStart<'_>) -> Option<&'s [u8]> {
    scope
        .get(prefix_of(e.name().as_ref()))
        .filter(|uri| !uri.is_empty())
}

#[derive(Clone, Copy)]
pub struct ElementRef<'a> {
    start: &'a BytesStart<'a>,
    namespace: Option<&'a [u8]>,
}

impl ElementRef<'_> {
    #[must_use]
    pub fn is(&self, namespace_uri: &str, local: &str) -> bool {
        self.start.local_name().as_ref() == local.as_bytes()
            && self.namespace == Some(namespace_uri.as_bytes())
    }

    #[must_use]
    pub fn attr(&self, name: &str) -> Option<String> {
        attr(self.start, name)
    }

    #[must_use]
    pub fn local_name(&self) -> &[u8] {
        self.start.local_name().into_inner()
    }
}

pub fn attr(start: &BytesStart<'_>, name: &str) -> Option<String> {
    for a in start.attributes().with_checks(false).flatten() {
        if a.key.as_ref() == name.as_bytes() {
            if let Ok(v) = unescape_attr_value(&a) {
                return Some(v);
            }
        }
    }
    None
}

pub fn unescape_text<'a>(t: &BytesText<'a>) -> Result<Cow<'a, str>, quick_xml::Error> {
    match t.xml10_content()? {
        Cow::Borrowed(s) => Ok(unescape(s)?),
        Cow::Owned(s) => Ok(Cow::Owned(unescape(&s)?.into_owned())),
    }
}

pub fn resolve_entity_ref(r: &BytesRef<'_>) -> Result<String, IdentityError> {
    if let Some(c) = r
        .resolve_char_ref()
        .map_err(|e| parse_err(format!("bad character reference: {e}")))?
    {
        return Ok(c.to_string());
    }
    let name = r
        .decode()
        .map_err(|e| parse_err(format!("bad entity reference: {e}")))?;
    resolve_predefined_entity(&name)
        .map(str::to_owned)
        .ok_or_else(|| parse_err(format!("disallowed XML entity reference: &{name};")))
}

pub fn unescape_attr_value(a: &Attribute<'_>) -> Result<String, IdentityError> {
    let raw = std::str::from_utf8(a.value.as_ref())
        .map_err(|e| parse_err(format!("attribute value not UTF-8: {e}")))?;
    Ok(unescape(raw)
        .map_err(|e| parse_err(format!("bad attribute value: {e}")))?
        .into_owned())
}

pub fn parse_err(reason: impl Into<String>) -> IdentityError {
    IdentityError::Saml(SamlError::Parse {
        reason: reason.into(),
    })
}

pub fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
    out
}

pub fn escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
    out
}

pub fn find_element_range(
    xml: &[u8],
    namespace_uri: &str,
    local: &str,
    id_attr: Option<&str>,
) -> Result<Option<(usize, usize)>, IdentityError> {
    find_element_range_at_depth(xml, &Namespaces::new(), namespace_uri, local, id_attr, None)
}

pub fn find_child_element_range(
    xml: &[u8],
    namespace_uri: &str,
    local: &str,
) -> Result<Option<(usize, usize)>, IdentityError> {
    find_child_element_range_in(xml, &Namespaces::new(), namespace_uri, local)
}

pub fn find_child_element_range_in(
    xml: &[u8],
    inherited: &Namespaces,
    namespace_uri: &str,
    local: &str,
) -> Result<Option<(usize, usize)>, IdentityError> {
    find_element_range_at_depth(xml, inherited, namespace_uri, local, None, Some(2))
}

fn find_element_range_at_depth(
    xml: &[u8],
    inherited: &Namespaces,
    namespace_uri: &str,
    local: &str,
    id_attr: Option<&str>,
    required_depth: Option<usize>,
) -> Result<Option<(usize, usize)>, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().expand_empty_elements = false;

    let mut scope = NsScope::new(inherited);
    let mut buf = Vec::new();
    let mut depth: usize = 0;
    let mut target_depth: Option<usize> = None;
    let mut target_start: usize = 0;
    let mut event_count: usize = 0;

    loop {
        let pos_before = byte_offset(&reader);
        event_count += 1;
        if event_count > crate::abuse::MAX_SAML_XML_EVENTS {
            return Err(parse_err("XML document exceeds maximum element limit"));
        }
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                depth += 1;
                scope.enter(e)?;
                if target_depth.is_none()
                    && required_depth.is_none_or(|want| want == depth)
                    && scope.is(e, namespace_uri, local)
                    && id_match(e, id_attr)
                {
                    target_depth = Some(depth);
                    target_start = pos_before;
                }
            }
            Ok(Event::End(_)) => {
                let pos_after = byte_offset(&reader);
                if target_depth == Some(depth) {
                    return Ok(Some((target_start, pos_after)));
                }
                scope.leave();
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Empty(ref e)) => {
                let pos_after = byte_offset(&reader);
                scope.enter(e)?;
                let hit = target_depth.is_none()
                    && required_depth.is_none_or(|want| want == depth + 1)
                    && scope.is(e, namespace_uri, local)
                    && id_match(e, id_attr);
                scope.leave();
                if hit {
                    return Ok(Some((pos_before, pos_after)));
                }
            }
            Ok(Event::DocType(_)) => {
                return Err(parse_err("DOCTYPE declarations are rejected"));
            }
            Ok(Event::Eof) => return Ok(None),
            Err(e) => return Err(parse_err(format!("XML scan error: {e}"))),
            _ => {}
        }
        buf.clear();
    }
}

pub fn in_scope_namespaces(
    xml: &[u8],
    inherited: &Namespaces,
    offset: usize,
) -> Result<Namespaces, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().expand_empty_elements = false;

    let mut scope = NsScope::new(inherited);
    let mut buf = Vec::new();
    let mut event_count: usize = 0;
    loop {
        let pos_before = byte_offset(&reader);
        event_count += 1;
        if event_count > crate::abuse::MAX_SAML_XML_EVENTS {
            return Err(parse_err("XML document exceeds maximum element limit"));
        }
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                if pos_before == offset {
                    return Ok(scope.current());
                }
                scope.enter(e)?;
            }
            Ok(Event::Empty(_)) if pos_before == offset => {
                return Ok(scope.current());
            }
            Ok(Event::End(_)) => scope.leave(),
            Ok(Event::DocType(_)) => {
                return Err(parse_err("DOCTYPE declarations are rejected"));
            }
            Ok(Event::Eof) => return Err(parse_err("no element starts at the given offset")),
            Err(e) => return Err(parse_err(format!("XML scan error: {e}"))),
            _ => {}
        }
        buf.clear();
    }
}

pub fn count_elements(
    xml: &[u8],
    namespace_uri: &str,
    local: &str,
) -> Result<usize, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().expand_empty_elements = false;

    let mut scope = NsScope::new(&Namespaces::new());
    let mut buf = Vec::new();
    let mut count: usize = 0;
    let mut event_count: usize = 0;

    loop {
        event_count += 1;
        if event_count > crate::abuse::MAX_SAML_XML_EVENTS {
            return Err(parse_err("XML document exceeds maximum element limit"));
        }
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                scope.enter(e)?;
                if scope.is(e, namespace_uri, local) {
                    count += 1;
                }
            }
            Ok(Event::Empty(ref e)) => {
                scope.enter(e)?;
                if scope.is(e, namespace_uri, local) {
                    count += 1;
                }
                scope.leave();
            }
            Ok(Event::End(_)) => scope.leave(),
            Ok(Event::DocType(_)) => {
                return Err(parse_err("DOCTYPE declarations are rejected"));
            }
            Ok(Event::Eof) => return Ok(count),
            Err(e) => return Err(parse_err(format!("XML scan error: {e}"))),
            _ => {}
        }
        buf.clear();
    }
}

pub fn check_signature_placement(xml: &[u8]) -> Result<(), IdentityError> {
    struct Frame {
        may_hold_signature: bool,
        has_signature: bool,
    }
    let misplaced = || IdentityError::Saml(SamlError::Signature);

    let mut reader = Reader::from_reader(xml);
    reader.config_mut().expand_empty_elements = false;

    let mut scope = NsScope::new(&Namespaces::new());
    let mut buf = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut event_count: usize = 0;

    loop {
        event_count += 1;
        if event_count > crate::abuse::MAX_SAML_XML_EVENTS {
            return Err(parse_err("XML document exceeds maximum element limit"));
        }
        let (start, empty) = match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => (e.into_owned(), false),
            Ok(Event::Empty(e)) => (e.into_owned(), true),
            Ok(Event::End(_)) => {
                scope.leave();
                stack.pop();
                buf.clear();
                continue;
            }
            Ok(Event::DocType(_)) => {
                return Err(parse_err("DOCTYPE declarations are rejected"));
            }
            Ok(Event::Eof) => return Ok(()),
            Err(e) => return Err(parse_err(format!("XML scan error: {e}"))),
            Ok(_) => {
                buf.clear();
                continue;
            }
        };
        scope.enter(&start)?;
        if scope.is(&start, ns::DS, "Signature") {
            match stack.last_mut() {
                Some(parent) if parent.may_hold_signature && !parent.has_signature => {
                    parent.has_signature = true;
                }
                _ => return Err(misplaced()),
            }
        }
        let is_root_response = stack.is_empty() && scope.is(&start, ns::SAMLP, "Response");
        let may_hold_signature = is_root_response || scope.is(&start, ns::SAML, "Assertion");
        if empty {
            scope.leave();
        } else {
            stack.push(Frame {
                may_hold_signature,
                has_signature: false,
            });
        }
        buf.clear();
    }
}

pub fn count_child_elements(
    xml: &[u8],
    inherited: &Namespaces,
    namespace_uri: &str,
    local: &str,
) -> Result<usize, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().expand_empty_elements = false;

    let mut scope = NsScope::new(inherited);
    let mut buf = Vec::new();
    let mut depth: usize = 0;
    let mut count: usize = 0;
    let mut event_count: usize = 0;

    loop {
        event_count += 1;
        if event_count > crate::abuse::MAX_SAML_XML_EVENTS {
            return Err(parse_err("XML document exceeds maximum element limit"));
        }
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                depth += 1;
                scope.enter(e)?;
                if depth == 2 && scope.is(e, namespace_uri, local) {
                    count += 1;
                }
            }
            Ok(Event::Empty(ref e)) => {
                scope.enter(e)?;
                if depth + 1 == 2 && scope.is(e, namespace_uri, local) {
                    count += 1;
                }
                scope.leave();
            }
            Ok(Event::End(_)) => {
                scope.leave();
                depth = depth.saturating_sub(1);
            }
            Ok(Event::DocType(_)) => {
                return Err(parse_err("DOCTYPE declarations are rejected"));
            }
            Ok(Event::Eof) => return Ok(count),
            Err(e) => return Err(parse_err(format!("XML scan error: {e}"))),
            _ => {}
        }
        buf.clear();
    }
}

pub struct Element {
    pub namespace: Option<Vec<u8>>,
    pub local_name: Vec<u8>,
    pub attributes: Vec<(Vec<u8>, String)>,
    pub children: Vec<Element>,
    pub text: String,
}

impl Element {
    #[must_use]
    pub fn is(&self, namespace_uri: &str, local: &str) -> bool {
        self.local_name == local.as_bytes()
            && self.namespace.as_deref() == Some(namespace_uri.as_bytes())
    }

    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name.as_bytes())
            .map(|(_, value)| value.as_str())
    }

    fn read(scope: &NsScope, e: &BytesStart<'_>) -> Result<Self, IdentityError> {
        let mut attributes = Vec::new();
        for a in e.attributes() {
            let a = a.map_err(|err| parse_err(format!("bad attribute: {err}")))?;
            attributes.push((a.key.as_ref().to_vec(), unescape_attr_value(&a)?));
        }
        Ok(Self {
            namespace: element_namespace(scope, e).map(<[u8]>::to_vec),
            local_name: e.local_name().as_ref().to_vec(),
            attributes,
            children: Vec::new(),
            text: String::new(),
        })
    }
}

pub fn read_small_element(
    xml: &[u8],
    inherited: &Namespaces,
    max_events: usize,
) -> Result<Element, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    let cfg = reader.config_mut();
    cfg.expand_empty_elements = true;
    cfg.trim_text(false);

    let mut scope = NsScope::new(inherited);
    let mut buf = Vec::new();
    let mut open: Vec<Element> = Vec::new();
    for _ in 0..max_events {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                scope.enter(e)?;
                open.push(Element::read(&scope, e)?);
            }
            Ok(Event::End(_)) => {
                scope.leave();
                let closed = open.pop().ok_or_else(|| parse_err("unexpected end tag"))?;
                match open.last_mut() {
                    Some(parent) => parent.children.push(closed),
                    None => return Ok(closed),
                }
            }
            Ok(Event::Text(ref t)) => {
                let text = unescape_text(t).map_err(|e| parse_err(e.to_string()))?;
                if let Some(element) = open.last_mut() {
                    element.text.push_str(&text);
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let text = resolve_entity_ref(r)?;
                if let Some(element) = open.last_mut() {
                    element.text.push_str(&text);
                }
            }
            Ok(_) => {
                return Err(parse_err(
                    "only elements and text are allowed in this element",
                ));
            }
            Err(e) => return Err(parse_err(format!("XML scan error: {e}"))),
        }
        buf.clear();
    }
    Err(parse_err("XML element holds too much content"))
}

pub fn root_attr(xml: &[u8], name: &str) -> Result<Option<String>, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    let mut buf = Vec::new();
    match reader.read_event_into(&mut buf) {
        Ok(Event::Start(ref e) | Event::Empty(ref e)) => Ok(attr(e, name)),
        _ => Err(parse_err("no root element")),
    }
}

pub struct ChildElement {
    pub namespace: Option<Vec<u8>>,
    pub local_name: Vec<u8>,
    pub range: (usize, usize),
    pub text: String,
}

pub fn child_elements(
    xml: &[u8],
    inherited: &Namespaces,
) -> Result<Vec<ChildElement>, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    let cfg = reader.config_mut();
    cfg.expand_empty_elements = false;
    cfg.trim_text(false);

    let mut scope = NsScope::new(inherited);
    let mut buf = Vec::new();
    let mut depth: usize = 0;
    let mut children: Vec<ChildElement> = Vec::new();
    let mut event_count: usize = 0;

    loop {
        let pos_before = byte_offset(&reader);
        event_count += 1;
        if event_count > crate::abuse::MAX_SAML_XML_EVENTS {
            return Err(parse_err("XML document exceeds maximum element limit"));
        }
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                depth += 1;
                scope.enter(e)?;
                if depth == 2 {
                    children.push(ChildElement {
                        namespace: element_namespace(&scope, e).map(<[u8]>::to_vec),
                        local_name: e.local_name().as_ref().to_vec(),
                        range: (pos_before, pos_before),
                        text: String::new(),
                    });
                }
            }
            Ok(Event::Empty(ref e)) => {
                scope.enter(e)?;
                if depth + 1 == 2 {
                    children.push(ChildElement {
                        namespace: element_namespace(&scope, e).map(<[u8]>::to_vec),
                        local_name: e.local_name().as_ref().to_vec(),
                        range: (pos_before, byte_offset(&reader)),
                        text: String::new(),
                    });
                }
                scope.leave();
            }
            Ok(Event::End(_)) => {
                if depth == 2 {
                    if let Some(child) = children.last_mut() {
                        child.range.1 = byte_offset(&reader);
                    }
                }
                scope.leave();
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Text(ref t)) if depth == 2 => {
                let text = unescape_text(t).map_err(|e| parse_err(e.to_string()))?;
                if let Some(child) = children.last_mut() {
                    child.text.push_str(&text);
                }
            }
            Ok(Event::GeneralRef(ref r)) if depth == 2 => {
                let text = resolve_entity_ref(r)?;
                if let Some(child) = children.last_mut() {
                    child.text.push_str(&text);
                }
            }
            Ok(Event::DocType(_)) => {
                return Err(parse_err("DOCTYPE declarations are rejected"));
            }
            Ok(Event::Eof) => return Ok(children),
            Err(e) => return Err(parse_err(format!("XML scan error: {e}"))),
            _ => {}
        }
        buf.clear();
    }
}

pub enum XmlStep<'a> {
    Open {
        element: ElementRef<'a>,
        depth: usize,
    },
    Text {
        text: &'a str,
        depth: usize,
    },
    Close {
        depth: usize,
    },
}

pub fn walk_outside_signatures<F>(xml: &[u8], mut visit: F) -> Result<(), IdentityError>
where
    F: FnMut(XmlStep<'_>) -> Result<(), IdentityError>,
{
    let mut reader = Reader::from_reader(xml);
    let cfg = reader.config_mut();
    cfg.expand_empty_elements = false;
    cfg.trim_text(false);

    let mut scope = NsScope::new(&Namespaces::new());
    let mut buf = Vec::new();
    let mut depth: usize = 0;
    let mut skipping: Option<usize> = None;
    let mut root_seen = false;
    let mut event_count: usize = 0;

    loop {
        event_count += 1;
        if event_count > crate::abuse::MAX_SAML_XML_EVENTS {
            return Err(parse_err("XML document exceeds maximum element limit"));
        }
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                if depth == 0 {
                    if root_seen {
                        return Err(parse_err("XML document has more than one root element"));
                    }
                    root_seen = true;
                }
                depth += 1;
                scope.enter(e)?;
                if skipping.is_none() {
                    if scope.is(e, ns::DS, "Signature") {
                        skipping = Some(depth);
                    } else {
                        let element = ElementRef {
                            start: e,
                            namespace: element_namespace(&scope, e),
                        };
                        visit(XmlStep::Open { element, depth })?;
                    }
                }
            }
            Ok(Event::Empty(ref e)) => {
                if depth == 0 {
                    if root_seen {
                        return Err(parse_err("XML document has more than one root element"));
                    }
                    root_seen = true;
                }
                scope.enter(e)?;
                if skipping.is_none() && !scope.is(e, ns::DS, "Signature") {
                    let element = ElementRef {
                        start: e,
                        namespace: element_namespace(&scope, e),
                    };
                    visit(XmlStep::Open {
                        element,
                        depth: depth + 1,
                    })?;
                    visit(XmlStep::Close { depth: depth + 1 })?;
                }
                scope.leave();
            }
            Ok(Event::End(_)) => {
                match skipping {
                    Some(d) if d == depth => skipping = None,
                    Some(_) => {}
                    None => visit(XmlStep::Close { depth })?,
                }
                scope.leave();
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Text(ref t)) => {
                if skipping.is_none() {
                    let text = unescape_text(t).map_err(|e| parse_err(e.to_string()))?;
                    visit(XmlStep::Text { text: &text, depth })?;
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if skipping.is_none() {
                    let text = resolve_entity_ref(r)?;
                    visit(XmlStep::Text { text: &text, depth })?;
                }
            }
            Ok(Event::CData(ref c)) => {
                if skipping.is_none() {
                    let text = std::str::from_utf8(c.as_ref())
                        .map_err(|e| parse_err(format!("CDATA not UTF-8: {e}")))?;
                    visit(XmlStep::Text { text, depth })?;
                }
            }
            Ok(Event::DocType(_)) => {
                return Err(parse_err("DOCTYPE declarations are rejected"));
            }
            Ok(Event::Eof) => return Ok(()),
            Err(e) => return Err(parse_err(format!("XML read error: {e}"))),
            Ok(_) => {}
        }
        buf.clear();
    }
}

fn id_match(e: &BytesStart<'_>, id_attr: Option<&str>) -> bool {
    match id_attr {
        None => true,
        Some(expected) => {
            attr(e, "ID").as_deref() == Some(expected) || attr(e, "Id").as_deref() == Some(expected)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DS_NS: &str = r#"xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#;

    fn placement(xml: &str) -> Result<(), IdentityError> {
        check_signature_placement(xml.as_bytes())
    }

    #[test]
    fn signature_placement_allows_one_under_response_and_one_under_assertion() {
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="{}" xmlns:saml="{}" {DS_NS}><ds:Signature/><saml:Assertion><ds:Signature><ds:SignedInfo/></ds:Signature></saml:Assertion></samlp:Response>"#,
            ns::SAMLP,
            ns::SAML
        );
        placement(&xml).expect("the two profile positions are allowed");
    }

    #[test]
    fn signature_placement_refuses_a_self_closing_stray_signature() {
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="{}" {DS_NS}><samlp:Status><ds:Signature/></samlp:Status></samlp:Response>"#,
            ns::SAMLP
        );
        assert!(matches!(
            placement(&xml),
            Err(IdentityError::Saml(SamlError::Signature))
        ));
    }

    #[test]
    fn signature_placement_refuses_two_under_one_parent_and_one_inside_another() {
        let two = format!(
            r#"<samlp:Response xmlns:samlp="{}" {DS_NS}><ds:Signature/><ds:Signature/></samlp:Response>"#,
            ns::SAMLP
        );
        let nested = format!(
            r#"<samlp:Response xmlns:samlp="{}" {DS_NS}><ds:Signature><ds:KeyInfo><ds:Signature/></ds:KeyInfo></ds:Signature></samlp:Response>"#,
            ns::SAMLP
        );
        for xml in [two, nested] {
            assert!(
                matches!(
                    placement(&xml),
                    Err(IdentityError::Saml(SamlError::Signature))
                ),
                "{xml}"
            );
        }
    }

    #[test]
    fn signature_placement_refuses_a_signature_on_a_nested_response() {
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="{}" {DS_NS}><samlp:Response><ds:Signature/></samlp:Response></samlp:Response>"#,
            ns::SAMLP
        );
        assert!(matches!(
            placement(&xml),
            Err(IdentityError::Saml(SamlError::Signature))
        ));
    }

    #[test]
    fn escape_text_covers_gt_lt_amp_cr() {
        assert_eq!(escape_text("a<b>&c\r"), "a&lt;b&gt;&amp;c&#xD;");
    }

    #[test]
    fn escape_attr_covers_whitespace_quote() {
        assert_eq!(escape_attr("\"\t\n\r<&"), "&quot;&#x9;&#xA;&#xD;&lt;&amp;");
    }

    const NESTED: &[u8] = br#"<Root><Mid><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">deep</ds:Signature></Mid></Root>"#;
    const DIRECT: &[u8] = br#"<Root><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">shallow</ds:Signature><Mid/></Root>"#;

    #[test]
    fn find_child_element_range_ignores_a_nested_match() {
        let found =
            find_child_element_range(NESTED, ns::DS, "Signature").expect("well-formed input");
        assert!(
            found.is_none(),
            "a grandchild must not be reported as a direct child"
        );
    }

    #[test]
    fn find_child_element_range_finds_a_direct_child() {
        let (start, end) = find_child_element_range(DIRECT, ns::DS, "Signature")
            .expect("well-formed input")
            .expect("the direct-child signature must be found");
        let slice = std::str::from_utf8(&DIRECT[start..end]).expect("utf8");
        assert!(slice.contains("shallow"), "wrong range returned: {slice}");
        assert!(
            slice.ends_with("</ds:Signature>"),
            "range not closed: {slice}"
        );
    }

    fn walk(xml: &[u8]) -> Result<Vec<(char, usize, String)>, IdentityError> {
        let mut out = Vec::new();
        walk_outside_signatures(xml, |step| {
            out.push(match step {
                XmlStep::Open { element, depth } => (
                    'o',
                    depth,
                    String::from_utf8_lossy(element.local_name()).into_owned(),
                ),
                XmlStep::Text { text, depth } => ('t', depth, text.to_string()),
                XmlStep::Close { depth } => ('c', depth, String::new()),
            });
            Ok(())
        })?;
        Ok(out)
    }

    #[test]
    fn walk_outside_signatures_skips_every_signature_subtree() {
        let xml = br#"<R xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature><N>hidden</N></ds:Signature><A><ds:Signature><N>deep</N></ds:Signature><N>seen &amp; kept</N></A><ds:Signature/></R>"#;
        let steps = walk(xml).expect("walk");
        let names: Vec<&str> = steps
            .iter()
            .filter(|s| s.0 == 'o')
            .map(|s| s.2.as_str())
            .collect();
        assert_eq!(names, ["R", "A", "N"]);
        let text: String = steps
            .iter()
            .filter(|s| s.0 == 't')
            .map(|s| s.2.as_str())
            .collect();
        assert_eq!(text, "seen & kept");
        assert!(
            steps.contains(&('o', 3, "N".to_string())),
            "depth tracking broke after a skipped subtree: {steps:?}"
        );
    }

    #[test]
    fn walk_outside_signatures_rejects_a_second_root() {
        let err = walk(b"<A/><B/>").expect_err("two roots must be rejected");
        assert!(matches!(err, IdentityError::Saml(SamlError::Parse { .. })));
    }

    #[test]
    fn walk_outside_signatures_rejects_doctype() {
        let err = walk(b"<!DOCTYPE a []><a/>").expect_err("DOCTYPE must be rejected");
        assert!(matches!(err, IdentityError::Saml(SamlError::Parse { .. })));
    }

    #[test]
    fn count_child_elements_counts_direct_children_only() {
        let xml = br#"<Root><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/><Mid><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></Mid><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">x</ds:Signature></Root>"#;
        assert_eq!(
            count_child_elements(xml, &Namespaces::new(), ns::DS, "Signature").expect("count"),
            2
        );
        assert_eq!(
            count_child_elements(DIRECT, &Namespaces::new(), ns::DS, "Signature").expect("count"),
            1
        );
        assert_eq!(
            count_child_elements(NESTED, &Namespaces::new(), ns::DS, "Signature").expect("count"),
            0
        );
    }

    #[test]
    fn ds_prefix_bound_elsewhere_is_not_a_signature() {
        let xml = br#"<R xmlns:ds="urn:not-dsig"><ds:Signature/></R>"#;
        let found = find_child_element_range(xml, ns::DS, "Signature").expect("scan");
        assert!(found.is_none(), "prefix `ds` matched without the DSIG URI");
    }

    #[test]
    fn any_prefix_bound_to_dsig_on_an_ancestor_is_a_signature() {
        let xml = br#"<R xmlns:x="http://www.w3.org/2000/09/xmldsig#"><x:Signature/></R>"#;
        let found = find_child_element_range(xml, ns::DS, "Signature").expect("scan");
        assert!(
            found.is_some(),
            "a DSIG-bound prefix declared on an ancestor was missed"
        );
    }

    #[test]
    fn inherited_default_namespace_is_resolved() {
        let xml = br#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>x</SignedInfo></Signature>"#;
        let found = find_child_element_range(xml, ns::DS, "SignedInfo").expect("scan");
        assert!(
            found.is_some(),
            "an inherited default namespace was not applied"
        );
    }

    #[test]
    fn unbound_prefix_matches_nothing() {
        let xml = br"<R><ds:Signature>x</ds:Signature></R>";
        let found = find_child_element_range(xml, ns::DS, "Signature").expect("scan");
        assert!(
            found.is_none(),
            "an unbound `ds:` prefix was treated as DSIG"
        );
    }

    #[test]
    fn find_element_range_still_matches_at_any_depth() {
        let found = find_element_range(NESTED, ns::DS, "Signature", None)
            .expect("well-formed input")
            .expect("the unconstrained scanner must still find a nested match");
        let slice = std::str::from_utf8(&NESTED[found.0..found.1]).expect("utf8");
        assert!(slice.contains("deep"), "wrong range returned: {slice}");
    }
}
