use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use std::collections::BTreeMap;

use super::xml::{
    byte_offset, escape_attr, escape_text, ns, parse_err, resolve_entity_ref, unescape_attr_value,
    unescape_text,
};
use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopedSignature {
    Keep,
    RemoveAt(usize),
}

pub fn canonicalize(xml: &[u8], enveloped: EnvelopedSignature) -> Result<Vec<u8>, IdentityError> {
    canonicalize_with_inherited(xml, enveloped, &BTreeMap::new())
}

pub fn canonicalize_with_inherited(
    xml: &[u8],
    enveloped: EnvelopedSignature,
    declared_inherited: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<Vec<u8>, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    let cfg = reader.config_mut();
    cfg.expand_empty_elements = false;
    cfg.trim_text(false);
    let mut buf = Vec::new();
    let mut state = C14nState {
        out: Vec::with_capacity(xml.len()),
        emitted_stack: vec![BTreeMap::new()],
        declared_stack: vec![declared_inherited.clone()],
        skip_depth: None,
        depth: 0,
        remove_at: match enveloped {
            EnvelopedSignature::Keep => None,
            EnvelopedSignature::RemoveAt(offset) => Some(offset),
        },
        removed: false,
    };
    loop {
        let pos_before = byte_offset(&reader);
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => state.start(&e, pos_before)?,
            Ok(Event::Empty(e)) => state.empty(&e, pos_before)?,
            Ok(Event::End(e)) => state.end(e.name().as_ref()),
            Ok(Event::Text(t)) => {
                if state.skip_depth.is_none() {
                    let raw = unescape_text(&t).map_err(|e| parse_err(e.to_string()))?;
                    state.push_text(raw.as_ref());
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if state.skip_depth.is_none() {
                    let resolved = resolve_entity_ref(&r)?;
                    state.push_text(&resolved);
                }
            }
            Ok(Event::CData(c)) => {
                if state.skip_depth.is_none() {
                    let s =
                        std::str::from_utf8(c.as_ref()).map_err(|e| parse_err(e.to_string()))?;
                    state.push_text(s);
                }
            }
            Ok(Event::Eof) => break,
            Ok(Event::Comment(_) | Event::Decl(_) | Event::PI(_)) => {}
            Ok(Event::DocType(_)) => {
                return Err(IdentityError::Saml(SamlError::UnsupportedAlgorithm));
            }
            Err(e) => return Err(parse_err(format!("c14n parse error: {e}"))),
        }
        buf.clear();
    }

    if state.remove_at.is_some() && !state.removed {
        return Err(IdentityError::Saml(SamlError::Signature));
    }
    Ok(state.out)
}

struct C14nState {
    out: Vec<u8>,
    emitted_stack: Vec<BTreeMap<Vec<u8>, Vec<u8>>>,
    declared_stack: Vec<BTreeMap<Vec<u8>, Vec<u8>>>,
    skip_depth: Option<i32>,
    depth: i32,
    remove_at: Option<usize>,
    removed: bool,
}

impl C14nState {
    fn start(&mut self, e: &BytesStart<'_>, pos_before: usize) -> Result<(), IdentityError> {
        self.depth += 1;
        if let Some(d) = self.skip_depth {
            if self.depth > d {
                self.emitted_stack
                    .push(self.emitted_stack.last().cloned().unwrap_or_default());
                self.declared_stack
                    .push(self.declared_stack.last().cloned().unwrap_or_default());
                return Ok(());
            }
        }

        let (is_signature, rendered) =
            process_start(e, &mut self.emitted_stack, &mut self.declared_stack, false)?;
        if self.depth == 2 && self.remove_at == Some(pos_before) {
            if !is_signature {
                return Err(IdentityError::Saml(SamlError::Signature));
            }
            self.skip_depth = Some(self.depth);
            self.removed = true;
        } else {
            self.out.extend_from_slice(rendered.as_bytes());
        }
        Ok(())
    }

    fn empty(&mut self, e: &BytesStart<'_>, pos_before: usize) -> Result<(), IdentityError> {
        self.depth += 1;
        if let Some(d) = self.skip_depth {
            if self.depth > d {
                self.depth -= 1;
                return Ok(());
            }
        }
        let (is_signature, rendered) =
            process_start(e, &mut self.emitted_stack, &mut self.declared_stack, true)?;
        if self.depth == 2 && self.remove_at == Some(pos_before) {
            if !is_signature {
                return Err(IdentityError::Saml(SamlError::Signature));
            }
            self.removed = true;
        } else {
            self.out.extend_from_slice(rendered.as_bytes());
        }
        self.emitted_stack.pop();
        self.declared_stack.pop();
        self.depth -= 1;
        Ok(())
    }

    fn end(&mut self, name: &[u8]) {
        if let Some(d) = self.skip_depth {
            if self.depth == d {
                self.skip_depth = None;
                self.emitted_stack.pop();
                self.declared_stack.pop();
                self.depth -= 1;
                return;
            }
            if self.depth > d {
                self.emitted_stack.pop();
                self.declared_stack.pop();
                self.depth -= 1;
                return;
            }
        }
        self.out.push(b'<');
        self.out.push(b'/');
        self.out.extend_from_slice(name);
        self.out.push(b'>');
        self.emitted_stack.pop();
        self.declared_stack.pop();
        self.depth -= 1;
    }

    fn push_text(&mut self, text: &str) {
        let escaped = escape_text(text);
        self.out.extend_from_slice(escaped.as_bytes());
    }
}

fn process_start(
    start: &BytesStart<'_>,
    emitted_stack: &mut Vec<BTreeMap<Vec<u8>, Vec<u8>>>,
    declared_stack: &mut Vec<BTreeMap<Vec<u8>, Vec<u8>>>,
    self_closing: bool,
) -> Result<(bool, String), IdentityError> {
    let emitted_parent = emitted_stack.last().cloned().unwrap_or_default();
    let declared_parent = declared_stack.last().cloned().unwrap_or_default();

    let (source_ns, mut regular_attrs) = split_namespace_attrs(start, declared_parent)?;

    let name = start.name();
    let name_bytes = name.as_ref();
    let elem_prefix: Vec<u8> = match name_bytes.iter().position(|&b| b == b':') {
        Some(i) => name_bytes[..i].to_vec(),
        None => Vec::new(),
    };

    let visible = visible_namespaces(&source_ns, &elem_prefix, &regular_attrs);

    let mut emitted_decls: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (pfx, uri) in &visible {
        if emitted_parent.get(pfx) != Some(uri) {
            emitted_decls.push((pfx.clone(), uri.clone()));
        }
    }

    declared_stack.push(source_ns.clone());

    let mut emitted_here = emitted_parent.clone();
    for (pfx, uri) in &emitted_decls {
        emitted_here.insert(pfx.clone(), uri.clone());
    }
    emitted_stack.push(emitted_here);
    emitted_decls.sort_by(|a, b| match (a.0.is_empty(), b.0.is_empty()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.0.cmp(&b.0),
    });

    regular_attrs.sort_by(|a, b| a.0.cmp(&b.0));

    let out = render_start_tag(name_bytes, &emitted_decls, &regular_attrs, self_closing)?;

    let is_signature = match (elem_prefix.as_slice(), source_ns.get(&elem_prefix)) {
        (p, Some(uri)) if uri.as_slice() == ns::DS.as_bytes() => {
            let local = if p.is_empty() {
                name_bytes
            } else {
                &name_bytes[p.len() + 1..]
            };
            local == b"Signature"
        }
        _ => false,
    };

    Ok((is_signature, out))
}

type NamespacesAndAttrs = (BTreeMap<Vec<u8>, Vec<u8>>, Vec<(Vec<u8>, Vec<u8>)>);

fn split_namespace_attrs(
    start: &BytesStart<'_>,
    declared_parent: BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<NamespacesAndAttrs, IdentityError> {
    let mut source_ns: BTreeMap<Vec<u8>, Vec<u8>> = declared_parent;
    let mut regular_attrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    for a in start.attributes().with_checks(false) {
        let a = a.map_err(|e| parse_err(format!("bad attribute: {e}")))?;
        let key = a.key.as_ref().to_vec();
        let val = unescape_attr_value(&a)?.into_bytes();
        if key == b"xmlns" || key.starts_with(b"xmlns:") {
            let prefix = if key == b"xmlns" {
                Vec::new()
            } else {
                key[6..].to_vec()
            };
            source_ns.insert(prefix, val);
        } else {
            regular_attrs.push((key, val));
        }
    }
    Ok((source_ns, regular_attrs))
}

fn visible_namespaces(
    source_ns: &BTreeMap<Vec<u8>, Vec<u8>>,
    elem_prefix: &[u8],
    regular_attrs: &[(Vec<u8>, Vec<u8>)],
) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut visible: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    if let Some(uri) = source_ns.get(elem_prefix) {
        visible.insert(elem_prefix.to_vec(), uri.clone());
    }
    for (k, _) in regular_attrs {
        if let Some(i) = k.iter().position(|&b| b == b':') {
            let pfx = k[..i].to_vec();
            if pfx == b"xml" {
                continue;
            }
            if let Some(uri) = source_ns.get(&pfx) {
                visible.insert(pfx, uri.clone());
            }
        }
    }
    visible
}

fn render_start_tag(
    name_bytes: &[u8],
    emitted_decls: &[(Vec<u8>, Vec<u8>)],
    regular_attrs: &[(Vec<u8>, Vec<u8>)],
    self_closing: bool,
) -> Result<String, IdentityError> {
    let mut out = String::new();
    out.push('<');
    out.push_str(std::str::from_utf8(name_bytes).map_err(|e| parse_err(e.to_string()))?);

    for (pfx, uri) in emitted_decls {
        out.push(' ');
        if pfx.is_empty() {
            out.push_str("xmlns=\"");
        } else {
            out.push_str("xmlns:");
            out.push_str(std::str::from_utf8(pfx).map_err(|e| parse_err(e.to_string()))?);
            out.push_str("=\"");
        }
        out.push_str(&escape_attr(
            std::str::from_utf8(uri).map_err(|e| parse_err(e.to_string()))?,
        ));
        out.push('"');
    }
    for (k, v) in regular_attrs {
        out.push(' ');
        out.push_str(std::str::from_utf8(k).map_err(|e| parse_err(e.to_string()))?);
        out.push_str("=\"");
        out.push_str(&escape_attr(
            std::str::from_utf8(v).map_err(|e| parse_err(e.to_string()))?,
        ));
        out.push('"');
    }

    if self_closing {
        out.push('>');
        out.push_str("</");
        out.push_str(std::str::from_utf8(name_bytes).map_err(|e| parse_err(e.to_string()))?);
        out.push('>');
    } else {
        out.push('>');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canon_preserves_simple_element() {
        let xml = br#"<root xmlns="http://example.com/ns">hello</root>"#;
        let out = canonicalize(xml, EnvelopedSignature::Keep).expect("canon");
        let s = std::str::from_utf8(&out).expect("utf8");
        assert_eq!(s, r#"<root xmlns="http://example.com/ns">hello</root>"#);
    }

    #[test]
    fn canon_sorts_attributes() {
        let xml = br#"<root z="1" a="2" m="3"/>"#;
        let out = canonicalize(xml, EnvelopedSignature::Keep).expect("canon");
        let s = std::str::from_utf8(&out).expect("utf8");
        assert_eq!(s, r#"<root a="2" m="3" z="1"></root>"#);
    }

    #[test]
    fn canon_escapes_text() {
        let xml = br"<root>a&amp;b&lt;c</root>";
        let out = canonicalize(xml, EnvelopedSignature::Keep).expect("canon");
        let s = std::str::from_utf8(&out).expect("utf8");
        assert_eq!(s, r"<root>a&amp;b&lt;c</root>");
    }

    fn offset_of(xml: &[u8], needle: &str, nth: usize) -> usize {
        let s = std::str::from_utf8(xml).expect("utf8");
        s.match_indices(needle)
            .nth(nth)
            .unwrap_or_else(|| panic!("occurrence {nth} of {needle:?} not present"))
            .0
    }

    const ONE_SIGNATURE: &[u8] = br#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><Issuer>x</Issuer><ds:Signature><ds:SignedInfo></ds:SignedInfo></ds:Signature><Status/></Response>"#;

    #[test]
    fn canon_strips_envelope_signature() {
        let at = offset_of(ONE_SIGNATURE, "<ds:Signature", 0);
        let out = canonicalize(ONE_SIGNATURE, EnvelopedSignature::RemoveAt(at)).expect("canon");
        let s = std::str::from_utf8(&out).expect("utf8");
        assert!(
            !s.contains("Signature"),
            "signature should be stripped: {s}"
        );
        assert!(s.contains("Issuer"));
        assert!(s.contains("Status"));
    }

    #[test]
    fn canon_keep_leaves_a_signature_in_place() {
        let out = canonicalize(ONE_SIGNATURE, EnvelopedSignature::Keep).expect("canon");
        let s = std::str::from_utf8(&out).expect("utf8");
        assert!(s.contains("<ds:Signature"), "Keep must not strip: {s}");
    }

    #[test]
    fn canon_removes_only_the_named_signature() {
        let xml = br#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="a1"><ds:Signature><ds:SignedInfo>real</ds:SignedInfo></ds:Signature><Subject>mallory</Subject><ds:Signature><Subject>ceo</Subject></ds:Signature></Assertion>"#;
        let at = offset_of(xml, "<ds:Signature", 0);
        let out = canonicalize(xml, EnvelopedSignature::RemoveAt(at)).expect("canon");
        let s = std::str::from_utf8(&out).expect("utf8");
        assert!(
            !s.contains("real"),
            "the named signature must be removed: {s}"
        );
        assert!(
            s.contains("<Subject>ceo</Subject>"),
            "a second signature must stay covered by the digest: {s}"
        );
    }

    #[test]
    fn canon_removal_follows_the_offset_not_the_position() {
        let xml = br#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="a1"><ds:Signature>first</ds:Signature><Subject>s</Subject><ds:Signature>second</ds:Signature></Assertion>"#;
        let at = offset_of(xml, "<ds:Signature", 1);
        let out = canonicalize(xml, EnvelopedSignature::RemoveAt(at)).expect("canon");
        let s = std::str::from_utf8(&out).expect("utf8");
        assert!(s.contains("first") && !s.contains("second"), "{s}");
    }

    #[test]
    fn canon_refuses_an_offset_that_is_not_a_signature() {
        let at = offset_of(ONE_SIGNATURE, "<Issuer", 0);
        let err = canonicalize(ONE_SIGNATURE, EnvelopedSignature::RemoveAt(at))
            .expect_err("an offset naming <Issuer> must be refused");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::Signature)),
            "wrong error: {err:?}"
        );
    }

    #[test]
    fn canon_refuses_an_offset_that_matches_nothing() {
        let at = offset_of(ONE_SIGNATURE, "<ds:Signature", 0) + 1;
        let err = canonicalize(ONE_SIGNATURE, EnvelopedSignature::RemoveAt(at))
            .expect_err("an offset inside a tag must be refused");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::Signature)),
            "wrong error: {err:?}"
        );
    }

    #[test]
    fn canon_refuses_an_offset_naming_a_nested_signature() {
        let xml = br#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><Wrap><ds:Signature>deep</ds:Signature></Wrap></Response>"#;
        let at = offset_of(xml, "<ds:Signature", 0);
        let err = canonicalize(xml, EnvelopedSignature::RemoveAt(at))
            .expect_err("a nested signature is not the enveloped one");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::Signature)),
            "wrong error: {err:?}"
        );
    }
}
