use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use std::collections::BTreeMap;

use super::xml::{
    escape_attr, escape_text, ns, parse_err, resolve_entity_ref, unescape_attr_value, unescape_text,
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

#[allow(clippy::too_many_lines)]
pub fn canonicalize_with_inherited(
    xml: &[u8],
    enveloped: EnvelopedSignature,
    declared_inherited: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<Vec<u8>, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    let cfg = reader.config_mut();
    cfg.expand_empty_elements = false;
    cfg.trim_text(false);

    let mut out: Vec<u8> = Vec::with_capacity(xml.len());
    let mut buf = Vec::new();
    let mut emitted_stack: Vec<BTreeMap<Vec<u8>, Vec<u8>>> = vec![BTreeMap::new()];
    let mut declared_stack: Vec<BTreeMap<Vec<u8>, Vec<u8>>> = vec![declared_inherited.clone()];
    let mut skip_depth: Option<i32> = None;
    let mut depth: i32 = 0;
    let remove_at = match enveloped {
        EnvelopedSignature::Keep => None,
        EnvelopedSignature::RemoveAt(offset) => Some(offset),
    };
    let mut removed = false;
    loop {
        let pos_before = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                depth += 1;
                if let Some(d) = skip_depth {
                    if depth > d {
                        emitted_stack.push(emitted_stack.last().cloned().unwrap_or_default());
                        declared_stack.push(declared_stack.last().cloned().unwrap_or_default());
                        buf.clear();
                        continue;
                    }
                }

                let (is_signature, rendered) =
                    process_start(&e, &mut emitted_stack, &mut declared_stack, false)?;
                if depth == 2 && remove_at == Some(pos_before) {
                    if !is_signature {
                        return Err(IdentityError::Saml(SamlError::Signature));
                    }
                    skip_depth = Some(depth);
                    removed = true;
                } else {
                    out.extend_from_slice(rendered.as_bytes());
                }
            }
            Ok(Event::Empty(e)) => {
                depth += 1;
                if let Some(d) = skip_depth {
                    if depth > d {
                        buf.clear();
                        depth -= 1;
                        continue;
                    }
                }
                let (is_signature, rendered) =
                    process_start(&e, &mut emitted_stack, &mut declared_stack, true)?;
                if depth == 2 && remove_at == Some(pos_before) {
                    if !is_signature {
                        return Err(IdentityError::Saml(SamlError::Signature));
                    }
                    removed = true;
                } else {
                    out.extend_from_slice(rendered.as_bytes());
                }
                emitted_stack.pop();
                declared_stack.pop();
                depth -= 1;
            }
            Ok(Event::End(e)) => {
                if let Some(d) = skip_depth {
                    if depth == d {
                        skip_depth = None;
                        emitted_stack.pop();
                        declared_stack.pop();
                        depth -= 1;
                        buf.clear();
                        continue;
                    }
                    if depth > d {
                        emitted_stack.pop();
                        declared_stack.pop();
                        depth -= 1;
                        buf.clear();
                        continue;
                    }
                }
                out.push(b'<');
                out.push(b'/');
                out.extend_from_slice(e.name().as_ref());
                out.push(b'>');
                emitted_stack.pop();
                declared_stack.pop();
                depth -= 1;
            }
            Ok(Event::Text(t)) => {
                if skip_depth.is_some() {
                    buf.clear();
                    continue;
                }
                let raw = unescape_text(&t).map_err(|e| parse_err(e.to_string()))?;
                let escaped = escape_text(raw.as_ref());
                out.extend_from_slice(escaped.as_bytes());
            }
            Ok(Event::GeneralRef(r)) => {
                if skip_depth.is_some() {
                    buf.clear();
                    continue;
                }
                let resolved = resolve_entity_ref(&r)?;
                let escaped = escape_text(&resolved);
                out.extend_from_slice(escaped.as_bytes());
            }
            Ok(Event::CData(c)) => {
                if skip_depth.is_some() {
                    buf.clear();
                    continue;
                }
                let s = std::str::from_utf8(c.as_ref()).map_err(|e| parse_err(e.to_string()))?;
                let escaped = escape_text(s);
                out.extend_from_slice(escaped.as_bytes());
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

    if remove_at.is_some() && !removed {
        return Err(IdentityError::Saml(SamlError::Signature));
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
fn process_start(
    start: &BytesStart<'_>,
    emitted_stack: &mut Vec<BTreeMap<Vec<u8>, Vec<u8>>>,
    declared_stack: &mut Vec<BTreeMap<Vec<u8>, Vec<u8>>>,
    self_closing: bool,
) -> Result<(bool, String), IdentityError> {
    let emitted_parent = emitted_stack.last().cloned().unwrap_or_default();
    let declared_parent = declared_stack.last().cloned().unwrap_or_default();

    let mut source_ns: BTreeMap<Vec<u8>, Vec<u8>> = declared_parent.clone();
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

    let name = start.name();
    let name_bytes = name.as_ref();
    let elem_prefix: Vec<u8> = match name_bytes.iter().position(|&b| b == b':') {
        Some(i) => name_bytes[..i].to_vec(),
        None => Vec::new(),
    };

    let mut visible: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    if let Some(uri) = source_ns.get(&elem_prefix) {
        visible.insert(elem_prefix.clone(), uri.clone());
    }
    for (k, _) in &regular_attrs {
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

    let mut out = String::new();
    out.push('<');
    out.push_str(std::str::from_utf8(name_bytes).map_err(|e| parse_err(e.to_string()))?);

    for (pfx, uri) in &emitted_decls {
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
    for (k, v) in &regular_attrs {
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
