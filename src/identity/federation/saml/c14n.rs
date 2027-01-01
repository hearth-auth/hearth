use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use std::collections::BTreeSet;

use super::xml::{
    byte_offset, declared_prefix, escape_attr, escape_text, local_part_of, ns, parse_err,
    prefix_of, resolve_entity_ref, unescape_attr_value, unescape_text, Namespaces, NsScope,
};
use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopedSignature {
    Keep,
    RemoveAt(usize),
}

pub fn canonicalize(xml: &[u8], enveloped: EnvelopedSignature) -> Result<Vec<u8>, IdentityError> {
    canonicalize_in_scope(xml, enveloped, &Namespaces::new(), &BTreeSet::new())
}

pub fn canonicalize_in_scope(
    xml: &[u8],
    enveloped: EnvelopedSignature,
    inherited: &Namespaces,
    inclusive_prefixes: &BTreeSet<Vec<u8>>,
) -> Result<Vec<u8>, IdentityError> {
    let mut reader = Reader::from_reader(xml);
    let cfg = reader.config_mut();
    cfg.expand_empty_elements = false;
    cfg.trim_text(false);
    let mut buf = Vec::new();
    let mut state = C14nState {
        out: Vec::with_capacity(xml.len()),
        emitted: NsScope::new(&Namespaces::new()),
        declared: NsScope::new(inherited),
        inclusive_prefixes,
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
            Ok(Event::End(e)) => state.end(e.name().as_ref().as_bytes()),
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
                    state.push_text(&c);
                }
            }
            Ok(Event::Eof) => break,
            Ok(Event::PI(_)) => return Err(instruction_refused()),
            Ok(Event::Decl(_)) if state.depth > 0 => return Err(instruction_refused()),
            Ok(Event::Comment(_) | Event::Decl(_)) => {}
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

fn instruction_refused() -> IdentityError {
    parse_err("processing instructions are not allowed in signed content")
}

struct C14nState<'a> {
    out: Vec<u8>,
    emitted: NsScope,
    declared: NsScope,
    inclusive_prefixes: &'a BTreeSet<Vec<u8>>,
    skip_depth: Option<i32>,
    depth: i32,
    remove_at: Option<usize>,
    removed: bool,
}

impl C14nState<'_> {
    fn start(&mut self, e: &BytesStart<'_>, pos_before: usize) -> Result<(), IdentityError> {
        self.depth += 1;
        if let Some(d) = self.skip_depth {
            if self.depth > d {
                return Ok(());
            }
        }

        let (is_signature, rendered) = self.render_start(e, false)?;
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
        let (is_signature, rendered) = self.render_start(e, true)?;
        if self.depth == 2 && self.remove_at == Some(pos_before) {
            if !is_signature {
                return Err(IdentityError::Saml(SamlError::Signature));
            }
            self.removed = true;
        } else {
            self.out.extend_from_slice(rendered.as_bytes());
        }
        self.emitted.leave();
        self.declared.leave();
        self.depth -= 1;
        Ok(())
    }

    fn end(&mut self, name: &[u8]) {
        if let Some(d) = self.skip_depth {
            if self.depth == d {
                self.skip_depth = None;
                self.emitted.leave();
                self.declared.leave();
                self.depth -= 1;
                return;
            }
            if self.depth > d {
                self.depth -= 1;
                return;
            }
        }
        self.out.push(b'<');
        self.out.push(b'/');
        self.out.extend_from_slice(name);
        self.out.push(b'>');
        self.emitted.leave();
        self.declared.leave();
        self.depth -= 1;
    }

    fn render_start(
        &mut self,
        start: &BytesStart<'_>,
        self_closing: bool,
    ) -> Result<(bool, String), IdentityError> {
        self.declared.enter(start)?;
        self.emitted.open();

        let name = start.name();
        let name = name.as_ref().as_bytes();
        let mut rendered_prefixes = BTreeSet::from([prefix_of(name).to_vec()]);
        let mut attributes: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for a in start.attributes().with_checks(false) {
            let a = a.map_err(|e| parse_err(format!("bad attribute: {e}")))?;
            let key = a.key.as_ref().as_bytes();
            if declared_prefix(key).is_some() {
                continue;
            }
            let prefix = prefix_of(key);
            if !prefix.is_empty() {
                rendered_prefixes.insert(prefix.to_vec());
            }
            attributes.push((key.to_vec(), unescape_attr_value(&a)?.into_bytes()));
        }
        if !self.inclusive_prefixes.is_empty() {
            let in_scope = self.declared.current().into_keys();
            rendered_prefixes.extend(in_scope.filter(|p| self.inclusive_prefixes.contains(p)));
        }
        rendered_prefixes.remove(b"xml".as_slice());
        attributes.sort_by_cached_key(|(key, _)| {
            (self.attribute_namespace(key), local_part_of(key).to_vec())
        });

        let mut declarations: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for prefix in rendered_prefixes {
            let Some(uri) = self.declared.get(&prefix) else {
                continue;
            };
            if self.emitted.get(&prefix).unwrap_or_default() == uri {
                continue;
            }
            let uri = uri.to_vec();
            self.emitted.declare(&prefix, uri.clone())?;
            declarations.push((prefix, uri));
        }

        let is_signature = start.local_name().as_ref() == "Signature"
            && self.declared.get(prefix_of(name)) == Some(ns::DS.as_bytes());
        let tag = render_start_tag(name, &declarations, &attributes, self_closing)?;
        Ok((is_signature, tag))
    }

    fn attribute_namespace(&self, key: &[u8]) -> Vec<u8> {
        match prefix_of(key) {
            b"" => Vec::new(),
            b"xml" => b"http://www.w3.org/XML/1998/namespace".to_vec(),
            prefix => self.declared.get(prefix).unwrap_or_default().to_vec(),
        }
    }

    fn push_text(&mut self, text: &str) {
        let escaped = escape_text(text);
        self.out.extend_from_slice(escaped.as_bytes());
    }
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
    fn canon_sorts_attributes_by_namespace_then_name() {
        let xml = br#"<r xmlns:a="urn:z" xmlns:b="urn:y" a:k="1" b:k="2" z="3"/>"#;
        let out = canonicalize(xml, EnvelopedSignature::Keep).expect("c14n");
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            r#"<r xmlns:a="urn:z" xmlns:b="urn:y" z="3" b:k="2" a:k="1"></r>"#
        );
    }

    #[test]
    fn canon_sorts_attributes_of_two_prefixes_for_one_namespace_by_local_name() {
        let xml = br#"<r xmlns:a="urn:n" xmlns:b="urn:n" a:z="1" b:k="2"/>"#;
        let out = canonicalize(xml, EnvelopedSignature::Keep).expect("c14n");
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            r#"<r xmlns:a="urn:n" xmlns:b="urn:n" b:k="2" a:z="1"></r>"#
        );
    }

    #[test]
    fn canon_writes_an_empty_default_namespace_only_to_undo_one() {
        let xml = br#"<r xmlns=""><c xmlns="urn:c"><d xmlns=""/></c></r>"#;
        let out = canonicalize(xml, EnvelopedSignature::Keep).expect("c14n");
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            r#"<r><c xmlns="urn:c"><d xmlns=""></d></c></r>"#
        );
    }

    #[test]
    fn canon_writes_listed_prefixes_where_they_come_into_scope() {
        let xml = br#"<r><c xmlns:q="urn:2"><d/></c><e/></r>"#;
        let inherited = Namespaces::from([
            (b"q".to_vec(), b"urn:1".to_vec()),
            (Vec::new(), b"urn:d".to_vec()),
            (b"unlisted".to_vec(), b"urn:3".to_vec()),
        ]);
        let listed = BTreeSet::from([b"q".to_vec(), b"absent".to_vec()]);
        let out = canonicalize_in_scope(xml, EnvelopedSignature::Keep, &inherited, &listed)
            .expect("c14n");
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            r#"<r xmlns="urn:d" xmlns:q="urn:1"><c xmlns:q="urn:2"><d></d></c><e></e></r>"#
        );
    }

    #[test]
    fn canon_escapes_text() {
        let xml = br"<root>a&amp;b&lt;c</root>";
        let out = canonicalize(xml, EnvelopedSignature::Keep).expect("canon");
        let s = std::str::from_utf8(&out).expect("utf8");
        assert_eq!(s, r"<root>a&amp;b&lt;c</root>");
    }

    #[test]
    fn canon_writes_cdata_as_escaped_text() {
        let xml = b"<r>a<![CDATA[<b>&]]>c</r>";
        let out = canonicalize(xml, EnvelopedSignature::Keep).expect("canon");
        assert_eq!(out, b"<r>a&lt;b&gt;&amp;c</r>");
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
