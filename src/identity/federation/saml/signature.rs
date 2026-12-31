use aws_lc_rs::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use std::collections::BTreeSet;

use super::c14n::{canonicalize, canonicalize_in_scope, EnvelopedSignature};
use super::xml::{
    alg, child_elements, count_child_elements, escape_attr, find_child_element_range,
    find_child_element_range_in, find_element_range, in_scope_namespaces, ns, parse_err,
    read_small_element, root_attr, Element, Namespaces,
};
use crate::core::Timestamp;
use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;
use crate::identity::tokens::RsaSigningKey;

pub struct SignedElement {
    pub local_name: String,
    pub id: String,
    pub canonical: Vec<u8>,
}

pub fn sign_element(
    element_xml: &[u8],
    element_id: &str,
    key: &RsaSigningKey,
) -> Result<Vec<u8>, IdentityError> {
    if find_child_element_range(element_xml, ns::DS, "Signature")?.is_some() {
        return Err(parse_err(
            "element already carries an enveloped <ds:Signature>",
        ));
    }

    let canonical = canonicalize(element_xml, EnvelopedSignature::Keep)?;

    let mut hasher = Sha256::new();
    hasher.update(&canonical);
    let digest = hasher.finalize();
    let digest_b64 = B64.encode(digest);

    let signed_info = build_signed_info(element_id, &digest_b64);
    let canonical_si = canonicalize(signed_info.as_bytes(), EnvelopedSignature::Keep)?;

    let signature_bytes = key.sign(&canonical_si)?;
    let signature_b64 = B64.encode(&signature_bytes);

    let cert_b64 = B64.encode(key.cert_der());
    let signature_xml = build_signature_block(&signed_info, &signature_b64, &cert_b64);

    let open_end = element_xml
        .iter()
        .position(|&b| b == b'>')
        .ok_or_else(|| parse_err("no root tag close found"))?;

    let mut out = Vec::with_capacity(element_xml.len() + signature_xml.len());
    out.extend_from_slice(&element_xml[..=open_end]);
    out.extend_from_slice(signature_xml.as_bytes());
    out.extend_from_slice(&element_xml[open_end + 1..]);
    Ok(out)
}

fn build_signed_info(element_id: &str, digest_b64: &str) -> String {
    let uri = format!("#{}", escape_attr(element_id));
    format!(
        r#"<ds:SignedInfo xmlns:ds="{ds}"><ds:CanonicalizationMethod Algorithm="{c14n}"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="{sig}"></ds:SignatureMethod><ds:Reference URI="{uri}"><ds:Transforms><ds:Transform Algorithm="{env}"></ds:Transform><ds:Transform Algorithm="{c14n}"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="{dig}"></ds:DigestMethod><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"#,
        ds = ns::DS,
        c14n = alg::EXC_C14N,
        sig = alg::RSA_SHA256,
        env = alg::ENVELOPED,
        dig = alg::SHA256,
        uri = uri,
        digest = digest_b64,
    )
}

fn build_signature_block(signed_info: &str, signature_b64: &str, cert_b64: &str) -> String {
    format!(
        r#"<ds:Signature xmlns:ds="{ds}">{si}<ds:SignatureValue>{sv}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"#,
        ds = ns::DS,
        si = signed_info,
        sv = signature_b64,
        cert = cert_b64,
    )
}

pub fn verify_signed_element(
    full_xml: &[u8],
    local_name: &str,
    signing_cert_pem: &str,
) -> Result<SignedElement, IdentityError> {
    verify_signed_element_with_any(full_xml, local_name, &[signing_cert_pem])
}

pub fn verify_signed_element_with_any<S: AsRef<str>>(
    full_xml: &[u8],
    local_name: &str,
    signing_certs_pem: &[S],
) -> Result<SignedElement, IdentityError> {
    let range = find_element_range(full_xml, ns::SAMLP, local_name, None)?
        .or(find_element_range(full_xml, ns::SAML, local_name, None)?)
        .ok_or(IdentityError::Saml(SamlError::Signature))?;
    let element_bytes = &full_xml[range.0..range.1];

    let element_scope = in_scope_namespaces(full_xml, &Namespaces::new(), range.0)?;

    let SignatureFields {
        signature_start,
        signed_info,
        signed_info_scope,
        signature_value: signature_value_b64,
    } = extract_signature_fields(element_bytes, &element_scope)?;

    let canonical_si = canonicalize_in_scope(
        &signed_info,
        EnvelopedSignature::Keep,
        &signed_info_scope,
        &read_signed_info(&signed_info, &signed_info_scope)?.own_inclusive_prefixes,
    )?;
    let signed_info = read_signed_info(&canonical_si, &Namespaces::new())?;

    let sig_bytes = decode_base64_content(&signature_value_b64)
        .ok_or(IdentityError::Saml(SamlError::Signature))?;
    let mut first_unusable: Option<IdentityError> = None;
    let mut any_usable = false;
    let mut verified = false;
    for pem in signing_certs_pem {
        match parse_cert_public_key(pem.as_ref()) {
            Ok(key) => {
                any_usable = true;
                if key
                    .verify(&RSA_PKCS1_2048_8192_SHA256, &canonical_si, &sig_bytes)
                    .is_ok()
                {
                    verified = true;
                    break;
                }
            }
            Err(e) => {
                first_unusable.get_or_insert(e);
            }
        }
    }
    if !verified {
        return Err(match first_unusable {
            Some(e) if !any_usable => e,
            _ => IdentityError::Saml(SamlError::Signature),
        });
    }

    let canonical = canonicalize_in_scope(
        element_bytes,
        EnvelopedSignature::RemoveAt(signature_start),
        &element_scope,
        &signed_info.element_inclusive_prefixes,
    )?;
    if Sha256::digest(&canonical).as_slice() != signed_info.digest.as_slice() {
        return Err(IdentityError::Saml(SamlError::Signature));
    }
    let id = root_attr(&canonical, "ID")?
        .ok_or_else(|| parse_err("no ID attribute on signed element"))?;
    if signed_info.reference_uri != format!("#{id}") {
        return Err(IdentityError::Saml(SamlError::Signature));
    }

    Ok(SignedElement {
        local_name: local_name.to_string(),
        id,
        canonical,
    })
}

fn decode_base64_content(text: &str) -> Option<Vec<u8>> {
    let compact: String = text
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    B64.decode(compact).ok()
}

#[must_use]
pub fn split_pem_certificates(pem: &str) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(begin) = rest.find(BEGIN) {
        let block = &rest[begin..];
        let Some(end) = block.find(END) else {
            break;
        };
        let end = end + END.len();
        out.push(format!("{}\n", &block[..end]));
        rest = &block[end..];
    }
    if out.is_empty() {
        out.push(pem.to_string());
    }
    out
}

pub fn validate_idp_certificate_bundle(pem: &str) -> Result<usize, IdentityError> {
    let blocks = split_pem_certificates(pem);
    let total = blocks.len();
    for (i, block) in blocks.iter().enumerate() {
        parse_cert_public_key(block).map_err(|e| {
            let why = match e {
                IdentityError::Saml(SamlError::Parse { reason }) => reason,
                other => other.to_string(),
            };
            parse_err(format!("certificate {} of {total}: {why}", i + 1))
        })?;
    }
    Ok(total)
}

#[must_use]
pub fn certificate_ends(pem: &str) -> Vec<String> {
    let end = |block: &String| {
        let der = decode_pem(block)?;
        let (_, certificate) = x509_parser::parse_x509_certificate(&der).ok()?;
        let end = certificate.validity().not_after.to_datetime();
        Some(end.date().to_string())
    };
    split_pem_certificates(pem).iter().filter_map(end).collect()
}

const EXPIRY_NOTICE_SECS: i64 = 30 * 86_400;

#[must_use]
pub fn certificate_expiry_notices(pem: &str, now: Timestamp) -> Vec<String> {
    let blocks = split_pem_certificates(pem);
    let total = blocks.len();
    let notice = |(i, block): (usize, &String)| {
        let der = decode_pem(block)?;
        let (_, certificate) = x509_parser::parse_x509_certificate(&der).ok()?;
        let end = certificate.validity().not_after.to_datetime();
        let left = end.unix_timestamp() - now.as_secs();
        let verb = match left {
            ..=0 => "expired",
            1..=EXPIRY_NOTICE_SECS => "expires",
            _ => return None,
        };
        Some(format!(
            "certificate {} of {total} {verb} on {}",
            i + 1,
            end.date()
        ))
    };
    blocks.iter().enumerate().filter_map(notice).collect()
}

struct SignatureFields {
    signature_start: usize,
    signed_info: Vec<u8>,
    signed_info_scope: Namespaces,
    signature_value: String,
}

fn extract_signature_fields(
    element_bytes: &[u8],
    element_scope: &Namespaces,
) -> Result<SignatureFields, IdentityError> {
    let sig_range = find_child_element_range_in(element_bytes, element_scope, ns::DS, "Signature")?
        .ok_or(IdentityError::Saml(SamlError::Signature))?;

    if count_child_elements(element_bytes, element_scope, ns::DS, "Signature")? != 1 {
        return Err(IdentityError::Saml(SamlError::Signature));
    }

    let sig_bytes = &element_bytes[sig_range.0..sig_range.1];
    let signature_scope = in_scope_namespaces(element_bytes, element_scope, sig_range.0)?;

    let (signed_info_range, signature_value) =
        read_signature_children(sig_bytes, &signature_scope)?;
    let signed_info = sig_bytes[signed_info_range.0..signed_info_range.1].to_vec();
    let signed_info_scope = in_scope_namespaces(sig_bytes, &signature_scope, signed_info_range.0)?;

    Ok(SignatureFields {
        signature_start: sig_range.0,
        signed_info,
        signed_info_scope,
        signature_value,
    })
}

fn read_signature_children(
    signature: &[u8],
    signature_scope: &Namespaces,
) -> Result<((usize, usize), String), IdentityError> {
    let refuse = || IdentityError::Saml(SamlError::Signature);
    let mut signed_info: Option<(usize, usize)> = None;
    let mut signature_value: Option<String> = None;
    let mut key_info = false;
    for child in child_elements(signature, signature_scope)? {
        if child.namespace.as_deref() != Some(ns::DS.as_bytes()) {
            return Err(refuse());
        }
        let repeated = match child.local_name.as_slice() {
            b"SignedInfo" => signed_info.replace(child.range).is_some(),
            b"SignatureValue" => signature_value.replace(child.text).is_some(),
            b"KeyInfo" => std::mem::replace(&mut key_info, true),
            _ => return Err(refuse()),
        };
        if repeated {
            return Err(refuse());
        }
    }
    match (signed_info, signature_value) {
        (Some(range), Some(value)) => Ok((range, value)),
        _ => Err(refuse()),
    }
}

const MAX_SIGNED_INFO_EVENTS: usize = 1_000;

struct SignedInfo {
    own_inclusive_prefixes: BTreeSet<Vec<u8>>,
    element_inclusive_prefixes: BTreeSet<Vec<u8>>,
    reference_uri: String,
    digest: Vec<u8>,
}

fn read_signed_info(xml: &[u8], scope: &Namespaces) -> Result<SignedInfo, IdentityError> {
    let refuse = || IdentityError::Saml(SamlError::Signature);
    let unsupported = || IdentityError::Saml(SamlError::UnsupportedAlgorithm);

    let signed_info = read_small_element(xml, scope, MAX_SIGNED_INFO_EVENTS)?;
    let references = signed_info
        .children
        .iter()
        .filter(|child| child.is(ns::DS, "Reference"))
        .count();
    if references != 1 {
        return Err(parse_err(format!(
            "SignedInfo must carry exactly one <ds:Reference>; found {references}"
        )));
    }
    let [c14n_method, signature_method, reference] = signed_info.children.as_slice() else {
        return Err(refuse());
    };
    if !c14n_method.is(ns::DS, "CanonicalizationMethod")
        || !signature_method.is(ns::DS, "SignatureMethod")
        || !reference.is(ns::DS, "Reference")
    {
        return Err(refuse());
    }
    if c14n_method.attr("Algorithm") != Some(alg::EXC_C14N)
        || signature_method.attr("Algorithm") != Some(alg::RSA_SHA256)
    {
        return Err(unsupported());
    }

    let Some((transforms, digest_fields)) = reference
        .children
        .split_first()
        .filter(|(first, _)| first.is(ns::DS, "Transforms"))
    else {
        return Err(unsupported());
    };
    let is_transform = |e: &Element, algorithm: &str| {
        e.is(ns::DS, "Transform") && e.attr("Algorithm") == Some(algorithm)
    };
    let element_inclusive_prefixes = match transforms.children.as_slice() {
        [enveloped] if is_transform(enveloped, alg::ENVELOPED) => BTreeSet::new(),
        [enveloped, c14n]
            if is_transform(enveloped, alg::ENVELOPED) && is_transform(c14n, alg::EXC_C14N) =>
        {
            inclusive_prefixes(c14n)?
        }
        _ => return Err(unsupported()),
    };

    let [digest_method, digest_value] = digest_fields else {
        return Err(refuse());
    };
    if !digest_method.is(ns::DS, "DigestMethod")
        || !digest_value.is(ns::DS, "DigestValue")
        || !digest_value.children.is_empty()
    {
        return Err(refuse());
    }
    if digest_method.attr("Algorithm") != Some(alg::SHA256) {
        return Err(unsupported());
    }

    Ok(SignedInfo {
        own_inclusive_prefixes: inclusive_prefixes(c14n_method)?,
        element_inclusive_prefixes,
        reference_uri: reference.attr("URI").ok_or_else(refuse)?.to_string(),
        digest: decode_base64_content(&digest_value.text).ok_or_else(refuse)?,
    })
}

fn inclusive_prefixes(exc_c14n: &Element) -> Result<BTreeSet<Vec<u8>>, IdentityError> {
    match exc_c14n.children.as_slice() {
        [] => Ok(BTreeSet::new()),
        [list] if list.is(ns::EXC_C14N, "InclusiveNamespaces") => Ok(list
            .attr("PrefixList")
            .unwrap_or_default()
            .split_ascii_whitespace()
            .map(|prefix| match prefix {
                "#default" => Vec::new(),
                prefix => prefix.as_bytes().to_vec(),
            })
            .collect()),
        _ => Err(IdentityError::Saml(SamlError::UnsupportedAlgorithm)),
    }
}

pub fn validate_signing_cert_pem(pem: &str) -> Result<(), IdentityError> {
    parse_cert_public_key(pem).map(|_| ())
}

fn parse_cert_public_key(pem: &str) -> Result<RsaPublicKeyComponents<Vec<u8>>, IdentityError> {
    let der = decode_pem(pem).ok_or_else(|| parse_err("invalid PEM certificate"))?;
    let (modulus, exponent) =
        extract_rsa_modulus_exponent(&der).ok_or_else(|| parse_err("cert is not RSA"))?;
    Ok(RsaPublicKeyComponents {
        n: modulus,
        e: exponent,
    })
}

fn decode_pem(pem: &str) -> Option<Vec<u8>> {
    let trimmed = pem.trim();
    let begin = trimmed.find("-----BEGIN")?;
    let begin_end = trimmed[begin..].find('\n')? + begin;
    let end = trimmed.find("-----END")?;
    let body: String = trimmed
        .get(begin_end..end)?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    B64.decode(body).ok()
}

fn extract_rsa_modulus_exponent(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (cert_content, _rest) = der_unwrap_sequence(der)?;
    let (tbs, _after_tbs) = der_unwrap_sequence(cert_content)?;
    const RSA_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    let mut cursor = tbs;
    while !cursor.is_empty() {
        let start_tag = cursor[0];
        let Some((content, after)) = der_parse_tlv(cursor) else {
            break;
        };
        cursor = after;
        if start_tag != 0x30 {
            continue;
        }
        let Some((alg_content, rest_after_alg)) = der_unwrap_sequence(content) else {
            continue;
        };
        if alg_content.first() != Some(&0x06) {
            continue;
        }
        let Some((oid_bytes, _)) = der_parse_tlv(alg_content) else {
            continue;
        };
        if oid_bytes != RSA_OID {
            continue;
        }
        if rest_after_alg.is_empty() || rest_after_alg[0] != 0x03 {
            continue;
        }
        let Some((bit_string, _)) = der_parse_tlv(rest_after_alg) else {
            continue;
        };
        if bit_string.is_empty() {
            continue;
        }
        let rsa_pubkey_der = &bit_string[1..];
        let Some((rsa_content, _)) = der_unwrap_sequence(rsa_pubkey_der) else {
            continue;
        };
        if rsa_content.first() != Some(&0x02) {
            continue;
        }
        let Some((modulus_bytes, exp_area)) = der_parse_tlv(rsa_content) else {
            continue;
        };
        if exp_area.first() != Some(&0x02) {
            continue;
        }
        let Some((exp_bytes, _)) = der_parse_tlv(exp_area) else {
            continue;
        };
        let modulus = strip_leading_zero(modulus_bytes).to_vec();
        let exponent = strip_leading_zero(exp_bytes).to_vec();
        return Some((modulus, exponent));
    }
    None
}

fn der_unwrap_sequence(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.first() != Some(&0x30) {
        return None;
    }
    der_parse_tlv(input)
}

fn der_parse_tlv(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let mut i = 1;
    let first_len = input[i];
    let (len, len_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 1)
    } else {
        let n = (first_len & 0x7F) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for b in &input[i + 1..i + 1 + n] {
            len = (len << 8) | (*b as usize);
        }
        (len, 1 + n)
    };
    i += len_len;
    if input.len() < i + len {
        return None;
    }
    let content = &input[i..i + len];
    let rest = &input[i + len..];
    Some((content, rest))
}

fn strip_leading_zero(bytes: &[u8]) -> &[u8] {
    if bytes.first() == Some(&0x00) && bytes.len() > 1 {
        &bytes[1..]
    } else {
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Clock, SystemClock};
    use crate::identity::tokens::RsaSigningKey;

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = RsaSigningKey::generate("hearth-test", 365, SystemClock.now()).expect("key");
        let cert_pem = cert_der_to_pem(key.cert_der());

        let payload = br#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1">hello</Assertion>"#;
        let signed = sign_element(payload, "a1", &key).expect("sign");
        let verified = verify_signed_element(&signed, "Assertion", &cert_pem).expect("verify");
        assert_eq!(verified.id, "a1");
    }

    #[test]
    fn tampered_payload_rejected() {
        let key = RsaSigningKey::generate("hearth-test", 365, SystemClock.now()).expect("key");
        let cert_pem = cert_der_to_pem(key.cert_der());

        let payload = br#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1">hello</Assertion>"#;
        let mut signed = sign_element(payload, "a1", &key).expect("sign");
        let idx = signed
            .windows(5)
            .position(|w| w == b"hello")
            .expect("hello bytes present");
        signed[idx] = b'H';
        let result = verify_signed_element(&signed, "Assertion", &cert_pem);
        assert!(matches!(
            result,
            Err(IdentityError::Saml(SamlError::Signature))
        ));
    }

    fn cert_der_to_pem(der: &[u8]) -> String {
        let b64 = B64.encode(der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 is valid utf8"));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    #[test]
    fn an_idp_certificate_is_announced_from_30_days_before_it_expires() {
        const DAY: i64 = 86_400_000_000;
        let start = Timestamp::from_micros(1_800_000_000_000_000);
        let after = |days: i64| start.add_micros(days * DAY);
        let pem = |days: u32| {
            let key = RsaSigningKey::generate("idp", days, start).expect("key");
            cert_der_to_pem(key.cert_der())
        };
        let short = pem(100);
        let notices = |days: i64| certificate_expiry_notices(&short, after(days));

        assert_eq!(notices(60), Vec::<String>::new());
        let soon = notices(75).pop().expect("a notice 25 days before");
        assert!(
            soon.contains("certificate 1 of 1 expires on 2027-04-25"),
            "{soon}"
        );
        let late = notices(110).pop().expect("a notice afterwards");
        assert!(
            late.contains("certificate 1 of 1 expired on 2027-04-25"),
            "{late}"
        );

        let bundle = format!("{}{short}", pem(400));
        let notices = certificate_expiry_notices(&bundle, after(110));
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains("certificate 2 of 2"), "{notices:?}");
    }

    fn signed_assertion() -> (Vec<u8>, String) {
        let key = RsaSigningKey::generate("hearth-test", 365, SystemClock.now()).expect("key");
        let cert_pem = cert_der_to_pem(key.cert_der());
        let payload =
            br#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1">hello</Assertion>"#;
        let signed = sign_element(payload, "a1", &key).expect("sign");
        (signed, cert_pem)
    }

    fn replace_once(xml: &[u8], from: &str, to: &str) -> Vec<u8> {
        let s = std::str::from_utf8(xml).expect("signed doc is utf8");
        assert!(s.contains(from), "needle {from:?} not present in document");
        s.replacen(from, to, 1).into_bytes()
    }

    #[test]
    fn nested_signature_is_not_read_as_the_elements_own() {
        let (_, cert_pem) = signed_assertion();
        let xml = br##"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1"><Wrapper><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#a1"><ds:DigestValue>AA==</ds:DigestValue></ds:Reference></ds:SignedInfo></ds:Signature></Wrapper></Assertion>"##;

        let err = verify_signed_element(xml, "Assertion", &cert_pem)
            .err()
            .expect("an element with no direct-child signature must be rejected");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::Signature)),
            "nested <ds:Signature> was read as the element's own signature: {err:?}"
        );
    }

    #[test]
    fn direct_child_signature_is_still_found() {
        let (signed, cert_pem) = signed_assertion();
        let verified = verify_signed_element(&signed, "Assertion", &cert_pem).expect("verify");
        assert_eq!(verified.id, "a1");
    }

    #[test]
    fn inclusive_canonicalization_method_rejected() {
        let (signed, cert_pem) = signed_assertion();
        let tampered = replace_once(
            &signed,
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">"#,
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315">"#,
        );
        let err = verify_signed_element(&tampered, "Assertion", &cert_pem)
            .err()
            .expect("inclusive c14n must be rejected");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::UnsupportedAlgorithm)),
            "declared CanonicalizationMethod not enforced: {err:?}"
        );
    }

    #[test]
    fn exc_c14n_with_comments_rejected() {
        let (signed, cert_pem) = signed_assertion();
        let tampered = replace_once(
            &signed,
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">"#,
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#WithComments">"#,
        );
        let err = verify_signed_element(&tampered, "Assertion", &cert_pem)
            .err()
            .expect("#WithComments must be rejected");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::UnsupportedAlgorithm)),
            "#WithComments canonicalization not enforced: {err:?}"
        );
    }

    #[test]
    fn xslt_transform_rejected() {
        let (signed, cert_pem) = signed_assertion();
        let tampered = replace_once(
            &signed,
            r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">"#,
            r#"<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116">"#,
        );
        let err = verify_signed_element(&tampered, "Assertion", &cert_pem)
            .err()
            .expect("XSLT transform must be rejected");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::UnsupportedAlgorithm)),
            "declared <ds:Transform> list not enforced: {err:?}"
        );
    }

    #[test]
    fn missing_enveloped_transform_rejected() {
        let (signed, cert_pem) = signed_assertion();
        let tampered = replace_once(
            &signed,
            r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>"#,
            "",
        );
        let err = verify_signed_element(&tampered, "Assertion", &cert_pem)
            .err()
            .expect("a reference without the enveloped transform must be rejected");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::UnsupportedAlgorithm)),
            "missing enveloped-signature transform not enforced: {err:?}"
        );
    }

    fn extra_reference(uri: &str) -> String {
        let env = alg::ENVELOPED;
        let c14n = alg::EXC_C14N;
        let dig = alg::SHA256;
        let value = B64.encode([0u8; 32]);
        format!(
            concat!(
                r#"<ds:Reference URI="{0}"><ds:Transforms>"#,
                r#"<ds:Transform Algorithm="{1}"></ds:Transform>"#,
                r#"<ds:Transform Algorithm="{2}"></ds:Transform>"#,
                r#"</ds:Transforms><ds:DigestMethod Algorithm="{3}"></ds:DigestMethod>"#,
                r#"<ds:DigestValue>{4}</ds:DigestValue></ds:Reference>"#
            ),
            uri, env, c14n, dig, value
        )
    }

    fn signed_assertion_with_rewritten_signed_info(
        rewrite: &dyn Fn(&str) -> String,
    ) -> (Vec<u8>, String) {
        let key = RsaSigningKey::generate("hearth-test", 365, SystemClock.now()).expect("key");
        let cert_pem = cert_der_to_pem(key.cert_der());
        let payload =
            br#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1">hello</Assertion>"#;

        let canonical =
            canonicalize(payload, EnvelopedSignature::Keep).expect("canonicalize element");
        let mut hasher = Sha256::new();
        hasher.update(&canonical);
        let digest_b64 = B64.encode(hasher.finalize());

        let signed_info = rewrite(&build_signed_info("a1", &digest_b64));
        let canonical_si = canonicalize(signed_info.as_bytes(), EnvelopedSignature::Keep)
            .expect("canonicalize si");
        let signature_b64 = B64.encode(key.sign(&canonical_si).expect("sign"));
        let signature_xml =
            build_signature_block(&signed_info, &signature_b64, &B64.encode(key.cert_der()));

        let open_end = payload
            .iter()
            .position(|&b| b == b'>')
            .expect("root tag closes");
        let mut out = Vec::with_capacity(payload.len() + signature_xml.len());
        out.extend_from_slice(&payload[..=open_end]);
        out.extend_from_slice(signature_xml.as_bytes());
        out.extend_from_slice(&payload[open_end + 1..]);
        (out, cert_pem)
    }

    fn assert_reference_count_rejected(result: Result<SignedElement, IdentityError>, case: &str) {
        let err = result
            .err()
            .unwrap_or_else(|| panic!("{case}: must be rejected"));
        match err {
            IdentityError::Saml(SamlError::Parse { ref reason }) => assert!(
                reason.contains("exactly one <ds:Reference>"),
                "{case}: rejected for the wrong reason: {reason}"
            ),
            other => panic!("{case}: expected a reference-count Parse error, got {other:?}"),
        }
    }

    #[test]
    fn second_reference_in_signed_info_rejected() {
        let (signed, cert_pem) = signed_assertion_with_rewritten_signed_info(&|si| {
            si.replace(
                "</ds:SignedInfo>",
                &format!("{}</ds:SignedInfo>", extra_reference("#wrapped")),
            )
        });
        assert_reference_count_rejected(
            verify_signed_element(&signed, "Assertion", &cert_pem),
            "two <ds:Reference> elements",
        );
    }

    #[test]
    fn many_references_in_signed_info_rejected() {
        let extras: String = (0..64)
            .map(|i| extra_reference(&format!("#r{i}")))
            .collect();
        let (signed, cert_pem) = signed_assertion_with_rewritten_signed_info(&|si| {
            si.replace("</ds:SignedInfo>", &format!("{extras}</ds:SignedInfo>"))
        });
        assert_reference_count_rejected(
            verify_signed_element(&signed, "Assertion", &cert_pem),
            "sixty-five <ds:Reference> elements",
        );
    }

    #[test]
    fn signed_info_with_no_reference_rejected() {
        let (signed, cert_pem) = signed_assertion_with_rewritten_signed_info(&|si| {
            let open = si.find("<ds:Reference ").expect("reference present");
            let close = si.find("</ds:Reference>").expect("reference closes");
            let mut out = String::from(&si[..open]);
            out.push_str(&si[close + "</ds:Reference>".len()..]);
            out
        });
        assert_reference_count_rejected(
            verify_signed_element(&signed, "Assertion", &cert_pem),
            "zero <ds:Reference> elements",
        );
    }

    #[test]
    fn single_reference_document_still_verifies() {
        let (signed, cert_pem) =
            signed_assertion_with_rewritten_signed_info(&|si: &str| si.to_string());
        let verified = verify_signed_element(&signed, "Assertion", &cert_pem)
            .expect("a single-reference signature must still verify");
        assert_eq!(verified.id, "a1");
    }

    fn sign_over(payload: &[u8], id: &str) -> (Vec<u8>, String) {
        let key = RsaSigningKey::generate("hearth-test", 365, SystemClock.now()).expect("key");
        let cert_pem = cert_der_to_pem(key.cert_der());
        let canonical = canonicalize(payload, EnvelopedSignature::Keep).expect("canon");
        let digest_b64 = B64.encode(Sha256::digest(&canonical));
        let signed_info = build_signed_info(id, &digest_b64);
        let canonical_si =
            canonicalize(signed_info.as_bytes(), EnvelopedSignature::Keep).expect("canon si");
        let signature_b64 = B64.encode(key.sign(&canonical_si).expect("sign"));
        let signature_xml =
            build_signature_block(&signed_info, &signature_b64, &B64.encode(key.cert_der()));
        let open_end = payload.iter().position(|&b| b == b'>').expect("root tag");
        let mut out = payload[..=open_end].to_vec();
        out.extend_from_slice(signature_xml.as_bytes());
        out.extend_from_slice(&payload[open_end + 1..]);
        (out, cert_pem)
    }

    #[test]
    fn sign_over_produces_a_verifiable_signature() {
        let payload =
            br#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1">hello</Assertion>"#;
        let (signed, cert_pem) = sign_over(payload, "a1");
        let verified = verify_signed_element(&signed, "Assertion", &cert_pem).expect("verify");
        assert_eq!(verified.id, "a1");
    }

    #[test]
    fn second_direct_child_signature_rejected() {
        let payload = br#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="a1">hello<ds:Signature><ds:SignedInfo></ds:SignedInfo></ds:Signature></Assertion>"#;
        let (signed, cert_pem) = sign_over(payload, "a1");
        let err = verify_signed_element(&signed, "Assertion", &cert_pem)
            .err()
            .expect("an element with two direct-child signatures must be rejected");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::Signature)),
            "wrong error: {err:?}"
        );
    }

    #[test]
    fn signature_with_unexpected_children_rejected() {
        let cases = [
            (
                "foreign element after KeyInfo",
                "</ds:KeyInfo>",
                "</ds:KeyInfo><Subject>ceo</Subject>",
            ),
            (
                "ds:Object",
                "</ds:KeyInfo>",
                "</ds:KeyInfo><ds:Object>x</ds:Object>",
            ),
            (
                "second KeyInfo",
                "</ds:KeyInfo>",
                "</ds:KeyInfo><ds:KeyInfo></ds:KeyInfo>",
            ),
            (
                "second SignatureValue",
                "<ds:KeyInfo>",
                "<ds:SignatureValue>AA==</ds:SignatureValue><ds:KeyInfo>",
            ),
        ];
        for (case, anchor, replacement) in cases {
            let (signed, cert_pem) = signed_assertion();
            let tampered = replace_once(&signed, anchor, replacement);
            let err = verify_signed_element(&tampered, "Assertion", &cert_pem)
                .err()
                .unwrap_or_else(|| panic!("{case}: must be rejected"));
            assert!(
                matches!(err, IdentityError::Saml(SamlError::Signature)),
                "{case}: wrong error: {err:?}"
            );
        }
    }

    #[test]
    fn pretty_printed_signature_position_still_verifies() {
        let key = RsaSigningKey::generate("hearth-test", 365, SystemClock.now()).expect("key");
        let cert_pem = cert_der_to_pem(key.cert_der());
        let payload = b"<Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"a1\">\n  <Subject>alice</Subject>\n</Assertion>";
        let signed =
            String::from_utf8(sign_element(payload, "a1", &key).expect("sign")).expect("utf8");
        let start = signed.find("<ds:Signature").expect("signature");
        let end = signed.find("</ds:Signature>").expect("end") + "</ds:Signature>".len();
        let signature = &signed[start..end];
        let without = format!("{}{}", &signed[..start], &signed[end..]);
        let moved = without.replacen("\n  <Subject>", &format!("\n  {signature}<Subject>"), 1);
        assert_ne!(moved, signed, "the signature must have moved");
        let verified =
            verify_signed_element(moved.as_bytes(), "Assertion", &cert_pem).expect("verify");
        assert_eq!(verified.id, "a1");
    }

    #[test]
    fn sign_element_refuses_an_already_signed_element() {
        let (signed, _) = signed_assertion();
        let key = RsaSigningKey::generate("hearth-test", 365, SystemClock.now()).expect("key");
        let err =
            sign_element(&signed, "a1", &key).expect_err("signing a signed element must fail");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::Parse { .. })),
            "wrong error: {err:?}"
        );
    }

    #[test]
    fn a_certificate_with_its_marker_lines_out_of_order_is_an_error() {
        for pem in [
            "-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nAAAA",
            "-----BEGIN CERTIFICATE-----AAAA-----END CERTIFICATE-----\nAAAA",
        ] {
            let error = validate_signing_cert_pem(pem).expect_err("not a certificate");
            assert!(error.to_string().contains("invalid PEM"), "{error}");
        }
    }

    #[test]
    fn split_pem_certificates_separates_a_bundle() {
        let a = cert_der_to_pem(
            RsaSigningKey::generate("a", 365, SystemClock.now())
                .expect("key")
                .cert_der(),
        );
        let b = cert_der_to_pem(
            RsaSigningKey::generate("b", 365, SystemClock.now())
                .expect("key")
                .cert_der(),
        );
        let parts = split_pem_certificates(&format!("{a}\n{b}"));
        assert_eq!(parts.len(), 2, "{parts:?}");
        for part in &parts {
            validate_signing_cert_pem(part).expect("each block is a usable certificate");
        }
        assert_eq!(split_pem_certificates(&a).len(), 1);
        assert_eq!(split_pem_certificates("not a pem"), ["not a pem"]);
    }

    #[test]
    fn verify_with_any_certificate() {
        let (signed, cert_pem) = signed_assertion();
        let other = cert_der_to_pem(
            RsaSigningKey::generate("x", 365, SystemClock.now())
                .expect("key")
                .cert_der(),
        );
        let verified =
            verify_signed_element_with_any(&signed, "Assertion", &[other.as_str(), &cert_pem])
                .expect("the second certificate verifies");
        assert_eq!(verified.id, "a1");
        verify_signed_element_with_any(&signed, "Assertion", &["garbage", cert_pem.as_str()])
            .expect("an unusable entry is skipped");

        let wrong = verify_signed_element_with_any(&signed, "Assertion", &[other.as_str()])
            .err()
            .expect("a non-matching certificate must not verify");
        assert!(
            matches!(wrong, IdentityError::Saml(SamlError::Signature)),
            "{wrong:?}"
        );
        let unusable = verify_signed_element_with_any(&signed, "Assertion", &["garbage"])
            .err()
            .expect("no usable certificate");
        assert!(
            matches!(unusable, IdentityError::Saml(SamlError::Parse { .. })),
            "{unusable:?}"
        );
        let empty: [&str; 0] = [];
        let none = verify_signed_element_with_any(&signed, "Assertion", &empty)
            .err()
            .expect("an empty list verifies nothing");
        assert!(
            matches!(none, IdentityError::Saml(SamlError::Signature)),
            "{none:?}"
        );
    }

    #[test]
    fn line_wrapped_base64_values_still_verify() {
        fn wrap_between(s: &str, open: &str, close: &str) -> String {
            let start = s.find(open).expect("open tag") + open.len();
            let end = s.find(close).expect("close tag");
            let lines: Vec<&str> = s.as_bytes()[start..end]
                .chunks(16)
                .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
                .collect();
            format!("{}\n{}\n{}", &s[..start], lines.join("\n"), &s[end..])
        }
        let (signed, cert_pem) = signed_assertion_with_rewritten_signed_info(&|si| {
            wrap_between(si, "<ds:DigestValue>", "</ds:DigestValue>")
        });
        let signed = wrap_between(
            std::str::from_utf8(&signed).expect("utf8"),
            "<ds:SignatureValue>",
            "</ds:SignatureValue>",
        );
        assert!(
            signed.contains("<ds:SignatureValue>\n"),
            "fixture must be wrapped"
        );
        match verify_signed_element(signed.as_bytes(), "Assertion", &cert_pem) {
            Ok(verified) => assert_eq!(verified.id, "a1"),
            Err(error) => panic!("line-wrapped base64 rejected: {error:?}"),
        }
    }

    #[test]
    fn missing_transforms_element_rejected() {
        let (signed, cert_pem) = signed_assertion();
        let tampered = replace_once(
            &signed,
            r#"<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms>"#,
            "",
        );
        let err = verify_signed_element(&tampered, "Assertion", &cert_pem)
            .err()
            .expect("a reference with no transforms must be rejected");
        assert!(
            matches!(err, IdentityError::Saml(SamlError::UnsupportedAlgorithm)),
            "absent <ds:Transforms> not enforced: {err:?}"
        );
    }
}
