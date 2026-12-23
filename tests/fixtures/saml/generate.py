"""Writes the signed SAML responses in this directory, without any Hearth code.

Canonical XML comes from the Python standard library and signatures from the
openssl command line. The private key lives in a temporary directory only.
Usage: python3 tests/fixtures/saml/generate.py
"""

import base64
import hashlib
import pathlib
import re
import subprocess
import tempfile
import textwrap
from xml.etree.ElementTree import canonicalize

HERE = pathlib.Path(__file__).parent
SP = "https://hearth.example/ui/realms/acme"
ACS = SP + "/federation/saml/acs"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
DS = "http://www.w3.org/2000/09/xmldsig#"
EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"
XS = "http://www.w3.org/2001/XMLSchema"
XSI = "http://www.w3.org/2001/XMLSchema-instance"


def with_scope(element, scope):
    """Declares inherited prefixes on the element, for use outside its document."""
    name = re.match(r"<[\w:]+", element).group()
    return name + "".join(f' xmlns:{p}="{u}"' for p, u in scope.items()) + element[len(name):]


def sign(element, element_id, after, p, key, cert, scope, prefix_list=None):
    canonical = canonicalize(with_scope(element, scope))
    if prefix_list:
        # Exclusive C14N writes a listed prefix on the outermost element.
        assert prefix_list == "xs"
        head, tail = canonical.split(" ID=", 1)
        assert "xmlns:xs=" not in canonical
        canonical = f'{head} xmlns:xs="{XS}" ID={tail}'
        listed = f'<ec:InclusiveNamespaces xmlns:ec="{EXC}" PrefixList="xs"/>'
        transform = f'<{p}:Transform Algorithm="{EXC}">{listed}</{p}:Transform>'
    else:
        transform = f'<{p}:Transform Algorithm="{EXC}"/>'
    digest = base64.b64encode(hashlib.sha256(canonical.encode()).digest()).decode()
    info = (
        f'<{p}:SignedInfo><{p}:CanonicalizationMethod Algorithm="{EXC}"/>'
        f'<{p}:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
        f'<{p}:Reference URI="#{element_id}"><{p}:Transforms>'
        f'<{p}:Transform Algorithm="{DS}enveloped-signature"/>{transform}</{p}:Transforms>'
        f'<{p}:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        f"<{p}:DigestValue>{digest}</{p}:DigestValue></{p}:Reference></{p}:SignedInfo>"
    )
    signed = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key],
        input=canonicalize(with_scope(info, {p: DS})).encode(), capture_output=True, check=True,
    ).stdout
    wrap = lambda b64: "\n".join(textwrap.wrap(b64, 76))
    signature = (
        f'<{p}:Signature xmlns:{p}="{DS}">{info}'
        f"<{p}:SignatureValue>{wrap(base64.b64encode(signed).decode())}</{p}:SignatureValue>"
        f"<{p}:KeyInfo><{p}:X509Data><{p}:X509Certificate>{wrap(cert)}</{p}:X509Certificate>"
        f"</{p}:X509Data></{p}:KeyInfo></{p}:Signature>"
    )
    assert element.count(after) >= 1
    return element.replace(after, after + signature, 1)


def assertion(p, declarations, attributes):
    return (
        f'<{p}:Assertion{declarations} ID="_assertion" IssueInstant="2023-11-14T22:13:20.000Z" Version="2.0">'
        f"<{p}:Issuer>https://idp.example</{p}:Issuer>"
        f'<{p}:Subject><{p}:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">'
        f"mallory@corp.example</{p}:NameID>"
        f'<{p}:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<{p}:SubjectConfirmationData InResponseTo="_req1" NotOnOrAfter="2023-11-14T22:18:20.000Z" Recipient="{ACS}"/>'
        f"</{p}:SubjectConfirmation></{p}:Subject>"
        f'<{p}:Conditions NotBefore="2023-11-14T22:08:20.000Z" NotOnOrAfter="2023-11-14T22:18:20.000Z">'
        f"<{p}:AudienceRestriction><{p}:Audience>{SP}</{p}:Audience></{p}:AudienceRestriction></{p}:Conditions>"
        f'<{p}:AuthnStatement AuthnInstant="2023-11-14T22:13:20.000Z" SessionIndex="_session">'
        f"<{p}:AuthnContext><{p}:AuthnContextClassRef>"
        f"urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
        f"</{p}:AuthnContextClassRef></{p}:AuthnContext></{p}:AuthnStatement>"
        f"<{p}:AttributeStatement>{attributes}</{p}:AttributeStatement></{p}:Assertion>"
    )


def attribute(p, name, value, types):
    return (
        f'<{p}:Attribute Name="{name}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">'
        f'<{p}:AttributeValue{types} xsi:type="xs:string">{value}</{p}:AttributeValue></{p}:Attribute>'
    )


def response(pp, declarations, issuer, body):
    return (
        f'<{pp}:Response{declarations} Destination="{ACS}" ID="_response" InResponseTo="_req1" '
        f'IssueInstant="2023-11-14T22:13:20.000Z" Version="2.0">{issuer}'
        f'<{pp}:Status><{pp}:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></{pp}:Status>'
        f"{body}</{pp}:Response>"
    )


def okta(key, cert):
    signed = sign(
        assertion(
            "saml2", f' xmlns:saml2="{SAML}" xmlns:xs="{XS}"',
            attribute("saml2", "email", "mallory@corp.example", f' xmlns:xs="{XS}" xmlns:xsi="{XSI}"')),
        "_assertion", "</saml2:Issuer>", "ds", key, cert, {}, "xs")
    issuer = f'<saml2:Issuer xmlns:saml2="{SAML}">https://idp.example</saml2:Issuer>'
    return response("saml2p", f' xmlns:saml2p="{SAMLP}" xmlns:xs="{XS}"', issuer, signed)


def keycloak(key, cert):
    scope = {"samlp": SAMLP, "saml": SAML}
    types = f' xmlns:xs="{XS}" xmlns:xsi="{XSI}"'
    roles = "".join(attribute("saml", "Role", r, types) for r in ("editor", "viewer"))
    signed = sign(
        assertion("saml", f' xmlns="{SAML}"', attribute("saml", "email", "mallory@corp.example", types) + roles),
        "_assertion", "</saml:Issuer>", "dsig", key, cert, scope)
    return response(
        "samlp", f' xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}"',
        "<saml:Issuer>https://idp.example</saml:Issuer>", signed)


with tempfile.TemporaryDirectory() as tmp:
    key, pem = f"{tmp}/key.pem", HERE / "idp-cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "36500",
         "-subj", "/CN=idp.example", "-keyout", key, "-out", str(pem)],
        check=True, capture_output=True)
    cert = "".join(line for line in pem.read_text().splitlines() if "-----" not in line)
    (HERE / "okta-form.xml").write_text(okta(key, cert))
    (HERE / "keycloak-form.xml").write_text(keycloak(key, cert))
