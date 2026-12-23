## ADDED Requirements

### Requirement: The identity is read only from the bytes the signature covers
The SP SHALL verify the signature over the canonical form of `<ds:SignedInfo>`, and SHALL take the algorithms, the `Reference URI` and the digest from those same canonical bytes. The SP SHALL compare the digest with the canonical form of the signed element, and SHALL read the element's `ID` and every field of the assertion from those same canonical bytes. When the Response is the signed element, the SP SHALL read the whole Response from its canonical bytes. When only the assertion is signed, the SP reads nothing from the received text but the Response-level fields.

#### Scenario: The assertion is altered and the signature is kept
- **WHEN** the subject of a signed assertion is altered, and a digest of the altered assertion is placed anywhere beside the signed one
- **THEN** the SP rejects the response, and creates no session

#### Scenario: A comment splits the subject
- **WHEN** a comment stands inside the text of the signed `NameID`
- **THEN** the SP reads the whole text, as the signer signed it

### Requirement: SignedInfo has a fixed structure
`<ds:SignedInfo>` MUST hold `<ds:CanonicalizationMethod>`, `<ds:SignatureMethod>` and one `<ds:Reference>`, in that order. The `<ds:Reference>` MUST hold `<ds:Transforms>`, `<ds:DigestMethod>` and `<ds:DigestValue>`, in that order. A `SignedInfo` that holds a comment or a processing instruction SHALL be rejected with `SamlError::Parse`. The elements are identified by namespace, so any prefix is accepted.

#### Scenario: A comment in SignedInfo
- **WHEN** a `SignedInfo` holds a comment
- **THEN** the SP rejects the response with `SamlError::Parse`

#### Scenario: Another signature prefix
- **WHEN** an IdP writes a correct signature with the prefix `dsig:`, as Keycloak does
- **THEN** the SP verifies it and accepts the response

### Requirement: Signed content holds no processing instruction
The SP SHALL reject a processing instruction inside signed content with `SamlError::Parse`. An XML declaration inside signed content counts as one.

#### Scenario: A processing instruction in the subject
- **WHEN** a processing instruction stands inside the signed `NameID`
- **THEN** the SP rejects the response with `SamlError::Parse`

### Requirement: The SAML XML reader caps namespace declarations
The SAML XML reader SHALL reject a document with a parse error once more than 64 namespace declarations, or more than 4 096 bytes of prefixes and URIs, are in scope at one element. The reader SHALL keep each declaration once, not once per nested element.

#### Scenario: Too many declarations
- **WHEN** a posted response declares 200 namespaces on its root element
- **THEN** the SP rejects it as a parse error, and creates no session

## MODIFIED Requirements

### Requirement: Single-valued SAML fields appear once
The SP SHALL reject a second occurrence of a single-valued field with `SamlError::Parse`, rather than resolve it last-write-wins. Inside one `<Assertion>`, these are single-valued: `<Issuer>`, `<Subject>`, the subject `<NameID>`, and `<Conditions>`. At `<Response>` level, these are single-valued: `<Issuer>`, `<Status>` and the top-level `<StatusCode>`.

#### Scenario: Duplicate subject `NameID`
- **WHEN** an assertion's `Subject` carries two `NameID` elements
- **THEN** the SP rejects the response with `SamlError::Parse`

#### Scenario: Duplicate Response-level `Status`
- **WHEN** a `Response` carries two `Status` elements
- **THEN** the SP rejects the response with `SamlError::Parse`

An `<Attribute>` whose `Name` was already seen in the assertion SHALL add its values to the first one, in document order. When the connector's `attribute_map` maps that name to a user field, the SP SHALL reject the response with `SamlError::Parse`, because a user field has one source.

#### Scenario: Two role attributes
- **WHEN** an assertion carries two `Attribute` elements named `Role`, and the connector maps no user field to `Role`
- **THEN** the SP accepts it and keeps both values

#### Scenario: A mapped attribute occurs twice
- **WHEN** an assertion carries two `Attribute` elements named `email`, and the connector maps the user's email to `email`
- **THEN** the SP rejects the response with `SamlError::Parse`

### Requirement: Only RSA-SHA256, SHA-256 and exclusive C14N are accepted
The SP SHALL accept only these algorithms:

| Use | Algorithm | Identifier |
|---|---|---|
| Signature | RSA-PKCS1-v1.5-SHA256 | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` |
| Digest | SHA-256 | `http://www.w3.org/2001/04/xmlenc#sha256` |
| Canonicalization | Exclusive C14N without comments | `http://www.w3.org/2001/10/xml-exc-c14n#` |

Exclusive C14N without comments is the only form Hearth computes. The declared `<ds:CanonicalizationMethod Algorithm>` MUST name exactly that algorithm. Anything else, such as inclusive C14N or `#WithComments`, SHALL be rejected with `SamlError::UnsupportedAlgorithm` before any digest is computed. The `Algorithm` of `<ds:SignatureMethod>` MUST be RSA-SHA256 and the `Algorithm` of `<ds:DigestMethod>` MUST be SHA-256; anything else, SHA-1 and RSA-SHA1 included, SHALL be rejected with `SamlError::UnsupportedAlgorithm`. An `<ec:InclusiveNamespaces PrefixList>` on `<ds:CanonicalizationMethod>` or on the `exc-c14n` transform SHALL be honoured: a listed prefix is written where it comes into scope, whether or not it is visibly used. There SHALL be no algorithm negotiation and no "legacy" opt-in.

#### Scenario: Inclusive canonicalization declared
- **WHEN** a signature declares inclusive C14N as its `CanonicalizationMethod`
- **THEN** the SP rejects it with `SamlError::UnsupportedAlgorithm` before it computes a digest

#### Scenario: Exclusive C14N with comments declared
- **WHEN** a signature declares `http://www.w3.org/2001/10/xml-exc-c14n#WithComments`
- **THEN** the SP rejects it with `SamlError::UnsupportedAlgorithm`

#### Scenario: RSA-SHA1 downgrade
- **WHEN** a `SignedInfo` names the RSA-SHA1 signature algorithm or the SHA-1 digest algorithm
- **THEN** the SP rejects it with `SamlError::UnsupportedAlgorithm`

#### Scenario: A prefix list
- **WHEN** an IdP signs an assertion with `PrefixList="xs"`, as Okta does, and `xs` occurs only inside attribute values
- **THEN** the SP computes the same digest as the signer, and accepts the assertion

### Requirement: The reference transform list is fixed
On the verify path, the `<ds:Transforms>` list MUST be present, and MUST be `enveloped-signature`, alone or followed by one `exc-c14n`. The SP SHALL reject anything else, such as an XPath or XSLT transform or a missing list, with `SamlError::UnsupportedAlgorithm`.

#### Scenario: XSLT transform
- **WHEN** a reference declares an XSLT transform
- **THEN** the SP rejects it with `SamlError::UnsupportedAlgorithm`

#### Scenario: Missing enveloped-signature transform
- **WHEN** a reference lists only `exc-c14n`
- **THEN** the SP rejects it with `SamlError::UnsupportedAlgorithm`

#### Scenario: Missing `Transforms` element
- **WHEN** a reference has no `<ds:Transforms>` element
- **THEN** the SP rejects it with `SamlError::UnsupportedAlgorithm`

### Requirement: SignedInfo carries exactly one Reference
`<ds:SignedInfo>` MUST carry exactly one `<ds:Reference>`. The SP SHALL reject zero, or more than one, with `SamlError::Parse`. The work SHALL be bounded: a `SignedInfo` with more than 1 000 XML events is rejected with `SamlError::Parse` before it is canonicalized.

#### Scenario: A second reference
- **WHEN** a `SignedInfo` carries a second `<ds:Reference>` that names another part of the document
- **THEN** the SP rejects it with `SamlError::Parse`

#### Scenario: Many references
- **WHEN** a `SignedInfo` carries sixty-five `<ds:Reference>` elements
- **THEN** the SP rejects it with `SamlError::Parse`

#### Scenario: No reference
- **WHEN** a `SignedInfo` carries no `<ds:Reference>`
- **THEN** the SP rejects it with `SamlError::Parse`

#### Scenario: One reference
- **WHEN** a correctly signed document carries exactly one `<ds:Reference>`
- **THEN** the signature verifies
