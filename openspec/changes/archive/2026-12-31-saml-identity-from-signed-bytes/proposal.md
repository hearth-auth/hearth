## Why

A SAML sign-in has two parts that must agree: what the identity provider's signature covers, and what Hearth reads as the user's identity. Hearth checked the signature over the canonical form of the message, but read the fields from the received text. The two must be the same bytes.

Responses in the form that Okta and Keycloak send were also refused: a `PrefixList` on exclusive canonicalization, a signature prefix other than `ds:`, and an attribute that occurs more than once.

## What Changes

- The SP reads `SignedInfo` from the canonical bytes that the signature covers, and reads the assertion from the canonical bytes that the digest covers.
- `SignedInfo` has a fixed structure. Anything else in it is refused, comments and processing instructions included.
- Processing instructions are refused in signed content.
- Exclusive canonicalization honours `InclusiveNamespaces PrefixList`.
- An attribute that occurs more than once keeps all its values. It is refused only when the connector maps it to a user field.
- The XML reader caps the namespace declarations in scope.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `saml-sp-profile`: signed bytes are the only source of the identity, structure of `SignedInfo`, `PrefixList`, repeated attributes, and a namespace cap.

## Impact

- **Code:** `src/identity/federation/saml/` only.
- **Operators:** no configuration change. Connectors for Okta and Keycloak that failed with a signature error work.
