## 1. Read only signed bytes

- [x] 1.1 Test first: `tests/saml_signed_content.rs` alters a response that another tool signed and expects a refusal for each form of extra content in `SignedInfo`.
- [x] 1.2 Read `SignedInfo` and the assertion from the canonical bytes.

## 2. Accept what vendors send

- [x] 2.1 Test first: responses in the Okta and Keycloak form, signed without Hearth code (`tests/fixtures/saml/generate.py`), are accepted.
- [x] 2.2 Honour `PrefixList`, any signature prefix, and repeated attributes.

## 3. Bound the reader

- [x] 3.1 Test first: too many, or too long, namespace declarations are a parse error.
- [x] 3.2 Keep one list of declarations instead of a copy per element, with a cap.
