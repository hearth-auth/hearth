## MODIFIED Requirements

### Requirement: Agent-auth README section
Every SDK README MUST include an "Agent Authentication" section. The section covers these seven items:

1. **Prerequisites**: `agent_auth.capabilities.identity = true`, plus `advanced = true` for AATs and transaction tokens.
2. **Agent CRUD**: `POST /v1/agents`, `POST /v1/agents/{id}/login/secret`, and the sign-in with `client_credentials`.
3. **DPoP-bound tokens (RFC 9449)**: EC P-256 key-pair generation, the JWK thumbprint (RFC 7638), proof JWT construction (`typ: dpop+jwt`, `cnf.jkt` binding), and the nonce flow.
4. **RFC 8693 token exchange**: `urn:ietf:params:oauth:grant-type:token-exchange`, the `act` claim chain, and the `on_behalf_of` extension.
5. **AATs**: `POST /v1/aats` (root issuance) and `POST /v1/aats/derive` (scope narrowing; the child is a subset of the parent).
6. **Transaction tokens**: `POST /v1/transaction-tokens` and `/consume` (single use, 60 s TTL, replay prevention).
7. **Draft-tracking owner**: the name of the owner who re-checks IETF draft advancement.

The TypeScript, Go and PHP READMEs cover the items in place. The Python README covers the prerequisites, DPoP, AAT issuance and transaction tokens, and links to the TypeScript README's "Agent Authentication" section for the rest, including RFC 8693 token exchange and the draft-tracking owner. The agent-auth surface is REST endpoints. It needs no SDK type beyond the admin client's HTTP methods.

#### Scenario: README review
- **WHEN** a reviewer opens the TypeScript, Go or PHP README
- **THEN** it has an "Agent Authentication" section that covers all seven items, including the named draft-tracking owner

#### Scenario: Python README links out
- **WHEN** a reviewer opens the Python README's "Agent Authentication" section
- **THEN** it covers DPoP, AAT issuance and transaction tokens, and links to the TypeScript README for token exchange and draft tracking
