## MODIFIED Requirements

### Requirement: The SP entity ID comes from configuration only
The SP entity ID that the audience is compared against SHALL come from `onboarding.base_url`, or from `oidc.issuer` when `onboarding.base_url` is unset. The SP SHALL NOT consult forwarded headers (`X-Forwarded-Host`, `X-Forwarded-Proto`) for it: anyone who can reach the port can set them. With neither key configured, the SP SHALL accept only a loopback `Host` (`localhost`, `127.0.0.1`, `[::1]`), for development and tests. Any other `Host` without configuration SHALL make the endpoint refuse with `500`, rather than validate against a header; a browser that signs in goes to the realm's login page instead.

#### Scenario: Forwarded host is ignored
- **WHEN** `onboarding.base_url` is set and a request to the ACS carries `X-Forwarded-Host: attacker.example`
- **THEN** the SP compares the audience against the entity ID from `onboarding.base_url`

#### Scenario: No configured origin and a public `Host`
- **WHEN** neither `onboarding.base_url` nor `oidc.issuer` is set and a request arrives with `Host: idp-target.example`, from a caller that does not accept `text/html`
- **THEN** the SAML endpoint answers `500`

#### Scenario: No configured origin and a loopback `Host`
- **WHEN** neither key is set and a request arrives with `Host: 127.0.0.1:8420`
- **THEN** the SAML endpoint serves the request using that loopback origin
