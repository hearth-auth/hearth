## MODIFIED Requirements

### Requirement: Cross-realm trust policies
A cross-realm trust policy MUST name the system realm as its source, a target realm and the allowed capabilities. A policy whose source is a tenant realm SHALL be refused. An administrator of the target realm SHALL create it with `POST /v1/cross-realm-policies`, list and read policies with `GET /v1/cross-realm-policies` and `GET /v1/cross-realm-policies/{id}`, and delete one with `DELETE /v1/cross-realm-policies/{id}`. A policy MAY carry an expiry; once the expiry passes, the policy permits nothing. While a stored policy names the system realm, expired or not, only an unexpired policy that allows the capability SHALL permit an operation of the system realm. Cross-realm trust policies MUST be auditable: creating a policy SHALL record `CrossRealmTrustCreated`, and deleting one SHALL record `CrossRealmTrustRevoked`.

#### Scenario: Create a policy
- **WHEN** a target-realm administrator creates a policy for the system realm with two capabilities and a 24-hour expiry
- **THEN** the policy records the source realm, the target realm, both capabilities and the expiry
- **AND** a `CrossRealmTrustCreated` event is recorded

#### Scenario: An expired policy
- **WHEN** a cross-realm request arrives after its policy's expiry
- **THEN** the policy does not permit it

#### Scenario: A tenant realm as source
- **WHEN** a policy names another tenant realm as source
- **THEN** it is refused, and nothing is stored
