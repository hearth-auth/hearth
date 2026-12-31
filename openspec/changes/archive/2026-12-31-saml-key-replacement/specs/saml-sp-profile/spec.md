## ADDED Requirements

### Requirement: An operator can replace the SAML signing key
The server SHALL let an administrator of the system realm with `hearth.realm.admin`, and nobody else, replace a realm's SAML signing key. `publish` SHALL make a new key and publish its certificate next to the current one, while the current key signs. `switch` SHALL sign with the new key and remove the old one. `now` SHALL do both at once. A step that does not fit SHALL be refused with `409` and change nothing. Each step SHALL be audited with the fingerprint of the new certificate. The private key SHALL be stored encrypted like the current one, and SHALL NOT appear in an answer, a log or an audit event.

#### Scenario: A planned replacement
- **WHEN** an operator calls `publish`
- **THEN** the SP metadata has both certificates, and requests are signed with the old key
- **AND** after `switch` the metadata has only the new certificate, and requests are signed with the new key

#### Scenario: A stolen key
- **WHEN** an operator calls `now`, also while a new key waits
- **THEN** neither the old nor the waiting key is kept, and requests are signed with a third one

#### Scenario: Another node of the cluster
- **WHEN** one node has switched and the change has reached another
- **THEN** the other node signs with the new key without a restart

#### Scenario: The realm's own administrator
- **WHEN** an administrator of the realm itself calls any step
- **THEN** the answer is `403` and nothing changes

#### Scenario: Two operators at once
- **WHEN** two operators call `publish` at the same moment
- **THEN** one new key waits, and one of them gets `409`
