## ADDED Requirements

### Requirement: A transient name needs a mapped user ID
When the assertion's `NameID` has the transient format, the SP SHALL take the user ID from the attribute that `external_sub` maps to. Without such an attribute the SP SHALL refuse the sign-in.

#### Scenario: Nothing is mapped
- **WHEN** an assertion with a transient `NameID` arrives and `external_sub` is not mapped, or the mapped attribute is missing
- **THEN** the sign-in is refused and no account is created

#### Scenario: A stable attribute is mapped
- **WHEN** `external_sub` maps to an attribute of the assertion
- **THEN** the user is known by that attribute's value

### Requirement: The portal round counts per connector
The refusal of a second portal message within 60 seconds SHALL apply to the connector that the first message named, and to no other connector.

#### Scenario: Two portals in one browser
- **WHEN** a portal message of one connector started a sign-in, and a message of another connector arrives
- **THEN** the second one starts a sign-in too

### Requirement: The provider's session end limits the session
When a signed assertion carries `SessionNotOnOrAfter`, the session SHALL end at that time or earlier, also when it is refreshed and when a second factor came in between. With several values the earliest SHALL count. A value in the past, or one that is not a date and time, SHALL refuse the sign-in.

#### Scenario: The time is reached
- **WHEN** the time in `SessionNotOnOrAfter` is reached
- **THEN** the session is over

### Requirement: Certificate dates give a warning
The SP SHALL trust the configured key also after its certificate expired. From 30 days before that date it SHALL log a warning that names the connector and the date, when the configuration is read and at each accepted sign-in.

#### Scenario: The certificate has expired
- **WHEN** a provider signs with the configured key and its certificate has expired
- **THEN** the sign-in is accepted and a warning is logged
