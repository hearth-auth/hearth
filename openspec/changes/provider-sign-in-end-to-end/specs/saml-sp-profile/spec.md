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
