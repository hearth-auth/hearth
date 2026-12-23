## ADDED Requirements

### Requirement: A transient name needs a mapped user ID
When the assertion's `NameID` has the transient format, the SP SHALL take the user ID from the attribute that `external_sub` maps to. Without such an attribute the SP SHALL refuse the sign-in.

#### Scenario: Nothing is mapped
- **WHEN** an assertion with a transient `NameID` arrives and `external_sub` is not mapped, or the mapped attribute is missing
- **THEN** the sign-in is refused and no account is created

#### Scenario: A stable attribute is mapped
- **WHEN** `external_sub` maps to an attribute of the assertion
- **THEN** the user is known by that attribute's value
