## MODIFIED Requirements

### Requirement: A-20 Deleted-account email reservation
Deleting a user SHALL reserve the user's normalised email address in that realm for 90 days. Creating a user and initiating an email change SHALL refuse a reserved address with `EmailReserved`, whose wire code SHALL be `HEARTH_DUPLICATE_EMAIL`, the same as `DuplicateEmail`, so a caller cannot tell "address in use" from "address reserved". One exception applies: a create with the SCIM provisioning token of the realm SHALL NOT be refused because of a reservation, because the directory decides who has the address. An expired reservation SHALL be removed and the operation SHALL proceed. Re-registration after the cooldown SHALL create a wholly new identity with a new `UserId`; no membership, invitation, session or credential SHALL be inherited from the deleted account.

#### Scenario: Re-registration inside the cooldown
- **WHEN** an account is deleted and the same address registers 10 days later
- **THEN** the registration fails with `HEARTH_DUPLICATE_EMAIL`

#### Scenario: Re-registration after the cooldown
- **WHEN** the same address registers 91 days later
- **THEN** a new user with a new `UserId` and no inherited memberships is created

#### Scenario: Reserved and in-use emails answer the same body
- **WHEN** one user create hits a reserved address and another hits an address in use
- **THEN** both responses have the same status and a byte-identical body

#### Scenario: A directory creates a user again
- **WHEN** a client with the realm's SCIM provisioning token deletes a user and then creates a user with the same address
- **THEN** the create succeeds with a new `UserId`
- **AND** nothing of the deleted account is inherited
