## ADDED Requirements

### Requirement: Refused sign-ins are recorded with their method and address
Every refused sign-in SHALL write a `login_failed` audit event that names the method and the client's address when the server knows it. This covers Hearth's own sign-in: a password, a passkey, a sign-in link and a second factor. It covers a right proof for an account that is disabled, unverified, or closed while the person signs in. One refusal SHALL write one event. An attempt that stops before the check (a locked account, a limit for the address, an abuse guard, a method that the realm does not offer, except a sign-in link that is opened in the browser) SHALL write none. The refusal of a disabled account SHALL be recorded when the sign-in would open the session. A name that matches no account SHALL be recorded as `unknown_account`, never as typed.

#### Scenario: A passkey is refused
- **WHEN** a sign-in with a passkey fails its check
- **THEN** the realm's audit log holds a `login_failed` event with the method `passkey` and the client's address

#### Scenario: The right password for a disabled account
- **WHEN** a person gives the right password of a disabled account, and the second factor if the sign-in asks for one
- **THEN** the realm's audit log holds one `login_failed` event about that user with the method `password`, the reason `account_disabled` and the client's address

### Requirement: Refusals by the network list are recorded apart
A refusal by the realm's network list SHALL write a `login_failed` audit event with the reason `network_policy` and the client's address. The list is checked before any proof, so the event SHALL name a method and a user only when a session or a finished sign-in shows them. These events SHALL have a limit of their own, of the same size as the limit for failed sign-ins.

#### Scenario: The network list refuses a sign-in page
- **WHEN** an address that the realm's network list refuses opens a sign-in
- **THEN** the realm's audit log holds a `login_failed` event with the reason `network_policy`, the client's address and no method

### Requirement: The record tells claims, steps and faults apart
An event about an account that the caller only claimed SHALL say so. An event about the second step SHALL name the factor and the stage. A fault of the server itself SHALL NOT be recorded as a failed sign-in.

#### Scenario: A refused passkey names an account
- **WHEN** a refused passkey answer names a user that exists in the realm
- **THEN** the event is about that user and says that the account is only claimed

#### Scenario: Storage fails during a sign-in
- **WHEN** a storage error stops a sign-in
- **THEN** no `login_failed` event is written for it

### Requirement: The record of failed sign-ins is limited per realm
A server SHALL record at most 600 failed sign-ins of a realm in 10 minutes. Known and unknown accounts SHALL share this limit, so that the time of an answer does not show whether an account exists. Failed sign-ins over the limit SHALL be counted, and the next recorded event SHALL hold their number in `not_recorded`. The limit SHALL NOT apply to `login_locked` or to wrong codes of a second factor, which the account's own limits bound.

#### Scenario: A flood of failed sign-ins
- **WHEN** a realm has recorded 600 failed sign-ins in the current window and another one fails
- **THEN** no event is written for it, for a known or an unknown account
- **AND** the first failed sign-in after the window writes an event whose `not_recorded` counts the ones left out

#### Scenario: Another realm during a flood
- **WHEN** one realm is over its limit and a sign-in fails in another realm
- **THEN** the other realm records it
