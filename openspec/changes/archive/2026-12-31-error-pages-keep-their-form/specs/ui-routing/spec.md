## ADDED Requirements

### Requirement: A hosted form can be sent again after an error
A hosted sign-in, second-factor, set-up or registration page that shows its form again after an error SHALL carry a valid form token, so that the next correct input is accepted.

#### Scenario: Right password after a wrong one
- **WHEN** a user enters a wrong password, and then the right one on the page that follows
- **THEN** the user is signed in

#### Scenario: Right code after a wrong one
- **WHEN** a user enters a wrong e-mail code or a wrong first TOTP code, and then the right one on the page that follows
- **THEN** the code is accepted

#### Scenario: Corrected registration
- **WHEN** the two passwords of a registration differ, and the user corrects them on the page that follows
- **THEN** the registration goes through

### Requirement: The overload page leads back
When Hearth refuses a password or recovery code because it is too busy, it SHALL answer `503` with `Retry-After` and a link to the page the user came from, with the same realm and `return_to`. The pages that change the address, unlink a provider or link one while signed in, and the page for a new admin token, SHALL show their form again, with `Retry-After`, instead. The refusal SHALL NOT use up a single-use ticket.

#### Scenario: Overload at a realm's sign-in page
- **WHEN** the server refuses a sign-in at `/ui/realms/acme/login` because it is too busy
- **THEN** the page links to `/ui/realms/acme/login` with the same `return_to`

#### Scenario: Overload while linking an outside sign-in
- **WHEN** the server is too busy to check the password that links an outside sign-in
- **THEN** the same confirmation page opens again and accepts the password
