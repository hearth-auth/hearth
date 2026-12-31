## ADDED Requirements

### Requirement: A mailed sign-in code works for as long as the mail says
Hearth SHALL accept a correct, unused code from a sign-in mail in the browser that started the sign-in until the time that the mail states. The time SHALL come from `email_code.ttl` of the realm. A new mail SHALL start the time again.

#### Scenario: Code typed late
- **WHEN** a user types the code 9 minutes after a mail that states 10 minutes
- **THEN** the sign-in continues

#### Scenario: Code typed too late
- **WHEN** a user types the code after the time that the mail states
- **THEN** Hearth refuses it
