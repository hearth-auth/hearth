## ADDED Requirements

### Requirement: The user quota counts for every way to create a user
`max_users` SHALL be checked for a user created through the admin API, the console, SCIM, an outside provider, registration or an invitation. Registration SHALL check it before it looks up the address, so that its answer does not depend on whether the address has an account. The count and the write are separate steps: simultaneous creations MAY pass the limit by as many as run at the same moment, and the next creation SHALL be refused.

#### Scenario: The realm is full
- **WHEN** a realm holds `max_users` users and any of these ways would create another
- **THEN** no user is created and the error is `HEARTH_QUOTA_EXCEEDED`

#### Scenario: Two users are created at the same moment
- **WHEN** one place is left and two creations run at the same moment
- **THEN** both can succeed, and the next one is refused

### Requirement: A refused password creates nobody
Where an administrator sets the first password of a new account, and in the first setup, the server SHALL check the password before it stores the account, and SHALL store both in one write. The first setup SHALL be repeatable with the same address until its mail was accepted for delivery. Outside dev mode it SHALL be closed once an administrator is active.

#### Scenario: The next try works
- **WHEN** the password is refused and the form is submitted again with the same address and a valid password
- **THEN** the account is created

#### Scenario: The setup mail fails
- **WHEN** the verification mail of the first setup cannot be sent
- **THEN** the setup link still works, and submitting the same address again sends a new mail

#### Scenario: An administrator is active
- **WHEN** an administrator is active and the setup link is opened
- **THEN** the page is not available, and no new setup token is made at the next start

### Requirement: A waiting user can get a new verification link
The server SHALL send a new working verification link when somebody registers the address of an account that waits for verification, and when a waiting user signs in with the right password. Earlier links SHALL keep working. A sign-in SHALL send at most one such mail an hour. Registering the address of any other account SHALL send its owner a mail without a token that points to the sign-in page. The registration page SHALL show the same text in every case.

#### Scenario: The first mail was lost
- **WHEN** a waiting user registers again
- **THEN** a mail with a working link is sent

#### Scenario: The address has an active account
- **WHEN** somebody registers the address of an active account
- **THEN** the page is the same as for a new address, and the owner gets a mail that says that the account exists

### Requirement: The verification page of a sign-in limits its mails
The page SHALL send at most one mail an hour when it is opened, and further mails only on a form submission that carries the page's token, at most three mails an hour in total. The mails SHALL pass the outbound email limits.

#### Scenario: The page is reloaded
- **WHEN** the page is opened again within the hour
- **THEN** no mail is sent

#### Scenario: The button is used too often
- **WHEN** three mails were sent within the hour and the button is used again
- **THEN** no mail is sent and the page says so
