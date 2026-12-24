## ADDED Requirements

### Requirement: A used link from a mail proves the address of a waiting account
A password reset link, a link to set a first password, or a magic link that is used SHALL activate an account that waits for verification and SHALL mark its address as verified.

- If the address was never verified, the same write SHALL remove the password, the password history, second factors, passkeys and provider links that were set before. A password that the link sets SHALL be stored in that write. The accounts of the system realm SHALL keep their sign-in methods. An account that was active before and that an administrator set back to waiting SHALL be treated the same. Consents given to apps SHALL stay.
- The write SHALL end all sessions and every link mailed before. The audit log SHALL name what was removed.
- If the account, its sign-in methods or its access changes at the same moment, the server SHALL check the link again before it activates the account.
- An account that is active or disabled SHALL keep its status, its sign-in methods and the state of its address.
- An account that a magic link creates SHALL be active with a verified address.

#### Scenario: The verification mail was lost
- **WHEN** a waiting user asks for a password reset and sets a new password with the mailed link
- **THEN** the account is active, and the new password signs in

#### Scenario: Somebody else registered the address
- **WHEN** the owner of the address signs in with a magic link
- **THEN** the account is active, and the password of the registration does not work

#### Scenario: The account is disabled
- **WHEN** a password reset link is used for a disabled account
- **THEN** the account stays disabled

### Requirement: The account page says when no password is set
If a realm allows passwords and the signed-in user has none, the account page SHALL say that no password is set and SHALL link to the page that mails a link to set one, in place of the form that asks for the current password.

#### Scenario: The magic link removed a password that nobody proved
- **WHEN** the owner of the address signs in with a magic link and opens the account page
- **THEN** the page says that no password is set and links to the page that mails a link to set one

#### Scenario: The realm does not allow passwords
- **WHEN** a user without a password opens the account page of a realm that does not allow passwords
- **THEN** the page does not offer to set one

### Requirement: Deleting a user withdraws invitations to the address
Deleting a user SHALL withdraw every open invitation to the user's address in that realm, and the audit log SHALL record each one. Invitations that the user sent to other addresses SHALL stay valid.

#### Scenario: An invited user is deleted
- **WHEN** a user with an open invitation is deleted
- **THEN** the invitation link does not work, and an administrator can invite the address again
