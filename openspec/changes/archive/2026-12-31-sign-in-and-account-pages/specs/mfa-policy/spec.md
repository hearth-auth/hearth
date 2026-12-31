## ADDED Requirements

### Requirement: The person chooses between an authenticator app and a passkey
After a first factor that is not a passkey, a person who holds an authenticator app and a passkey that the realm allows SHALL be able to use either. In the table of "One rule gives the next step of a sign-in", a row that asks for TOTP SHALL also accept the passkey of a person who holds one, except after a passkey sign-in. At a first set-up, a realm that offers both SHALL offer both. In a realm that sets `webauthn_required`, the set-up SHALL offer only the passkey, and a code SHALL NOT open a session: the person SHALL still prove the passkey.

#### Scenario: Both factors
- **WHEN** a person with an authenticator app and a passkey has entered the password
- **THEN** the code page offers the passkey, and the passkey page offers the code

#### Scenario: First set-up
- **WHEN** a realm requires MFA, offers `totp` and `webauthn`, and the person holds neither
- **THEN** the set-up page offers an authenticator app and a passkey

### Requirement: The account pages offer only the methods that the realm allows
The account page SHALL show the registration of a passkey and of an authenticator app only where `mfa_methods` allows the method. A request to register a passkey elsewhere SHALL answer `403` with `HEARTH_MFA_METHOD_NOT_ALLOWED`. A user SHALL be able to delete a passkey that the realm no longer allows.

#### Scenario: Realm without passkeys
- **WHEN** `mfa_methods` is `[totp]` and a user opens the account page
- **THEN** the page has no button to register a passkey, and a direct request answers `403`

### Requirement: Recovery codes are read leniently
Hearth SHALL ignore the case of a recovery code, and spaces and dashes in it. A code SHALL stay valid for one use, however it is typed.

#### Scenario: Lower case with a dash
- **WHEN** a user types a recovery code in lower case with a dash in the middle
- **THEN** the code is accepted, and no form of it is accepted again

### Requirement: A spent e-mail code says so
When an e-mail code has expired, was used, or has no attempts left, the page SHALL say so and SHALL point to "Send a new code". The page SHALL say this only to the browser for which the code was sent. The API SHALL answer as for a wrong code.

#### Scenario: Expired code
- **WHEN** a user types the right code after it has expired
- **THEN** the page says that the code has expired or was used up

### Requirement: Authenticator apps show the product name of the realm
The `otpauth` address SHALL carry the product name of the realm, without colons, as its issuer and in its label, percent-encoded.

#### Scenario: Realm with its own name
- **WHEN** a realm sets `web.product_name: "Acme"` and a user sets up an authenticator app
- **THEN** the app shows the entry under the name "Acme"

### Requirement: The verification link of a required action works in every browser
The link in the mail of `VERIFY_EMAIL` SHALL verify the address also in a browser without the open sign-in, and SHALL sign that browser in to nothing. One case differs: an account that has no way to sign in yet and is linked to no outside provider, in a realm that allows neither `password` nor `magic_link`, goes on to the set-up of its first passkey there, as after a registration. The browser with the open sign-in SHALL go on when its page is loaded again. Any other page of a required action that is opened without an open sign-in SHALL say so and SHALL point to the browser where the user signed in.

#### Scenario: Link opened on a phone
- **WHEN** a user signs in on a computer, opens the link on a phone and confirms there
- **THEN** the address is verified, the phone has no session, and the computer goes on after a reload
