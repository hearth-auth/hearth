## ADDED Requirements

### Requirement: A new MFA requirement holds for tokens at once
When the token endpoint redeems an authorization code, a refresh token or a device code, or exchanges a token of a user, it SHALL compare the proof of the sign-in behind it with the MFA requirement in force for the user and the application, and with `webauthn_required`. If the proof does not satisfy them, it SHALL answer `400` with `invalid_grant` and issue nothing. The refusal SHALL NOT use up a refresh token or a device code, and SHALL NOT end the session. An access token that is already issued stays valid until it expires.

#### Scenario: The realm starts to require MFA
- **WHEN** a user signed in to an app without a second factor, and the realm then turns `mfa_required` on
- **THEN** the next refresh of the app is refused with `invalid_grant`

#### Scenario: The user had proved a factor
- **WHEN** a user signed in with a passkey, a TOTP code or a recovery code, and the realm then turns `mfa_required` on
- **THEN** the app refreshes its tokens as before

#### Scenario: One application starts to require MFA
- **WHEN** an application gets `mfa_required: true` and a user of it signed in without a second factor
- **THEN** the grants of that application are refused, and those of the user's other applications are not

#### Scenario: A token without a user
- **WHEN** a client exchanges a token that it got for itself in a realm that requires MFA
- **THEN** the MFA requirement does not refuse it
