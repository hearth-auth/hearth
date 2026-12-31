# provider-sign-in Specification

## Purpose
What a user sees and what Hearth stores when a sign-in goes through an external provider (OIDC, SAML, or a social preset): the provider buttons, linking, new accounts, failed sign-ins, and the sessions of a removed link.

## Requirements

### Requirement: Provider buttons
The login page SHALL show a button for each connector of the realm, whatever its type, and the button SHALL start the sign-in at that provider. The button SHALL carry the page the user was going to. The registration page SHALL show the same buttons when anyone may register.

#### Scenario: Sign-in for an app
- **WHEN** an app sends a user to the login page and the user signs in with a provider button
- **THEN** the user returns to the app, also when an account link had to be confirmed on the way
- **AND** after an e-mail verification in the same browser, the next sign-in still leads to the app

#### Scenario: A SAML provider
- **WHEN** a user clicks the button of a SAML connector
- **THEN** the browser goes to that provider's sign-in address

### Requirement: A sign-in that does not finish
When the provider refuses, the user cancels, or the answer cannot be used, the server SHALL send the browser to the login page of the same realm, and the page SHALL say what happened. This includes a SAML response that fails its checks. The page SHALL show only its own texts, never text from the URL. If the request that began the sign-in is known, the login page SHALL keep the place where the user was going, and only a local address SHALL be kept. When a SAML response fails its checks, or a SAML address cannot start or match a sign-in, a caller that does not accept `text/html` SHALL get the JSON error of `saml-sp-profile` instead, with the same audit event and log line. Two answers are different: a first sign-in that the realm's registration policy does not admit, or whose verified address is still reserved after a deletion, is refused with `403`, and an OIDC callback with neither `code` nor `error`, in the browser that started the sign-in, is refused with `400`.

#### Scenario: The user cancels
- **WHEN** the provider answers that the user cancelled, over OIDC or SAML
- **THEN** the realm's login page shows a message and still knows where the user was going

#### Scenario: A SAML answer fails its checks in a browser
- **WHEN** a browser posts a SAML response with a wrong signature, for a sign-in that began in it
- **THEN** it is sent to the realm's login page, which says that the sign-in did not finish and still knows the app
- **AND** the audit log holds `saml_login_failed` with the reason `signature`

#### Scenario: The same answer from a program
- **WHEN** a caller that accepts only `application/json` posts that response
- **THEN** it gets `HEARTH_SAML_INVALID`

### Requirement: Confirming a link
In `confirm` mode the server SHALL link the outside identity only after the user proves that the local account is theirs, with the strongest proof that the account has (see `mfa-policy`), or with the link mailed to an active account that has no password, no TOTP and no passkey. A session of that account SHALL count only if it began after the link was offered. A form that carries no proof, a refused proof and a wrong password SHALL NOT use up the offer: the page SHALL take another try, within the usual limit of wrong passwords for the account, and SHALL say what was wrong when a proof was refused. In `auto` mode the server SHALL ask in the same way when the local account holds an administrative permission in the realm, or is owner or administrator of an organization. In both modes, an account that still waits for its first proof of the address SHALL be joined without the question when the provider verified the address, an administrator's account included. It SHALL get no session before the person opens the mailed link. A magic link SHALL lead back to the confirm page while a link waits for that account.

#### Scenario: An account without a password
- **WHEN** the local account has no password
- **THEN** the page asks for no password and offers a sign-in to the account, and after it the link can be made

#### Scenario: A mistyped password
- **WHEN** the user sends a wrong password on the confirm page and then the right one
- **THEN** the first answer is the same page with a message, and the second makes the link and goes on to the app

#### Scenario: An older session, or another user's
- **WHEN** the session began before the link was offered, or belongs to another account
- **THEN** no link is made

### Requirement: One identity of each provider
An account SHALL hold at most one identity of each connector, also when two are linked at the same time. A second one SHALL be refused until the first is unlinked. An account that still waits for its first proof of the address SHALL take the new identity in place of the earlier one. Both rows of a link SHALL be written together or not at all.

#### Scenario: The address moved to another person
- **WHEN** another user of the same connector arrives with the address of an account that is already linked
- **THEN** no link is made, and the first identity keeps its access

### Requirement: Links belong to the issuer
When a connector's issuer or type changes under the same key, the server SHALL remove the connector's links before it uses the new settings. A link that was offered, or a sign-in that was answered, under the old issuer SHALL be refused.

#### Scenario: The key points at another provider
- **WHEN** a user of the new issuer has the same user ID as a linked user of the old one
- **THEN** that user does not reach the old user's account

### Requirement: A mapped address is unverified
When `claim_mappings` takes the address from another claim and it differs from the token's own `email`, the server SHALL treat it as unverified, unless `email_verified` is mapped too.

#### Scenario: A user may edit the mapped claim
- **WHEN** a token says `email_verified: true` for its own address and the mapped claim names another address
- **THEN** no existing account is linked

### Requirement: User IDs that are not addresses
The server SHALL give a new account an address of its own when the provider names no usable address, or when links are switched off and an account has the address that the provider verified. That address SHALL be random, so that an account whose link is gone is never joined again by itself.

#### Scenario: A name with a colon or an at sign
- **WHEN** the user ID is `f:123:alice` or an address that a local account already uses, and the provider names no address
- **THEN** the sign-in creates a second account

#### Scenario: The link is gone
- **WHEN** a user without a usable address signs in after the link was removed
- **THEN** the sign-in follows the rules for a new user, and the old account is not joined

### Requirement: Return address
At a sign-in through a provider, the server SHALL refuse a `return_to` that contains a backslash or a control character, or that begins with two slashes. An absolute URL SHALL be accepted only for a configured origin.

#### Scenario: A value that a browser reads as another host
- **WHEN** a sign-in starts with such a `return_to`
- **THEN** the user lands on the account page of Hearth

### Requirement: Microsoft sign-in
The server SHALL refuse `type: microsoft` when it reads the configuration, and SHALL name `type: oidc` as the other way.

#### Scenario: Startup with a Microsoft connector
- **WHEN** `hearth.yaml` contains a connector with `type: microsoft`
- **THEN** the configuration is refused with that message

### Requirement: A new account comes with its link
The server SHALL write a new account and its link to the provider in one step, or neither. When another request made the link first, the person SHALL be signed in to the account that the link names. A first sign-in that fails SHALL NOT keep the person or an administrator from using the address later.

#### Scenario: Two first sign-ins at the same moment
- **WHEN** a new person finishes two sign-ins at the same moment
- **THEN** both end in one account

#### Scenario: An account with the address appears during the sign-in
- **WHEN** a directory creates an account with the address while the person signs in for the first time
- **THEN** no second account is made, and the sign-in goes on as it does for an address that has an account

#### Scenario: The first sign-in fails
- **WHEN** the connector changes while the account is being made
- **THEN** no account is made, and the next sign-in works

### Requirement: Mail to an address that gets no account
The server SHALL answer an unverified address that the registration policy admits and that gets no account in the same way as one that gets an account. The mail to it SHALL contain no link and SHALL say that the sign-in was not accepted.

#### Scenario: The address has an account
- **WHEN** a provider sends the address of an existing account and does not mark it as verified
- **THEN** the person sees the "check your email" page, and the mail has no link

### Requirement: Answers that sign nobody in
The server SHALL refuse a provider's answer with an empty user ID, also when the user ID comes from another claim or attribute. An answer whose address belongs to a disabled account SHALL make no other account, in every link mode; when the provider did not verify that address, it SHALL get the same page as every unverified address. An account disabled while its user signs in SHALL get no session. A refused answer, a disabled account and a suspended realm SHALL lead to the realm's login page with a message.

#### Scenario: A disabled account
- **WHEN** a provider sends the verified address of a disabled account and links are switched off
- **THEN** no account is made and the login page shows a message

#### Scenario: An empty user ID
- **WHEN** the user ID in the provider's answer is empty
- **THEN** no account is made and the login page shows a message

### Requirement: A realm's methods cover providers
When a realm lists its sign-in methods, the server SHALL allow sign-in through a provider only if the list holds `federation`. This SHALL cover every connector type, the start of a sign-in, the answer of the provider and an offered link. A configuration in which a realm has providers and its list leaves out `federation` SHALL be refused, with the realm and the setting in the message.

#### Scenario: The configuration contradicts itself
- **WHEN** a realm has providers and its list does not hold `federation`
- **THEN** the server does not start, and a reload keeps the settings from before

#### Scenario: The list leaves providers out
- **WHEN** the list of a realm with providers does not hold `federation`
- **THEN** the login page shows no provider button, a sign-in that is started or answered returns to the login page with a message, and no account, link or session is created

### Requirement: Sessions end with their link
A session SHALL record the connector that it began through. When the connector is removed or its issuer changes, the server SHALL end those sessions, and other sessions of the user SHALL stay. When a user unlinks a provider, the server SHALL end every session of the user in the same step. A refused unlink SHALL end none.

#### Scenario: The user unlinks a provider
- **WHEN** a user has one session through a provider and one through a password, and unlinks the provider
- **THEN** both sessions and their tokens end, and the browser goes to the login page of the user's realm, which says so

#### Scenario: The provider leaves the configuration
- **WHEN** a user has one session through a provider and one through a password, and the provider is removed
- **THEN** the session through the provider ends and the other one stays

#### Scenario: The link goes during a sign-in
- **WHEN** the link is removed while a session through it is being created
- **THEN** no session through it remains

### Requirement: Audit events name the Hearth user
The audit events of a completed provider sign-in, a new account and a new link SHALL name the ID of the Hearth user as the actor. The events of a completed SAML sign-in, a new account and a new link SHALL hold the user ID at the provider in their details.

#### Scenario: A SAML sign-in
- **WHEN** a person signs in through a SAML provider for the first time
- **THEN** the events for the sign-in, the account and the link have the Hearth user as the actor and the provider's user ID in the details

### Requirement: Userinfo fills in what the ID token leaves out
If a provider of type `oidc` or `google` has a `userinfo_endpoint` and its ID token lacks the claim for the address, for its verification or for the name (`email`, `email_verified`, `name`, or the claims that `claim_mappings` names instead), or another claim that `claim_mappings` names, Hearth SHALL ask that endpoint with the access token. An answer SHALL NOT replace a claim of the ID token. An answer whose `sub` differs from the ID token's, or is absent, SHALL NOT be used. If the endpoint fails, or its answer is not used, the sign-in SHALL be refused if the address, or the claim that `claim_mappings` names for `email` or `sub`, is still missing. Otherwise it SHALL go on with the ID token alone and the server log SHALL hold a warning. The address SHALL count as verified only if the answer that says so names the same address, also when the claims are mapped.

#### Scenario: The address comes only from userinfo
- **WHEN** the ID token holds no `email` and the userinfo answer for the same `sub` holds one
- **THEN** the sign-in uses that address

#### Scenario: Userinfo of another user
- **WHEN** the userinfo answer names another `sub`
- **THEN** nothing of the answer is used

#### Scenario: Userinfo fails and the address is missing
- **WHEN** the ID token holds no address and the userinfo endpoint answers `503`
- **THEN** the sign-in is refused with the reason `provider_error`, and no account is made

#### Scenario: Another address in userinfo
- **WHEN** the ID token and the userinfo answer name different addresses, and userinfo calls its own verified
- **THEN** the address of the ID token is used and counts as unverified

### Requirement: Standard asymmetric signatures are accepted
Hearth SHALL accept ID tokens signed with `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512` or `EdDSA`, with a key from the provider's key set that fits the algorithm. It SHALL refuse `none` and algorithms with a shared secret.

#### Scenario: An ES256 token
- **WHEN** the ID token is signed with `ES256` by a P-256 key in the key set
- **THEN** the signature is accepted

#### Scenario: An algorithm with a shared secret
- **WHEN** the ID token's header names `HS256`
- **THEN** the sign-in is refused with the reason `algorithm`

### Requirement: A failed sign-in names its cause to the administrator
If a check of a provider's ID token or a call to the provider fails, the audit event SHALL hold a reason that names the failed check, and the server log SHALL hold the detail, such as the expected and the received issuer, or the error that the provider's token endpoint answered. For a SAML provider, the audit event SHALL name the failed check, and the log SHALL name it when a check of the assertion fails (a replay is only in the audit event). Another refused return SHALL have a reason that names its kind: `denied`, `provider_refused`, `user_id`, `browser`, `parse`, `realm_suspended`, `rejected`, `link` or `session`. The page that the user sees SHALL NOT hold the detail. Neither log SHALL hold a token, a code or a secret.

#### Scenario: A wrong client secret
- **WHEN** the provider's token endpoint answers `401` with `invalid_client`
- **THEN** the audit event has the reason `provider_error`
- **AND** the server log names the status and `invalid_client`

#### Scenario: Another issuer
- **WHEN** the ID token's issuer is not the configured one
- **THEN** the audit event has the reason `issuer`
- **AND** the server log names both issuers

### Requirement: Provider settings that do nothing give a warning
`hearth config validate`, the start and a reload SHALL warn about a key of the other protocol (a SAML key on an OIDC provider, or the reverse), `claim_mappings` on `github` and `apple`, `slo_url`, a mapped field that Hearth does not know, a `leeway_seconds` above the limit, and a `token_endpoint`, `userinfo_endpoint` or `jwks_uri` that begins with `http://`, or that names `localhost` or an IP address that Hearth would refuse to call. Hearth SHALL NOT look up host names for this. A warning SHALL NOT stop the start.

#### Scenario: A single-logout address
- **WHEN** a SAML provider sets `slo_url`
- **THEN** `hearth config validate` succeeds and says that the address has no effect

### Requirement: A demanded new sign-in reaches the provider
When an authorization request with `prompt=login` or `max_age` waits for the sign-in, the server SHALL ask the provider for a new sign-in. It SHALL also ask when Hearth itself needs a new sign-in: when the browser holds a session of the realm whose sign-in is no longer recent and the person goes to a page of the console or the account, and when an app requires a second factor that the person has still to set up.

- For OIDC it SHALL send `max_age`, and `prompt=login` when no earlier sign-in will do. For SAML it SHALL send `ForceAuthn="true"`. For Google it SHALL ask for the account chooser, and for `auth_time` when the app made the demand. Apple has no such parameter, so the server only checks the answer.
- It SHALL refuse an answer whose `auth_time` or `AuthnInstant` is older than the request allows, with the connector's clock leeway. It SHALL use the same leeway when it decides whether that sign-in is recent enough for a protected change.
- For a demand of the app, it SHALL refuse an answer without that time too, and SHALL refuse a provider that can never give it before the browser leaves.
- The login page SHALL say so.
- The server SHALL hold the demand against the session when the authorization request goes on, so that a sign-in begun without the demand does not meet it.

#### Scenario: An old session at the provider
- **WHEN** an app sends `max_age=60`, and the provider answers with an `auth_time` two hours old
- **THEN** no session is made, and the login page says that the provider did not confirm a new sign-in

#### Scenario: A set-up needs a new sign-in
- **WHEN** an app requires a second factor, the person has none, and the provider's sign-in is 30 minutes old
- **THEN** the next sign-in asks the provider for a new one, and after it the person sets up the factor
- **AND** if the provider answers with the old time again, the login page says that it did not confirm a new sign-in

#### Scenario: GitHub
- **WHEN** an app sends `prompt=login` and the user picks a GitHub provider
- **THEN** the browser stays at the login page, which says that this provider cannot confirm a new sign-in

#### Scenario: The demand is left out
- **WHEN** a user starts the provider sign-in by hand without the waiting request, and then opens the authorization request with `prompt=login`
- **THEN** no code is issued before a sign-in that the provider confirms as new

### Requirement: An account without an address
If a provider sends no usable address, the server SHALL make up one that receives no mail. The server SHALL NOT put it in a claim of a token or of `/userinfo`, and the account pages SHALL NOT show it as the user's address or offer to send mail to it.

#### Scenario: Tokens of a user without an address
- **WHEN** an app with the scope `email` exchanges the code of such a user
- **THEN** the ID token and `/userinfo` hold no `email` and no `email_verified`

### Requirement: A mapped user ID is never replaced
When a provider's settings name the claim or attribute that holds the user ID (`sub` in `claim_mappings`, `external_sub` in `attribute_map`), and neither the ID token, a userinfo answer nor the assertion holds it, the server SHALL refuse the sign-in. It SHALL NOT use the provider's own user ID instead, because that value can be the mapped ID of another person. A claim with the value `null` and an attribute without a value SHALL count as missing. The login page SHALL say that the provider did not send the user ID and that an administrator can help. The audit event SHALL have the reason `user_id`, and the server log SHALL name the missing claim or attribute.

#### Scenario: The ID token lacks the mapped claim
- **WHEN** `sub` is mapped to `employee`, the provider has no `userinfo_endpoint`, and an ID token with `sub: "e-7"` and no `employee` arrives
- **THEN** nobody is signed in and no account is made, also when an account is linked to `e-7`
- **AND** the login page shows the message, and the server log names `employee`

#### Scenario: The assertion lacks the mapped attribute
- **WHEN** `external_sub` is mapped to `uid` and an assertion with a `NameID` and no `uid` arrives
- **THEN** nobody is signed in, and the `saml_login_failed` event has the reason `user_id`
