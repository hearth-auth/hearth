## ADDED Requirements

### Requirement: The consent page shows what an approval records
The page that asks for consent, in the browser and for a device, SHALL show everything that the approval stores in the disclosure set: for each requested scope its name, and the display name and description when the scope is a bundle; every permission the scope resolves to, with its display name; every claim that would be released to the client, with its targets. It SHALL name the protected resource and the organization that the consent is for. When the user already gave this client a consent that the server would look up for the request, the page SHALL mark every permission and claim that this consent does not cover as new, and SHALL mark a scope as previously granted only when the consent covers all of its permissions.

#### Scenario: A bundle got a permission more
- **WHEN** a user consented to `read:docs = [docs.read]`, and the operator adds `docs.list` to the bundle, and the client asks again
- **THEN** the page shows `docs.list` marked as new, and `read:docs` is not marked as previously granted

#### Scenario: A new claim
- **WHEN** the operator adds a mapper that releases `salary` to a client that holds consent, and the client asks again
- **THEN** the page shows `salary` marked as new

#### Scenario: A device
- **WHEN** a user enters the code of a device whose client asks for `read:docs`
- **THEN** the page shows the display name of `read:docs`, its permissions and the claims
