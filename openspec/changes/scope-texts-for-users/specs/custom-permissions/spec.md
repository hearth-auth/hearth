## ADDED Requirements

### Requirement: Users see what a scope means
The consent page, the device page and the user's lists of applications SHALL show, for each scope bundle, its `display_name` and its `description` when it has one. The scope's name SHALL stay visible beside them. A bundle's texts SHALL come from the protected resource that the consent is for, or from the realm when the consent names no resource. The OIDC standard scopes SHALL have fixed texts. A scope without a declared text, or one that is no longer declared, SHALL show its name.

#### Scenario: A scope bundle on the consent page
- **WHEN** a third-party client asks for `read:docs`, declared with the `display_name` "Read your documents"
- **THEN** the consent page shows "Read your documents" and `read:docs`

#### Scenario: One application, two resources
- **WHEN** a user approved an application for the realm and for a protected resource
- **THEN** the list of applications shows each scope with the text of the place it was approved for

#### Scenario: A scope that is no longer declared
- **WHEN** the operator removes a bundle that a user consented to
- **THEN** the list of applications shows the scope's name
