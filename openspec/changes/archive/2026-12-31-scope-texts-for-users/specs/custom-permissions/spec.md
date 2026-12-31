## ADDED Requirements

### Requirement: Users see what a scope means
The consent page, the device page and the lists of a user's applications SHALL show, beside the name of each scope, the `display_name` and the `description` of its bundle. The texts SHALL come from the protected resource that the consent is for, or from the realm when it names none. The OIDC standard scopes SHALL have fixed texts. A scope that is not declared, or no longer, SHALL show its name.

#### Scenario: A scope bundle on the consent page
- **WHEN** a third-party client asks for `read:docs`, declared with the `display_name` "Read your documents"
- **THEN** the consent page shows "Read your documents" and `read:docs`

#### Scenario: One application, two resources
- **WHEN** a user approved an application for the realm and for a protected resource
- **THEN** the list of applications shows each scope with the text of the place it was approved for

#### Scenario: A scope that is no longer declared
- **WHEN** the operator removes a bundle that a user consented to
- **THEN** the list of applications shows the scope's name

### Requirement: Users see which resource an approval is for
When the approval is for a protected resource, the consent page and the device page SHALL show that resource's `display_name`, or its URI when the resource is no longer declared.

#### Scenario: Consent for a protected resource
- **WHEN** a client asks for consent with a `resource` declared with the `display_name` "Acme Tools"
- **THEN** the page shows "for Acme Tools"

### Requirement: Text from outside changes nothing beside it
On these pages the name of an application, the name of a resource and the texts of a scope SHALL be isolated from the direction of the text around them, and a long name SHALL break into lines. The scope's name and the buttons SHALL stay visible.

#### Scenario: A name of the longest accepted length
- **WHEN** an application with a name of 256 characters without a space asks for consent
- **THEN** the page shows the whole name, the scopes and both buttons within the width of the screen
