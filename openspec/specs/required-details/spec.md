# required-details Specification

## Purpose
The user details that an operator requires and lets the user type in: how `hearth.yaml` names them, the `COMPLETE_PROFILE` action of an account that lacks one, and the page that asks for them.
## Requirements
### Requirement: An operator names the details that a user may type in
`attribute_definitions.users[].ask_user` SHALL mark a required user attribute that Hearth asks the user for. It SHALL default to `false`.

- The server SHALL refuse a configuration that sets `ask_user: true` without `required: true`, or on an organization attribute.
- The server SHALL refuse a configuration that asks a question which no user can answer: a key that cannot be stored or that two attributes have, an enum without values or with a value that the page would not accept, or more attributes than one user can hold.
- The admin console SHALL NOT demand an `ask_user` value from an administrator who creates or edits a user.
- A required attribute without `ask_user` SHALL be refused when it is missing, as before.

#### Scenario: The value is not required
- **WHEN** `hearth.yaml` sets `ask_user: true` on a user attribute without `required: true`
- **THEN** the server does not start, and the message names the attribute

#### Scenario: A required value that the user may not type in
- **WHEN** a person signs up in a realm that requires `employee_id` without `ask_user`
- **THEN** no account is created

### Requirement: A new account without a detail waits for it
Creating a user without a value for an attribute that is `required` and `ask_user` SHALL succeed and SHALL give the account the required action `COMPLETE_PROFILE`. This SHALL hold for every way to create a user in a running realm: registration, invitation, identity provider, mail link, SCIM, CSV, import and the admin API.

- While `COMPLETE_PROFILE` is pending, the user SHALL get no token and no authorization code.
- An existing user SHALL NOT get the action when the operator adds an attribute to the configuration. An administrator can assign it.
- For an attribute with `ask_user`, a value without a visible character SHALL count as missing.
- An update of a user SHALL NOT remove a required attribute, with or without `ask_user`, and SHALL NOT empty one with `ask_user`.
- An update that supplies every missing value SHALL remove the action.

#### Scenario: Sign-up
- **WHEN** a person signs up in a realm that requires `phone` with `ask_user`
- **THEN** the account exists with the pending action `COMPLETE_PROFILE`

### Requirement: The page asks only for what is missing
`/required-action/COMPLETE_PROFILE` SHALL be the last required action of a sign-in, and SHALL lead to the earlier actions while any is pending. It SHALL show the attributes that are `required` and `ask_user` and that the user has no value for, and no other attribute.

- A submission SHALL change only the attributes that the page shows. Hearth SHALL ignore every other field, and SHALL NOT change a value that the user already has.
- An empty value, a value with control characters, a number or boolean attribute with a value of another kind, and a value outside `enum_values` SHALL be refused. The page SHALL then show the values that were typed, and the reason at the field that it belongs to.
- The values and the removal of the action SHALL be stored in one write.
- When the action is no longer pending on the account, a submission SHALL change nothing.
- When no value is missing, the page SHALL remove the action and continue the sign-in.
- A form without the token of its own sign-in SHALL be refused with `403`.
- The audit log SHALL record once that the user completed the action, and SHALL NOT contain the values.
- At a sign-in, a user who holds a second factor SHALL prove it before the page.

#### Scenario: The person fills in the page
- **WHEN** a new user signs in, types a phone number and submits the page
- **THEN** the account has the phone number and no pending action, and the sign-in continues to the application

#### Scenario: An extra field in the form
- **WHEN** the user adds the field of an attribute without `ask_user` to the form
- **THEN** that attribute does not change

