## MODIFIED Requirements

### Requirement: A required-action page does only the step that the flow asks for
Hearth SHALL start or finish a step of the required-action flow only while that step is pending in the flow. A page request for another step SHALL be redirected to the step that is next, a JSON request for another step SHALL answer `409`, and both SHALL change nothing. Before the flow opens a session, Hearth SHALL read the stored actions of the user again. An action that an administrator added in the meantime SHALL come first.

#### Scenario: Step that is not pending
- **WHEN** a browser in a flow that asks only for `VERIFY_EMAIL` opens the page to set up an authenticator app
- **THEN** Hearth redirects to `VERIFY_EMAIL`, and no set-up is started

#### Scenario: Mail for a step that is not pending
- **WHEN** a browser in a flow that does not ask for `VERIFY_EMAIL` asks for the verification mail again
- **THEN** Hearth sends no mail and redirects to the step that is next

#### Scenario: One more action during the last step
- **WHEN** an administrator adds `VERIFY_EMAIL` to a user who is just setting a new password in the flow, and the user finishes that step
- **THEN** Hearth asks for `VERIFY_EMAIL`, and there is no session yet
