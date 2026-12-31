## MODIFIED Requirements

### Requirement: Signal-triggered actions are audited with their signal
Every action triggered by a risk signal MUST be recorded in the audit log, with the triggering signal as context.

#### Scenario: A signal-triggered action is recorded
- **WHEN** Hearth takes an action because of a risk signal
- **THEN** the action's audit event names that signal

#### Scenario: Regression — rate suspension is audited without its signal
- **WHEN** the rate monitor suspends an agent
- **THEN** the `AgentSuspended` event names the rate signal as its cause, and a failure to suspend or to write the event is reported rather than ignored
