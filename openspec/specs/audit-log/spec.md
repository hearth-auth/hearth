# audit-log Specification

## Purpose
How the audit log proves that nobody changed it: the hash chain, what its check finds, and how retention shortens it.
## Requirements
### Requirement: The audit chain follows the sequence numbers
Each audit event of a realm SHALL have a sequence number one higher than the event before it, and a hash over itself and the hash before it. The chain check, retention and the backup of a realm SHALL walk the events in the order of these numbers. The export of the console lists the events by their time. An event SHALL keep the time that the clock showed when it was recorded, also when that time is before the time of an earlier event.

#### Scenario: The clock is set back
- **WHEN** the clock is set back one hour between two events
- **THEN** both events keep the time the clock showed
- **AND** the chain check answers "ok"

#### Scenario: A backup after a clock step
- **WHEN** an archive holds a chain with a clock step and is restored into a realm without audit events
- **THEN** the restore accepts the chain and keeps the order and the times of its events

### Requirement: The chain check finds every change to the stored events
The check SHALL answer "not ok" when an event was changed, removed, doubled or moved to another number, or when the last event does not match the signed chain head. A write that runs at the same time SHALL NOT change the answer, and the check SHALL NOT hold up writes. One check per realm SHALL run at a time.

The check cannot find that a complete older state of a realm's log was put back together with its signed chain head. Regular exports outside the server show that.

#### Scenario: An event is missing
- **WHEN** one stored event of a realm was deleted outside Hearth
- **THEN** the check answers "not ok"

#### Scenario: Events are recorded during the check
- **WHEN** events are recorded while the check reads an intact chain
- **THEN** the check answers "ok"

### Requirement: Retention removes the beginning of the chain only
Retention by age and by count SHALL remove events from the lowest number on, without a gap, so that the events left stay checkable. Retention by age SHALL stop at the first event that is neither old enough nor dated in the future. An event dated in the future SHALL be removed only together with a later recorded event that is old enough.

#### Scenario: An event is dated too early
- **WHEN** an event is old enough by its time and an earlier recorded event is not
- **THEN** the event stays until the earlier one is removed

#### Scenario: An event is dated in the future
- **WHEN** the clock was wrong by a year for one event and later events have the right time
- **THEN** the event is removed together with the next recorded event that is old enough
- **AND** it does not keep later events from being removed

### Requirement: A very long retention removes nothing
A retention that reaches back before 1970 SHALL remove no event. The configuration check SHALL refuse a retention of more than 36,500 days. A realm whose retention fails SHALL NOT keep the retention of other realms from running.

#### Scenario: The retention is longer than the time since 1970
- **WHEN** a realm keeps its audit events for 36,500 days
- **THEN** retention removes none of them

#### Scenario: The retention is too long
- **WHEN** `hearth.yaml` sets a retention of 36,501 days
- **THEN** the configuration check refuses it and names the setting and the value

### Requirement: One password change is one event
A password change that proves the current password SHALL write one `credential_changed` event, with the user as the actor, and no `credential_set` event. A password that is set without the current one SHALL write `credential_set`.

#### Scenario: Password change on the account page
- **WHEN** a user changes the password on the account page
- **THEN** the audit log gets one `credential_changed` event with the user as the actor

