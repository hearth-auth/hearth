## ADDED Requirements

### Requirement: A repeated refresh gets the same successor
A refresh token SHALL have at most one successor. When a client presents a refresh token again within 10 seconds of the refresh that spent it, and the successor was not used yet, Hearth SHALL answer with that same successor and a new access token. This SHALL hold on every node of a cluster.

#### Scenario: The answer was lost
- **WHEN** a client refreshes on one node, does not get the answer, and sends the same request to another node within 10 seconds
- **THEN** the answer carries the refresh token that the first answer carried, and the user stays signed in

#### Scenario: Many requests at once
- **WHEN** 20 requests with the same refresh token arrive at the same time
- **THEN** each gets the same new refresh token

### Requirement: Every other old refresh token ends the grant
A refresh token that is not the current one and does not qualify for a repeat SHALL count as reused. Hearth SHALL refuse it and end the grant and its session.

#### Scenario: The repeat comes too late
- **WHEN** a client presents a refresh token more than 10 seconds after it was spent
- **THEN** the refresh is refused and the grant and its session end

#### Scenario: The successor was used
- **WHEN** a client presents a refresh token whose successor was already used
- **THEN** the refresh is refused and the grant and its session end

### Requirement: A repeat gives no more than the first refresh
All checks of a refresh SHALL run for a repeat. A repeat SHALL NOT extend the session or the refresh token. A revocation that is stored before the repeat SHALL win. Hearth SHALL NOT store or replicate a refresh token in a form that can be presented.

#### Scenario: The user was disabled in between
- **WHEN** a user is disabled after a refresh and the client repeats that refresh within 10 seconds
- **THEN** the repeat is refused

#### Scenario: The session keeps its end
- **WHEN** a client repeats a refresh 9 seconds after the first one
- **THEN** the session ends at the time that the first refresh set
