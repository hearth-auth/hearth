## ADDED Requirements

### Requirement: Wrong second-factor codes lock the second factor
After five wrong second-factor codes of a user in a row, Hearth SHALL refuse every further code, also a correct one, for five minutes from the last guess. When the lock ends, one more wrong code SHALL lock it again. A correct code SHALL set the count to zero. A count below five SHALL be forgotten one day after the last wrong code.

#### Scenario: Wrong codes on several nodes
- **WHEN** a user types five wrong codes, spread over the three nodes of a cluster
- **THEN** each node refuses the next code, also when it is correct, and names the same time until the lock ends

#### Scenario: Two guesses at the same moment
- **WHEN** four wrong codes are counted and two nodes receive one more code each at the same moment
- **THEN** one of the two codes is checked, and the other is refused

#### Scenario: The lock ends
- **WHEN** five minutes have passed since the last guess and the user types a correct code
- **THEN** Hearth accepts it and starts the count at zero
