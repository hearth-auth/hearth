## ADDED Requirements

### Requirement: The names of Hearth's own token fields are reserved
Config load SHALL reject a mapping whose target is `token_type`, `fid` or `org_groups`, like a mapping to a Tier 1 name.

#### Scenario: A mapper targets `token_type`
- **WHEN** a realm maps `token_type` to a constant
- **THEN** config load fails and names the claim
