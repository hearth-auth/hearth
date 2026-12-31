## REMOVED Requirements

### Requirement: Discovery advertises resource indicators
**Reason**: No standard defines `resource_indicators_supported`, and its value was always `true`.
**Migration**: Send the `resource` parameter (RFC 8707); it works as before. A client that read the field can drop the check.
