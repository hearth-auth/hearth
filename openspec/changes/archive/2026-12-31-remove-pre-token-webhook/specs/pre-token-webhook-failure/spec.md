## REMOVED Requirements

### Requirement: The pre-token webhook fails closed by default
**Reason**: No setting could configure the webhook, so no released server ever called one.
**Migration**: Use a claim profile to add claims to a token.

### Requirement: Reserved claims cannot be overridden
**Reason**: No setting could configure the webhook, so no released server ever called one.
**Migration**: Use a claim profile to add claims to a token.
