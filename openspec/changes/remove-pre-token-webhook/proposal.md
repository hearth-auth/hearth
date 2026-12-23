## Why

The pre-token webhook adds claims to a token from an operator's own service. No `hearth.yaml` key,
admin API or console setting could configure it: a file that named it was refused at startup.
Hearth has no users yet, so the feature goes instead of being finished.

## What Changes

- **BREAKING** The pre-token webhook, its realm setting and the error code
  `HEARTH_PRE_TOKEN_WEBHOOK_FAILED` are removed. Token issuance makes no outgoing request.

Use a claim profile to put user attributes in a token. Audit event webhooks are not affected.

## Capabilities

### Removed Capabilities
- `pre-token-webhook-failure`: every requirement goes.

### Modified Capabilities
- `client-authentication`: the webhook payload leaves the list of fields that name a client.

## Impact

Token issuance, realm settings, guides. A `pre_token_webhook` value in a stored realm is ignored.
