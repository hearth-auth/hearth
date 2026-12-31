# Hearth REST API Error Codes

Hearth's REST error responses have an `error` and, for almost every refusal, a stable `error_code`. Branch on `error_code` where the answer has one. At the OAuth endpoints (`/token`, `/as/par`, `/revoke`, `/introspect`, `/device_authorization`) the `error` is the value that the OAuth standards name, such as `invalid_grant`, so an OAuth library can branch on it.

## Response Shape

```json
{ "error": "token expired", "error_code": "HEARTH_TOKEN_EXPIRED" }
```

For server-side (5xx) errors, `error_code` is `null` — internal detail is never exposed:

```json
{ "error": "internal error", "error_code": null }
```

## Error Code Registry

### Token Errors

| Code | Meaning |
|------|---------|
| `HEARTH_TOKEN_EXPIRED` | JWT or session token has expired. Refresh or re-authenticate. |
| `HEARTH_TOKEN_REVOKED` | Token has been explicitly revoked. Re-authenticate. |
| `HEARTH_TOKEN_INVALID` | Malformed token or bad signature. |
| `HEARTH_TOKEN_TOO_LARGE` | Resolved claim set exceeded a configured size limit. |

### Authentication / Credential Errors

| Code | Meaning |
|------|---------|
| `HEARTH_INVALID_CREDENTIAL` | Wrong password or credential. |
| `HEARTH_INVALID_CLIENT` | OAuth client not recognized or misconfigured. |
| `HEARTH_INVALID_GRANT` | Authorization grant is invalid, expired, or already consumed. |
| `HEARTH_INVALID_REDIRECT_URI` | Redirect URI does not match any registered URI for the client. |
| `HEARTH_UNSUPPORTED_GRANT_TYPE` | With `error=unauthorized_client`: the client may not use this grant type. With `error=unsupported_grant_type`: Hearth does not know the grant type. |
| `HEARTH_INVALID_CLIENT_ASSERTION` | The `client_assertion` of a `private_key_jwt` client is not valid. |
| `HEARTH_JWT_BEARER_ASSERTION_INVALID` | The `assertion` of a `jwt-bearer` grant is not valid. |
| `invalid_scope` | The request names a scope that the realm does not know, or that the client did not declare. |
| `invalid_target` | The `resource` or `audience` is not one that the client may ask for. |
| `invalid_dpop_proof` | The DPoP proof is missing, not valid, or made with another key. |
| `use_dpop_nonce` | Send the DPoP proof again with the nonce of the `DPoP-Nonce` response header. |

### MFA

| Code | Meaning |
|------|---------|
| `HEARTH_MFA_REQUIRED` | Authentication requires an MFA step before a session can be issued. |
| `HEARTH_MFA_INVALID_CODE` | TOTP or recovery code is incorrect. |
| `HEARTH_MFA_NOT_ENABLED` | MFA is not enrolled for this user. |
| `HEARTH_MFA_ALREADY_ENABLED` | MFA is already enrolled; disable before re-enrolling. |
| `HEARTH_LAST_SIGN_IN_METHOD` | The passkey is the last way to sign in to the account. Add another one first. |

### WebAuthn / Passkeys

| Code | Meaning |
|------|---------|
| `HEARTH_WEBAUTHN_REGISTRATION_FAILED` | WebAuthn registration ceremony failed. |
| `HEARTH_WEBAUTHN_AUTHENTICATION_FAILED` | WebAuthn authentication ceremony failed. |
| `HEARTH_WEBAUTHN_CREDENTIAL_NOT_FOUND` | Referenced WebAuthn credential does not exist. |
| `HEARTH_INVALID_ATTESTATION` | Attestation provided during registration is invalid, or its format is not `none`, `packed` or `fido-u2f`. |
| `HEARTH_INVALID_ASSERTION` | Assertion provided during authentication is invalid. |

### Device Authorization Flow

| Code | Meaning |
|------|---------|
| `HEARTH_AUTHORIZATION_PENDING` | Device authorization is waiting for user approval. Keep polling. |
| `HEARTH_SLOW_DOWN` | Device is polling too frequently. Increase polling interval. |
| `HEARTH_DEVICE_CODE_EXPIRED` | Device authorization code has expired. Restart the flow. |
| `HEARTH_DEVICE_CODE_DENIED` | Device authorization was denied by the user. |

### Cluster Availability

Cluster mode only (experimental). Each answers `503 Service Unavailable` with a `Retry-After`
header. See the
[clustering guide](./clustering.md#h-3--writes-to-a-follower-forwarded-to-the-leader-fixed).

| Code | Meaning |
|------|---------|
| `HEARTH_CLUSTER_UNAVAILABLE` | The cluster could not serve the request right now (no Raft leader reachable, the leader at its forwarding limit, or this node's reads fenced by replication lag), or a single node could not take another write (`storage.max_writes_in_flight` writes already in progress). The request wrote nothing — retry after `Retry-After`. |
| `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN` | A write may or may not have been applied (the connection to the leader was lost mid-call, it committed but this node has not applied it yet, or the request had made a write before the server could not go on). Re-read before retrying. |
| `HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN` | A membership change was proposed and its commit was not confirmed in time (the leader changed, or the call timed out). Read `GET /admin/cluster/members` before retrying. |

### Repeated Requests

| Code | Meaning |
|------|---------|
| `HEARTH_REQUEST_REPEATED` | An earlier request with the same `Idempotency-Key`, method, path and realm has made a change. Answers `409 Conflict`. This request changed nothing: read the current state. See [Repeat a request safely](./clustering.md#repeat-a-request-safely). |

### Disk Space

| Code | Meaning |
|------|---------|
| `HEARTH_DISK_FULL` | The volume of the data directory is almost full, so the server stores no new data. Answers `503 Service Unavailable` with a `Retry-After` header. Nothing was written. Reads, sign-outs, revocations and deletions still work. See [Data disk almost full](./disaster-recovery.md#data-disk-almost-full). |

### Cluster Membership

The `/admin/cluster/members` routes (cluster mode only, experimental) answer `409 Conflict` with
one of these codes when the leader refuses a change. A refused change changes nothing. A call
whose target state already holds is not refused: it answers success.

| Code | Meaning |
|------|---------|
| `HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS` | Another membership change is in progress: an uncommitted membership entry, a joint configuration, or another membership call on the leader. Retry when it has finished. |
| `HEARTH_CLUSTER_TOO_FEW_VOTERS` | The change would leave fewer voters than now, and fewer than 3. |
| `HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE` | The new voter set, or the joint configuration, has no majority among the voters that recently acknowledged the leader. |
| `HEARTH_CLUSTER_NODE_ID_USED` | The node ID is a member at another address, or it was removed. A removed ID is never reused. |
| `HEARTH_CLUSTER_ADDRESS_IN_USE` | Another member has the address. |
| `HEARTH_CLUSTER_LEARNER_NOT_READY` | The learner cannot become a voter yet. The body's `reason` is `not_caught_up` (retry later), `wrong_node_id`, `wrong_cluster`, `build_mismatch` or `kek_mismatch` (fix the node first). |
| `HEARTH_CLUSTER_TARGET_IS_LEADER` | The node to remove or replace is the leader. Move leadership first (`POST /admin/cluster/transfer-leadership`). |
| `HEARTH_CLUSTER_WRONG_ROLE` | The node ID in the body's `node_id` does not have the role the call acts on: promote needs a learner, remove needs a member, replace needs a voter and a learner to take its place. |

### Rate Limiting / Account Lockout

| Code | Meaning |
|------|---------|
| `HEARTH_RATE_LIMITED` | Request rate limit exceeded, or account temporarily locked after repeated failed attempts. Retry after the `Retry-After` seconds. |
| `HEARTH_ABUSE_CHALLENGE_REQUIRED` | `403` from a sign-in endpoint (`POST /v1/{realm}/auth/magic-link`, `POST /webauthn/auth/complete`) when the server wants a CAPTCHA before it continues. Resend the request with a solved `captcha_token`. Returned only when a CAPTCHA provider is configured; without one the same situation is a `429` `HEARTH_RATE_LIMITED`. |

### Account State

| Code | Meaning |
|------|---------|
| `HEARTH_EMAIL_UNVERIFIED` | Email address has not been verified. |
| `HEARTH_PASSWORD_EXPIRED` | Password has expired and must be reset before logging in. |
| `HEARTH_PASSWORD_REUSED` | New password matches a previously used password. |
| `HEARTH_AUTH_METHOD_NOT_ALLOWED` | Authentication method is not permitted by realm policy. |
| `HEARTH_MFA_METHOD_NOT_ALLOWED` | Second factor is not listed in the realm's `auth.mfa_methods`, so it may be neither enrolled nor presented. |

### Resource Not Found

| Code | Meaning |
|------|---------|
| `HEARTH_NOT_FOUND` | Requested resource (user, client, etc.) does not exist. |
| `HEARTH_SESSION_NOT_FOUND` | Session not found, expired, or revoked. |

### Realm State

| Code | Meaning |
|------|---------|
| `HEARTH_REALM_SUSPENDED` | Realm is suspended; all operations are denied. |
| `HEARTH_REALM_RESTORE_RUNNING` | Suspend, unsuspend or permanent deletion was requested while a backup restore works on the realm. Wait until the restore ends, or two minutes after its node stopped. Returned as `409`. |
| `HEARTH_REALM_IMPORT_UNFINISHED` | Unsuspend was requested for a realm whose `hearth migrate` import did not finish. Run the same import again, or take the realm out of `hearth.yaml`, reload Hearth and delete the realm. Returned as `409`. |
| `HEARTH_REALM_ARCHIVED` | Suspend or unsuspend was requested for a realm that is archived or being deleted; those realms follow `hearth.yaml` only. Returned as `409`. |
| `HEARTH_REALM_NOT_ARCHIVED` | Permanent deletion was requested for a realm that is not archived. Remove it from `hearth.yaml` and restart to archive it first. Returned as `409`. |

### Agents

| Code | Meaning |
|------|---------|
| `agent_not_ready` | The agent was reactivated, or its owner enabled again, less than 60 seconds after the stop, and it cannot get a token yet. Returned as `503 temporarily_unavailable` with `Retry-After`; send the request again after that many seconds. |

### Input Validation

| Code | Meaning |
|------|---------|
| `HEARTH_INVALID_INPUT` | Request input failed validation. |

### Conflicts / Duplicates

| Code | Meaning |
|------|---------|
| `HEARTH_DUPLICATE_EMAIL` | A user with this email already exists in the realm. |
| `HEARTH_DUPLICATE_REALM_NAME` | A realm with this name already exists. |
| `HEARTH_YAML_MANAGED_RESOURCE` | The resource is declared in `hearth.yaml`: it cannot be deleted at runtime (the next startup would re-create it), and an application's credentials and security profile (`jwks`, `assertion_public_key`, `profile`) cannot be changed at runtime (the next reload would undo the change — removing runtime-added keys from a secretless application would make it public). Change or remove the declaration and restart. Returned as `409`. |

### Organizations

| Code | Meaning |
|------|---------|
| `HEARTH_ORG_NOT_FOUND` | Organization not found. |
| `HEARTH_ORG_SUSPENDED` | Organization is suspended. |
| `HEARTH_ORG_ALREADY_MEMBER` | User is already a member of this organization. |
| `HEARTH_ORG_NOT_MEMBER` | User is not a member of this organization. |
| `HEARTH_ORG_LAST_OWNER` | Cannot remove the last owner of an organization. |
| `HEARTH_ORG_MEMBER_LIMIT` | Organization has reached its maximum member count. |
| `HEARTH_ORG_DUPLICATE_SLUG` | An organization with this slug already exists. |

### Invitations

| Code | Meaning |
|------|---------|
| `HEARTH_INVITATION_INVALID` | Invitation is invalid, expired, or already used. |
| `HEARTH_INVITATION_REQUIRES_SIGN_IN` | The invited address has an account. Sign in to that account, then open the invitation link. |
| `HEARTH_INVITATION_DUPLICATE` | An invitation for this email already exists. |

### Self-Service Registration

| Code | Meaning |
|------|---------|
| `HEARTH_REGISTRATION_DISABLED` | Self-service registration is disabled for this realm. |
| `HEARTH_REGISTRATION_DOMAIN_NOT_ALLOWED` | Email domain is not on the realm's allow-list. |
| `HEARTH_REGISTRATION_REQUIRES_INVITATION` | Registration requires a valid invitation token. |

### Passwordless / Magic Link

| Code | Meaning |
|------|---------|
| `HEARTH_MAGIC_LINK_INVALID` | Magic link token is invalid, expired, or already used. |
| `HEARTH_VERIFICATION_TOKEN_INVALID` | Email-verification token is invalid, expired, or already used. |
| `HEARTH_PASSWORD_RESET_TOKEN_INVALID` | Password-reset token is invalid, expired, or already used. |

### Consent

| Code | Meaning |
|------|---------|
| `HEARTH_CONSENT_REQUIRED` | User consent is required before issuing tokens. On a `refresh_token` grant it comes with `error=invalid_grant` and `error_description=consent_required`: send the user through `/authorize` again. |
| `HEARTH_ORG_ACCESS_DENIED` | The `organization` of an authorization request cannot be used: it is unknown, not active, or the user is not a member. One code for every case. |
| `HEARTH_CONSENT_TICKET_INVALID` | Consent ticket is invalid or expired. |
| `HEARTH_CONSENT_SCOPE_NOT_REQUESTED` | Approved scope was not in the original authorization request. |
| `HEARTH_CONSENT_NOT_FOUND` | No consent record exists for this client. |
| `HEARTH_CLIENT_MISMATCH` | `POST /authorize` named a client the bearer token was not issued to. A token may authorize only the client it was issued to; a first-party session token only a first-party client. A delegated token (one that carries `act`) may authorize no client. |

### Federation

| Code | Meaning |
|------|---------|
| `HEARTH_FEDERATION_UNKNOWN_CONNECTOR` | Named federation connector is not registered for this realm. |
| `HEARTH_FEDERATION_INVALID_STATE` | Federation state parameter is invalid or expired. |
| `HEARTH_FEDERATION_UPSTREAM_ERROR` | Upstream IdP returned an error during token exchange or userinfo fetch. |
| `HEARTH_FEDERATION_TOKEN_VERIFICATION_FAILED` | Upstream ID token failed signature or claims verification. |
| `HEARTH_FEDERATION_EMAIL_NOT_VERIFIED` | Upstream IdP returned `email_verified: false`. |
| `HEARTH_FEDERATION_LINK_CONFIRMATION_REQUIRED` | Federation login requires the user to confirm linking an existing account. |
| `HEARTH_FEDERATION_SIGN_IN_NOT_FRESH` | The app asked for a new sign-in, and the provider did not confirm one. |
| `HEARTH_FEDERATION_NOT_LINKED` | User has no linked external identity for this connector. |
| `HEARTH_FEDERATION_ALREADY_LINKED` | External identity is already linked (to this or another user). |

### SAML

| Code | Meaning |
|------|---------|
| `HEARTH_SAML_INVALID` | SAML message is invalid (parse, signature, replay, audience, or destination check). |
| `HEARTH_SAML_METADATA_FETCH_FAILED` | Fetching SAML IdP metadata failed. |
| `HEARTH_SAML_ENTITY_NOT_FOUND` | SAML entity (SP or IdP) is not registered for this realm. |
| `HEARTH_SAML_KEY_STEP` | The step does not fit the state of the realm's SAML signing key: there is no key yet, no new key waits, or one waits already. |

### SCIM

| Code | Meaning |
|------|---------|
| `HEARTH_DUPLICATE_SCIM_EXTERNAL_ID` | SCIM `externalId` is already associated with a different resource. |
| `HEARTH_VERSION_MISMATCH` | The resource changed after the version named in `If-Match`. Read it again and repeat the request. |

### Access Control

| Code | Meaning |
|------|---------|
| `HEARTH_FORBIDDEN` | Caller is not authorized to perform this operation. |
| `HEARTH_SYSTEM_REALM_PROTECTED` | Operation is not permitted on the system realm. |

## Notes

- Error codes are **additive** — new codes are added without breaking existing clients.
- `error_code` is `null` for all 5xx server errors. Clients should treat `null` as an opaque server failure.
- Outside the OAuth endpoints the `error` string is for display only and may change.
- Source of truth: [`src/protocol/error_codes.rs`](../../src/protocol/error_codes.rs).
