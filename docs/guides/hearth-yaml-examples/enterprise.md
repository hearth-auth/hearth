# Enterprise Integrations — Examples 34–38

`hearth.yaml` snippets for SCIM provisioning, custom claim mappings,
production observability, and storage tuning.
Return to the [example index](./index.md) for a full list of all examples.

---

## Example 34 — SCIM provisioning

**Audience:** operators whose enterprise customers provision and de-provision user accounts
from an identity provider (Okta, Azure AD, Workday) using the SCIM 2.0 protocol.

```yaml
oidc:
  issuer: "https://auth.example.com"

email:
  transport: smtp
  from: "Auth <auth@example.com>"
  smtp:
    host: "smtp.example.com"
    port: 587
    encryption: starttls
    username: "${SMTP_USERNAME}"
    password: "${SMTP_PASSWORD}"

realms:
  enterprise:
    scim:
      bearer_token: "${SCIM_TOKEN}"    # static token; SHA-256-hashed before storage
    auth:
      registration:
        mode: invite_only              # SCIM is the only provisioning path
```

- The SCIM base URL is `/realms/enterprise/scim/v2` once `bearer_token` is set.
  Configure this URL and the plaintext token in your IdP's SCIM provisioning settings.
- `bearer_token` is stored as a SHA-256 hash; the plaintext value is never persisted.
  To rotate it, change the environment variable and restart Hearth.
- Set `registration.mode: invite_only` (or `disabled`) so users cannot self-register and
  bypass the SCIM-controlled user lifecycle.

---

## Example 35 — SAML SP registration (removed in 3.0.0)

Hearth no longer acts as a SAML Identity Provider, so `saml_service_providers` is gone and
a configuration that sets it refuses to start. Connect applications to Hearth over OpenID
Connect. Hearth still **consumes** SAML from your corporate IdP: see
`realms.<name>.federation.providers` with `type: saml` in the configuration reference.

---

## Example 36 — Custom claim mappings

**Audience:** operators who need to add, rename, or gate custom claims in access tokens,
ID tokens, or the UserInfo endpoint beyond Hearth's default claim set.

```yaml
oidc:
  issuer: "https://auth.example.com"

realms:
  acme:
    claims:
      mappings:
        # Embed assigned roles as a JSON array
        - claim: roles
          source: { source: roles_from_assignments }

        # Embed all effective permissions
        - claim: effective_permissions
          source: { source: effective_permissions }

        # Map a canonical user field to a custom claim name
        - claim: preferred_username
          source: { source: canonical_user_field, field: preferred_username }

        # Expose a profile attribute stored on the user record
        - claim: department
          source: { source: user_attribute, attribute: department }
          include_in_access_token: true
          include_in_id_token: true
          include_in_userinfo: true

        # Inject a static constant for all tokens issued by this realm
        - claim: iss_env
          source: { source: constant, value: "production" }
          include_in_access_token: true
          include_in_id_token: false
          include_in_userinfo: false

        # Gate a sensitive claim to requests that include a specific scope
        - claim: billing_account_id
          source: { source: user_attribute, attribute: billing_account_id }
          required_scopes:
            - billing
          include_in_userinfo: true
```

- `source` is a map whose `source` key names the kind. `roles_from_assignments`,
  `effective_permissions` and `org_context` need nothing more. `canonical_user_field`,
  `user_attribute` and `constant` also need their companion key (`field`, `attribute`, `value`)
  in the same map.
- `include_in_access_token` and `include_in_id_token` default to `true`. `include_in_userinfo`
  defaults to `false`. Set them explicitly when the defaults are wrong for your use case.
- `required_scopes` is an OR gate: the claim is included if the token has _any_ of the listed
  scopes. Use `allowed_clients` to restrict to specific client slugs.
- Only first-party applications get a custom claim. For a third-party application, add
  `first_party_only: false` to the mapping.
- Tier-1 reserved claim names (`sub`, `iss`, `aud`, `exp`, `iat`, `jti`, `permissions` and others) cannot be mapped.
  Hearth rejects the configuration with an error on startup.

---

## Example 37 — Production observability

**Audience:** operators deploying Hearth in a production environment with a centralized log
aggregator, distributed tracing collector, and ops alerting.

```yaml
observability:
  log_level: info          # trace | debug | info | warn | error
  log_format: json         # text | json — use json for log aggregators (Datadog, Loki)
  otlp:
    endpoint: "http://otel-collector.internal:4317"
    protocol: grpc          # grpc (default, port 4317) | http (port 4318)
    service_name: "hearth-prod"
    headers:
      x-honeycomb-team: "${HONEYCOMB_API_KEY}"   # omit if collector is unauthenticated

metrics:
  enabled: true             # expose Prometheus /metrics endpoint (default: false)

onboarding:
  notification_email: "ops@example.com"   # emailed the setup URL on first boot
  base_url: "https://auth.example.com"    # required with notification_email: the link in the email
```

- `observability.otlp` ships OpenTelemetry spans to any OTLP-compatible collector
  (Jaeger, Honeycomb, Grafana Tempo, AWS X-Ray via ADOT, etc.).
- `observability.log_format: json` is recommended in production; it makes structured fields
  (trace IDs, realm, user IDs) searchable in aggregators.
- `metrics.enabled` is `false` by default. With `true`, Prometheus can scrape `/metrics`.
- `onboarding.notification_email` is only used at first boot, before the admin account
  exists. Hearth emails the setup URL to this address so you can complete onboarding without
  tailing container logs.

---

## Example 38 — Storage tuning

**Audience:** operators sizing the hot tier and compaction schedule for production workloads,
or moving data to a non-default path.

```yaml
storage:
  data_dir: "/var/lib/hearth/data"   # default: "./data" in the working directory
  fsync: true                         # must be true in production — WAL durability
  hot_tier_capacity: 100000           # max entries held in the in-process hot tier
  # hot_tier_max_memory: 268435456   # alternative: size cap in bytes (256 MiB here)
  compaction:
    enabled: true
    interval_secs: 3600               # background SST compaction sweep every hour
```

- Set either `hot_tier_capacity` (entry count) or `hot_tier_max_memory` (byte cap), not both.
  `hot_tier_capacity` is simpler to reason about for a known dataset size.
- `fsync: true` is mandatory in production. Setting it to `false` loses WAL durability;
  `hearth serve --dev` does this for local development only.
- Compaction merges fragmented SST files and reclaims deleted-entry space. Lower
  `interval_secs` reduces space amplification at the cost of more background I/O.
- The WAL is always fsynced before acknowledging a write regardless of the `compaction`
  setting — compaction only affects SST merging, not write durability.

---
