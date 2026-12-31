# Hearth Examples

Runnable demos of Hearth features. Each subdirectory is a self-contained
example you can copy, read, or run end-to-end against a local Hearth
server. The goal is *"show me what using this feature looks like from the
outside"* — not exhaustive coverage, not a template starter kit.

## Available examples

| Example | What it demonstrates | Runtime |
|---|---|---|
| [`oauth-consent-flow/`](./oauth-consent-flow/) | Browser-facing OAuth 2.0 / OIDC authorization code flow with the consent screen, per-scope approval, trusted-client bypass, and user-driven revocation. Hearth as an OIDC **provider**. | Node.js 22+ / TypeScript |
| [`federation-flow/`](./federation-flow/) | External IdP federation (social login): Hearth as an OIDC **relying party**. Local upstream built on `node-oidc-provider`, walkthrough of JIT provisioning, confirm-to-link, auto-link, and self-service unlinking. | Node.js 22+ / TypeScript |
| [`saml-flow/`](./saml-flow/) | SAML 2.0 with Hearth as a **Service Provider**. A Node driver acts as an external IdP: it signs a `<Response>`, POSTs it to Hearth's ACS, and checks that a replay is refused. Single-command runner. | Node.js 22+ (plain ESM) |
| [`scim-provisioning/`](./scim-provisioning/) | SCIM 2.0 (RFC 7643 + 7644) user and group provisioning: discovery, user CRUD with `externalId` idempotency, filter, pagination, PATCH, group membership reconciliation, and the resulting `Scim*` audit trail. Single-command runner. | Node.js 22+ (plain ESM, zero deps) |
| [`full-stack-demo/`](./full-stack-demo/) | Hearth as the identity layer of a full-stack app: a Vite/React SPA and a Go + Gin API server. | Node.js 22+, Go |
| [`go-gin/`](./go-gin/) | A minimal Gin server that verifies Hearth JWTs through the JWKS endpoint. | Go |
| [`go-echo/`](./go-echo/) | A minimal Echo v5 server: verified claims in a handler, and a route that needs a permission. | Go |
| [`python-fastapi/`](./python-fastapi/) | The same server with FastAPI and `HearthFastAPIDep`. | Python 3.11+ |
| [`python-django/`](./python-django/) | The same server with Django and `HearthDjangoMiddleware`. | Python 3.11+ |
| [`typescript-express/`](./typescript-express/) | The same server with Express and `hearthMiddleware`. | Node.js 22+ / TypeScript |
| [`typescript-fastify/`](./typescript-fastify/) | The same server with Fastify and `hearthFastifyHook`. | Node.js 22+ / TypeScript |
| [`typescript-nextjs/`](./typescript-nextjs/) | A minimal Next.js 14 (App Router) app with the OIDC authorization code flow and PKCE. | Node.js 22+ / TypeScript |
| [`large-scale-demo/`](./large-scale-demo/) | A multi-million-user Hearth instance on a laptop, with several realms, to see the storage model at scale. | Rust (`hearth` CLI) |
| [`auth0-migration-bundler/`](./auth0-migration-bundler/) | Auth0 → Hearth migration tooling: assembles a tenant from the Auth0 Management API (users, clients, organizations with members, roles with assignments) into a single JSON bundle that `hearth migrate auth0` can import. Covers the password-hash export caveat explicitly. | Node.js 22+ (`auth0` SDK) |
| [`auth0-migration/`](./auth0-migration/) | Auth0 → Hearth migration end-to-end (consume bundle): hand-authored `sample-bundle.json` (3 users with bcrypt/pending/blocked states, 2 clients, 1 org, 2 roles), annotated `hearth.yaml` with Auth0 → Hearth config mappings, and `./run.sh` that migrates, boots Hearth, and verifies login + permissions + JWKS via `verify.mjs`. Pairs with `auth0-migration-bundler/` for live tenants. | Node.js 22+ (zero deps) |
| [`keycloak-migration/`](./keycloak-migration/) | Keycloak → Hearth migration end-to-end: a committed sample realm export (3 users, 2 roles, 1 client), annotated `hearth.yaml` with Keycloak → Hearth key mappings, and a single `./run.sh` that migrates, boots Hearth on the migrated store, and verifies roles + JWKS via `verify.mjs`. | Node.js 22+ (zero deps) |
| [`agent-auth-smoke/`](./agent-auth-smoke/) | Smoke test of the agent-auth surface: agent CRUD, DPoP-bound tokens, RFC 8693 token exchange. `scripts/sdk-smoke-local.sh` runs it. | Bash, Node.js 22+, jq |
| [`rbac-smoke-test/`](./rbac-smoke-test/) | Smoke test of the RBAC lifecycle against a `--dev` server. | Bash |

### Rust probes

The `.rs` files at the top of `examples/` are Cargo examples of the `hearth` crate, not
demos. They are perf probes that the code or the tests cite: `hot_tier_cost.rs`,
`http_delta.rs` (with `support/hostenv.rs`, which `tests/perf_quiescence_gate.rs` tests),
`http_saturation.rs`, `saturation_throughput.rs`, `refresh_write_path.rs` (#890) and
`write_stall.rs` (#910: writes at a fixed rate on a disk with slow syncs). Run one with
`cargo run --release --example <name>`.

Contributions welcome — see [Adding a new example](#adding-a-new-example) below.

## Conventions

1. **Self-contained.** Each example directory has everything it needs:
   toolchain files (`package.json` / `go.mod` / `Cargo.toml`), a
   `hearth.yaml` configuring the server for the demo scenario, a
   `.env.example` if environment variables are involved, and a
   step-by-step `README.md`.

2. **Out of the Cargo workspace.** Hearth's workspace
   (`[workspace] members = [".", "simulation"]` in the root `Cargo.toml`)
   does not include the example directories. That keeps `cargo check` / `cargo build`
   / `cargo nextest` fast regardless of how many examples exist, and it
   lets each example pick whatever runtime fits the scenario — Node, Go,
   Python, Rust, Docker Compose — without polluting the main build.

3. **Each example has its own README.** The top-level README (this file)
   only lists what's available; the walkthrough lives with the code.

4. **Minimal dependencies.** Examples should showcase Hearth, not a
   specific framework. Prefer a hand-rolled Express/Gin/Flask app over a
   meta-framework; prefer the Hearth SDK for a given language over raw
   HTTP where an SDK exists.

5. **Demo, not production.** Every example is for learning. Shortcuts
   (in-memory session stores, hard-coded secrets, permissive CORS) are
   called out in the README so nobody copy-pastes them into a real
   system.

6. **The README is the product.** For an example, the walkthrough is the
   feature. Prerequisites, exact commands, expected output at each step,
   and pointers back to the relevant source code and specs should all be
   in the example's README.

## Adding a new migration provider example

Every new importer must ship a runnable example directory containing:

- [ ] `README.md` — full runbook (export → import → verify → troubleshoot)
- [ ] Sample fixture (`sample-export.json` or `sample-bundle.json`) — committed, minimal, no secrets
- [ ] Annotated `hearth.yaml` — source provider settings → Hearth keys
- [ ] `run.sh` — one command; MUST use `hearth serve --dev` and an ephemeral temp data dir (`mktemp -d`)
- [ ] `verify.mjs` — Node ESM, zero-dep; non-zero exit on any assertion failure
- [ ] CHANGELOG entry under `### Added`

Before merging, have a security review check the credential import messages.

## Adding a new example

1. Create a new subdirectory at the repo root: `examples/<feature>/`.
2. Add a `README.md` following the pattern in
   [`oauth-consent-flow/README.md`](./oauth-consent-flow/README.md):
   prerequisites → run steps → scenario walkthroughs → further reading →
   troubleshooting.
3. Include a minimal `hearth.yaml` tailored to the demo. Reference the
   top-level [`hearth.example.yaml`](../hearth.example.yaml) for the
   authoritative config schema; keep your own YAML focused on *just*
   what the scenario needs.
4. If the example needs a client app in a specific language, put it in a
   language-suffixed subdirectory (`client-ts/`, `client-go/`, etc.) so
   polyglot ports can live alongside each other.
5. Add the new example to the table at the top of this file.
6. Make sure `cargo check` and `cargo nextest run` still pass — new
   examples must not modify `src/` or `tests/`. If they do, that's a
   signal the feature has a missing surface, and the fix belongs in a
   code PR, not an example PR.
