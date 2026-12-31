# Hearth Go SDK

Go client for the [Hearth](https://github.com/hearth-auth/hearth) identity API.

> **SDK Specification:** This SDK must conform to the [Hearth SDK Common Specification](../../openspec/specs/sdk-support-contract/spec.md).

## Installation

```bash
go get github.com/hearth-auth/hearth/sdks/go/v6/hearth
```

The SDK needs Go 1.26.3 or later. SDK 6.x is for Hearth server 6.x: the SDK and the server have the same major version.

Name the package (`/hearth`), not only the module: `go get` on the module path alone
leaves out the dependencies, and the build then fails with `missing go.sum entry`.

The module path carries the major version:
`.../sdks/go/v6` for 6.x (`.../sdks/go/v5` for 5.x). Go resolves a v2 or later tag only for a module path that ends in
`/vN`. Until 2026-10, the path had no suffix, so `go get github.com/hearth-auth/hearth/sdks/go`
still stops at `v1.6.11`; the versions are listed at
`https://proxy.golang.org/github.com/hearth-auth/hearth/sdks/go/v6/@v/list`.

## Quick start

```go
import "github.com/hearth-auth/hearth/sdks/go/v6/hearth"

client := hearth.NewClient("https://hearth.example.com/realms/<your-realm>", "<your-realm>")
```

The realm is given by its name — in the address as `/realms/<name>`, or in the second argument. Every call goes under that issuer and sends no `X-Realm-ID` header. A realm UUID is refused with `*ConfigurationError`; the main client speaks realm names, not UUIDs.

`Client` wraps the Hearth HTTP API for auth code flows, token management, JWKS retrieval, and live RBAC claim resolution. All methods are safe to call concurrently.

The token, device-authorization, introspection, userinfo and JWKS URLs come from the discovery document at `{baseURL}/.well-known/openid-configuration`, fetched once per client; a failed discovery returns `*hearth.DiscoveryError`. Every HTTP call times out after `hearth.DefaultHTTPTimeout` (10 s); `hearth.WithHTTPTimeout(d)` sets another limit.

### ID tokens

The SDK does not verify ID tokens. `VerifyToken` accepts only access tokens: the header `typ` must be
`at+jwt` (RFC 9068), so it refuses an ID token and a refresh token.
To read who signed in, call the userinfo endpoint with the access token. If you need the
claims of the ID token itself, verify it with an OpenID Connect library: signature, `iss`,
`aud` (your client ID), `exp` and `nonce`.

### Audience

`VerifyToken` and every RBAC helper always check the access token's `aud` (RFC 9068 §4); the check cannot be turned off. The expected audience defaults to `hearth.DefaultAudience` (`"hearth"`), the audience Hearth mints when a client names no resource. When `token.audience` is set in `hearth.yaml`, use that value. An API registered as a protected resource sets its resource URI:

```go
client := hearth.NewClient("https://hearth.example.com/realms/<your-realm>", "<your-realm>",
    hearth.WithAudience("https://api.example.com"),
)

claims, err := client.VerifyToken(ctx, token)                       // checks the client's audience
claims, err = client.VerifyToken(ctx, token, "https://other.example") // overrides it for this call
```

An empty `WithAudience` value is ignored and keeps the default. The client ID is not the audience: only ID tokens are checked against a client ID (OIDC Core). A token whose `aud` does not contain the expected audience returns `*hearth.TokenAudienceError`.

---

## Auth code flow (with PKCE)

PKCE is the secure default for every OAuth authorization code flow — required for public clients, recommended for confidential clients.

```go
var client = hearth.NewClient(
    "https://hearth.example.com/realms/<your-realm>", "<your-realm>",
    hearth.WithClientCredentials("<client-id>", "<client-secret>"), // "" for a public client
)

// GET /login: build the URL with a fresh PKCE verifier and state, and keep both in the session.
func loginHandler(w http.ResponseWriter, r *http.Request) {
    login, err := client.BeginLogin(r.Context(), "https://app.example.com/callback", "openid profile email")
    if err != nil {
        http.Error(w, "login is not available", http.StatusBadGateway)
        return
    }
    setSession(r, "state", login.State)
    setSession(r, "code_verifier", login.CodeVerifier)
    http.Redirect(w, r, login.AuthorizationURL, http.StatusFound)
}

// GET /callback: check state, then the error, then exchange the code.
func callbackHandler(w http.ResponseWriter, r *http.Request) {
    state := getSession(r, "state")
    if state == "" || r.URL.Query().Get("state") != state {
        http.Error(w, "state mismatch", http.StatusBadRequest)
        return
    }
    if r.URL.Query().Get("error") != "" { // for example access_denied: the user pressed Deny
        http.Error(w, "the sign-in was refused", http.StatusForbidden)
        return
    }
    tokens, err := client.CompleteLogin(r.Context(), r.URL.Query().Get("code"),
        getSession(r, "code_verifier"), "https://app.example.com/callback")
    if err != nil {
        http.Error(w, "login failed", http.StatusBadGateway)
        return
    }
    // tokens.AccessToken, tokens.ExpiresIn (seconds), tokens.RefreshToken
    setSession(r, "refresh_token", tokens.RefreshToken)
    http.Redirect(w, r, "/", http.StatusFound)
}
```

`setSession` and `getSession` stand for your own server-side session.

Before the access token expires, get new tokens:

```go
tokens, err := client.RefreshTokens(ctx, "<client-id>", refreshToken)
```

### Sign in to an organization

`BeginLoginWith` takes further options. `Organization` is the organization's ID or its slug:

```go
login, err := client.BeginLoginWith(ctx, "https://app.example.com/callback", hearth.LoginOptions{
    Scopes:       []string{"openid", "profile", "email"},
    Organization: "acme",
})
```

The access token then carries the organization's ID as `oid`, and `InOrg` checks it. Without
`Organization` the token has no `oid`. A user who is not a member of the organization comes back to the callback
with `error=access_denied`.

`Prompt` sets the OpenID Connect `prompt` parameter (`login`, `none`, `consent`), and `Resource` is the URI of the API
that the access token is for.

---

## RBAC capabilities

Every helper below **verifies the token before reading any claim**: the EdDSA
signature against the realm's JWKS, plus `exp`, `nbf`, `iss` and `aud`. They return
`false` for an empty, malformed, expired, foreign, wrong-audience or unverifiable token. The
JWKS is cached, so the first call costs one HTTP round trip and later calls are
CPU-only.

> **Breaking change (security).** These four helpers gained a leading
> `ctx context.Context` parameter and now verify. Earlier releases decoded the
> JWT without checking its signature, so an `alg: none` forgery carrying
> `permissions: ["admin.write"]` was accepted. Pass your request context:
> `client.HasPermission(r.Context(), token, "…")`.

### `HasPermission(ctx, token, permission string) bool`

Returns `true` iff the token verifies and its `permissions` claim contains `permission`.

```go
if client.HasPermission(r.Context(), accessToken, "docs.versions.read") {
    renderVersionHistory()
}
```

### `HasRole(ctx, token, role string) bool`

Returns `true` iff the token verifies and its `roles` claim contains `role`.

```go
if client.HasRole(r.Context(), accessToken, "billing-admin") {
    renderBillingPanel()
}
```

### `InGroup(ctx, token, groupSlug string) bool`

Returns `true` iff the token verifies and its `groups` claim contains the group slug.

```go
if client.InGroup(r.Context(), accessToken, "engineering") {
    renderInternalToolingLink()
}
```

### `InOrg(ctx, token, orgID string) bool`

Returns `true` iff the token verifies and its `oid` claim equals the given org ID.

```go
// The value is the organization's ID, not its slug.
if client.InOrg(r.Context(), accessToken, "6f1d0c1e-3b9a-4c2e-9d7f-1a2b3c4d5e6f") {
    renderAcmeContent()
}
```

### `Permissions(ctx, token) (*MePermissionsResponse, error)`

Calls `GET /v1/me/permissions` and returns the **freshly-resolved** RBAC claim set from the server. Unlike the synchronous helpers above, this reflects any role/group assignments made since the JWT was issued.

```go
perms, err := client.Permissions(ctx, accessToken)
if err != nil {
    return fmt.Errorf("permissions: %w", err)
}
// perms.Roles, perms.Groups, perms.Permissions
```

Use `Permissions` when you need post-issuance accuracy (e.g., after an admin operation). For every other check, prefer the synchronous local helpers — they're faster and don't touch the network.

---

## UserInfo endpoint

Returns OIDC claims filtered by the granted scopes. `Sub` is always present; `Name` requires `profile` scope; `Email` and `EmailVerified` require `email` scope.

```go
info, err := client.UserInfo(ctx, accessToken)
if err != nil {
    return fmt.Errorf("userinfo: %w", err)
}
// info.Sub            — stable user identifier
// info.Name           — display name (if profile scope granted)
// info.Email          — email address (if email scope granted)
// info.EmailVerified  — bool (if email scope granted)
```

---

## Admin API

`AdminClient` wraps the `/admin/*` endpoints. Obtain one from any `Client` instance using a bearer token that carries the `hearth.admin` permission.

```go
admin := client.Admin(accessToken, realmUUID)
```

The admin API addresses a realm by its UUID (`GET /admin/realms`, or the realm page of the
console), not by the name the main client uses; a name is a `*ConfigurationError`.

`AdminClient` is a thin layer over a client generated from Hearth's OpenAPI document
(`generated/admin`, regenerated with `make sdk-admin-gen` from the repository root; never
edit it by hand). The generated client owns the routes and query parameters; `AdminClient`
adds the bearer token and `X-Realm-ID` header, these method names, and `*APIError` for
non-2xx responses.

### Users

```go
// Create a user
user, err := admin.CreateUser(ctx, hearth.CreateUserRequest{
    Email:       "alice@example.com",
    DisplayName: "Alice",
})

// Get a user by ID
user, err = admin.GetUser(ctx, "<user-id>")

// Update a user
name := "Alice Smith"
updated, err := admin.UpdateUser(ctx, "<user-id>", hearth.UpdateUserRequest{
    DisplayName: &name,
})

// List users (paginated, up to Limit records per page)
page, err := admin.ListUsers(ctx, hearth.ListOptions{Limit: 50})
// Next page: hearth.ListOptions{Limit: 50, Cursor: *page.NextCursor}
// page.Items: []User, page.NextCursor: *string (nil if last page)

// Delete a user
err = admin.DeleteUser(ctx, "<user-id>")
```

### Realms

```go
// Realms are provisioned via hearth.yaml, not the admin API — there is no
// CreateRealm and no UpdateRealm client method. The server answers 405 with
// "Realms are managed via hearth.yaml" to both POST /admin/realms and
// PATCH /admin/realms/{id}. Only read paths and deletion exist.

// Get a realm by ID
realm, err := admin.GetRealm(ctx, "<realm-id>")

// Delete a realm (cascades users, sessions, clients, assignments)
err = admin.DeleteRealm(ctx, "<realm-id>")
```

### Roles of a user

```go
// Give a user a role. OrgID limits it to one organization.
made, err := admin.AssignUserRole(ctx, "<user-id>", hearth.AssignUserRoleRequest{RoleID: "<role-id>"})

// The roles assigned directly, not through a group
assignments, err := admin.ListUserRoles(ctx, "<user-id>") // []hearth.RoleAssignment

err = admin.UnassignRole(ctx, made.Id.String())
```

Only a role that was made with `ScopeKind: "organization"` or `"any"` (in `CreateRoleRequest`) can be given in one organization. The default
is `realm`; the server answers `400` when the two do not fit.

### Organizations

```go
// Create an organization (refused in the system realm)
mfa := true
org, err := admin.CreateOrganization(ctx, hearth.CreateOrganizationRequest{
    Slug:        "acme",
    DisplayName: "Acme",
    MfaRequired: &mfa, // optional: members need MFA even where the realm does not
})

// Get, list and update. The slug is immutable; nil fields are unchanged.
org, err = admin.GetOrganization(ctx, org.Id.String())
page, err := admin.ListOrganizations(ctx, hearth.ListOptions{Limit: 50})
suspended := hearth.UpdateOrganizationStatus("suspended")
org, err = admin.UpdateOrganization(ctx, org.Id.String(), hearth.UpdateOrganizationRequest{
    Status: &suspended,
})

// Members: add at once, or invite by email (Hearth sends the link and never returns it)
member, err := admin.AddMember(ctx, "<org-id>", hearth.AddMemberRequest{UserId: "<user-id>", Role: "member"})
member, err = admin.UpdateMember(ctx, "<org-id>", "<user-id>", hearth.UpdateMemberRequest{Role: "admin"})
members, err := admin.ListMembers(ctx, "<org-id>", hearth.ListOptions{Limit: 50})
invitation, err := admin.CreateInvitation(ctx, "<org-id>", hearth.CreateInvitationRequest{
    Email: "bob@example.com",
    Role:  "member",
})
err = admin.RevokeInvitation(ctx, "<org-id>", invitation.Id.String())
err = admin.RemoveMember(ctx, "<org-id>", "<user-id>") // 409 for the last owner

// Extra org roles of a member (the user must already be a member; 409 otherwise)
err = admin.AddMemberRole(ctx, "<org-id>", "<user-id>", "billing")
roles, err := admin.ListMemberRoles(ctx, "<org-id>", "<user-id>") // []string
err = admin.RemoveMemberRole(ctx, "<org-id>", "<user-id>", "billing")

// Delete (refused when a member holds admin authority the caller lacks)
err = admin.DeleteOrganization(ctx, "<org-id>")
```

---

## Error handling

Non-2xx responses return `*APIError`, with one exception: when Hearth issues no tokens because the user has
pending actions, the call returns `*RequiredActionError`, with their names in `RequiredActions`.

```go
import (
    "errors"
    "fmt"

    "github.com/hearth-auth/hearth/sdks/go/v6/hearth"
)

tokens, err := client.ExchangeCode(ctx, req)
if err != nil {
    var apiErr *hearth.APIError
    if errors.As(err, &apiErr) {
        fmt.Println(apiErr.Message) // starts with "HTTP <status>: "
    } else {
        return fmt.Errorf("exchange code: %w", err)
    }
}
```

`APIError.StatusCode` is the HTTP status code. `APIError.Message` is the response body after the prefix
`HTTP <status>: `, for example `HTTP 404: {"error":"not found"}`.

The SDK reads at most 16 MiB of an answer (1 MiB for discovery and the keys). A larger answer is an error, not a cut-off result.

---

## Dev bootstrap (development only)

The bootstrap endpoint creates a realm, admin user, session, assigns the `realm.admin` role, and returns tokens. Available only when Hearth is running with `--dev`. In production, it returns 404.

```go
resp, err := hearth.Bootstrap(ctx, "http://localhost:8420")
if err != nil {
    panic(err)
}

// resp.RealmID      — UUID of the newly created realm
// resp.UserID       — UUID of the admin user
// resp.AccessToken  — short-lived JWT with hearth.admin permission
// resp.RefreshToken — opaque refresh token

// The main client speaks the realm's NAME (use its /realms/<name> address, or
// look the name up with admin.GetRealm(resp.RealmID)). The admin API uses the
// realm's UUID, which the bootstrap returns.
client := hearth.NewClient("http://localhost:8420/realms/<realm-name>", "")
admin  := client.Admin(resp.AccessToken, resp.RealmID)
```

---

## Type reference

```go
// Client — created by NewClient(baseURL, realmID string, opts ...ClientOption)
// All methods are goroutine-safe. WithAudience(aud) sets the expected access-token
// `aud` (default DefaultAudience = "hearth").

// AuthorizeRequest — argument to Client.Authorize
type AuthorizeRequest struct {
    ClientID     string `json:"client_id"`
    RedirectURI  string `json:"redirect_uri"`
    Scope        string `json:"scope"`
    State        string `json:"state"`
    ResponseType string `json:"response_type"` // default: "code"
    UserID       string `json:"user_id"`
}

// AuthorizeResponse — returned by Client.Authorize
type AuthorizeResponse struct {
    Code  string `json:"code"`
    State string `json:"state"`
}

// TokenRequest — argument to Client.ExchangeCode and Client.RefreshTokens
type TokenRequest struct {
    ClientID     string `json:"client_id"`
    GrantType    string `json:"grant_type,omitempty"`    // default: "authorization_code"
    Code         string `json:"code,omitempty"`
    RedirectURI  string `json:"redirect_uri,omitempty"`
    RefreshToken string `json:"refresh_token,omitempty"`
}

// TokenResponse — returned by token endpoints
type TokenResponse struct {
    AccessToken  string `json:"access_token"`
    IDToken      string `json:"id_token,omitempty"`
    TokenType    string `json:"token_type"`    // "Bearer"
    ExpiresIn    int    `json:"expires_in,omitempty"` // seconds
    RefreshToken string `json:"refresh_token"`
}

// UserInfoResponse — returned by Client.UserInfo
type UserInfoResponse struct {
    Sub           string `json:"sub"`
    Name          string `json:"name,omitempty"`
    Email         string `json:"email,omitempty"`
    EmailVerified bool   `json:"email_verified,omitempty"`
}

// MePermissionsResponse — returned by Client.Permissions
type MePermissionsResponse struct {
    Roles       []string `json:"roles"`
    Groups      []string `json:"groups"`
    Permissions []string `json:"permissions"`
    Scope       string   `json:"scope"`
}

// CreateUserRequest — argument to AdminClient.CreateUser
type CreateUserRequest struct {
    Email       string `json:"email"`
    DisplayName string `json:"display_name"`
}

// UpdateUserRequest — argument to AdminClient.UpdateUser (nil fields = no change)
type UpdateUserRequest struct {
    Email       *string `json:"email,omitempty"`
    DisplayName *string `json:"display_name,omitempty"`
    Status      *string `json:"status,omitempty"`
}

// User — user record from the API
type User struct {
    ID          string `json:"id"`
    Email       string `json:"email"`
    DisplayName string `json:"display_name"`
    Status      string `json:"status"`
    CreatedAt   int64  `json:"created_at,omitempty"` // Unix time in microseconds: time.UnixMicro(user.CreatedAt)
    UpdatedAt   int64  `json:"updated_at,omitempty"`
}

// UpdateRealmRequest — realm patch shape. No client method sends it: realms are
// provisioned from hearth.yaml and PATCH /admin/realms/{id} answers 405.
type UpdateRealmRequest struct {
    Name   *string `json:"name,omitempty"`
    Status *string `json:"status,omitempty"`
}

// Realm — realm record from the API
type Realm struct {
    ID        string `json:"id"`
    Name      string `json:"name"`
    Status    string `json:"status"`
    Config    any    `json:"config"`
    CreatedAt int64  `json:"created_at,omitempty"` // Unix time in microseconds
    UpdatedAt int64  `json:"updated_at,omitempty"`
}

// PageResponse[T] — paginated list response
type PageResponse[T any] struct {
    Items      []T     `json:"items"`
    NextCursor *string `json:"next_cursor"` // nil if last page
}

// RegisterClientRequest — argument to Client.RegisterClient
type RegisterClientRequest struct {
    ClientName   string   `json:"client_name"`
    RedirectURIs []string `json:"redirect_uris"`
}

// OAuthClient — returned by RegisterClient
type OAuthClient struct {
    ClientID     string   `json:"client_id"`
    ClientName   string   `json:"client_name"`
    RedirectURIs []string `json:"redirect_uris"`
    GrantTypes   []string `json:"grant_types"`
}

// APIError — returned for non-2xx responses
type APIError struct {
    StatusCode int
    Message    string // "HTTP <status>: " and the response body
}
```

## Authorization modes (HEA-921 / HEA-922)

Hearth supports three strategies for checking permissions on resource servers.
Each `OAuthClient` is configured with an `access_token_authorization` mode;
the SDK middleware must be configured with the **same** mode — mismatches are
always rejected, never silently downgraded.

### `ModeEmbedded` (default)

Permissions are baked into the JWT at issuance. The middleware verifies the
token's signature against the cached JWKS and then reads the claims locally —
no per-request network call. A token that fails verification is rejected with
HTTP 401 before any permission is read. The handler reads the verified claims
with `hearth.ClaimsFromContext(r.Context())`.

In every mode the middleware checks the token's audience, and the handler can
read the claims with `ClaimsFromContext`:

- No token: `401` with `WWW-Authenticate: Bearer realm="hearth"`.
- A token for another audience, one that does not verify (`ModeEmbedded`), or one
  that introspection reports inactive: `401` with `error="invalid_token"` added.
- In `ModeEmbedded`, keys that cannot be fetched (Hearth is unreachable): `503`. The token was not
  checked, so the answer does not say that it is invalid.
- A valid token without the permission: `403`. In `ModeDecision` the server
  answers a bad token like a missing permission, so it gets `403` too.

To write an adapter for another framework, call `client.AuthenticateToken(ctx, token)` and answer its error with
`hearth.RefusalResponse(err)`.

```go
mw := hearth.RequirePermission(client, "docs.edit", hearth.MiddlewareConfig{
    ExpectedMode: hearth.ModeEmbedded,
})
http.Handle("/docs", mw(docsHandler))
```

### `ModeDecision`

Each request calls `POST /oauth/authorize` for a live per-request decision.
Fail-closed: network errors deny the request.

```go
mw := hearth.RequirePermission(client, "docs.edit", hearth.MiddlewareConfig{
    ExpectedMode: hearth.ModeDecision,
})
http.Handle("/docs", mw(docsHandler))
```

You can also call the decision endpoint directly:

```go
org := "6f1d0c1e-3b9a-4c2e-9d7f-1a2b3c4d5e6f"
resp, err := client.CheckPermission(ctx, accessToken, hearth.CheckPermissionRequest{
    Permission:     "docs.edit",
    OrganizationID: &org, // optional: scope to an org (its id); nil leaves the check unscoped
})
if err == nil && resp.Allowed {
    // authorized
}
```

### `ModeIntrospection`

Each request calls `POST /introspect` (RFC 7662). The server re-resolves live
RBAC and echoes the configured mode back in the response. If the echoed mode is
missing or does not match `ExpectedMode` the middleware returns `403` without
falling back to a local check. The claims in the request context hold the live
roles, permissions and groups. `RequirePermission` panics with a `*ConfigurationError` without a
`ClientID` or a `ClientSecret`, so the mistake shows at startup.

```go
mw := hearth.RequirePermission(client, "docs.edit", hearth.MiddlewareConfig{
    ExpectedMode: hearth.ModeIntrospection,
    ClientID:     "my-resource-server",
    ClientSecret: os.Getenv("RS_SECRET"),
})
http.Handle("/docs", mw(docsHandler))
```

Direct introspection call:

```go
resp, err := client.Introspect(ctx, hearth.IntrospectRequest{
    Token:        accessToken,
    ClientID:     "my-resource-server",
    ClientSecret: os.Getenv("RS_SECRET"),
})
if err == nil && resp.Active {
    fmt.Println("live permissions:", resp.Permissions)
}
```

### Custom token extraction and denial

```go
mw := hearth.RequirePermission(client, "api.write", hearth.MiddlewareConfig{
    ExpectedMode: hearth.ModeEmbedded,
    TokenExtractor: func(r *http.Request) string {
        return r.Header.Get("X-Api-Token") // custom header
    },
    OnDenied: func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(http.StatusUnauthorized)
        _, _ = w.Write([]byte(`{"error":"unauthorized"}`))
    },
})
```

## Troubleshooting

**`DiscoveryError`** — verify `IssuerURL` is reachable and returns a valid `/.well-known/openid-configuration`.

**`JWKSFetchError`** — check network connectivity to the JWKS endpoint. The SDK retries once on a cache miss before returning this error.

**`TokenExpiredError`** — the token's `exp` claim is in the past. Refresh the token or re-authenticate.

**`TokenInvalidError`** — JWT signature does not match any key in the JWKS. If the server recently rotated keys the SDK will re-fetch once automatically; persistent failures indicate a key mismatch. A key that Hearth withdraws stops working when the cached key set expires (5 min by default, `WithJWKSTTL`).

**`TokenAudienceError`** — the token's `aud` claim does not contain the expected audience (`WithAudience`, default `"hearth"`). Set `WithAudience` to the resource URI the token was issued for; the client ID is not the audience.

See [openspec/specs/sdk-support-contract/spec.md](../../openspec/specs/sdk-support-contract/spec.md) Section 5 for the full error taxonomy.

---

## Agent Authentication (M5)

Enable in `hearth.yaml`:
```yaml
agent_auth:
  capabilities:
    identity: true   # /v1/agents, /.well-known/agent.json
    advanced: true   # /v1/aats, /v1/transaction-tokens
```

The SDK has no methods for these routes. An agent can make AATs and transaction tokens with its own token, and then leaves out its ID. The samples below use an administrator's token, with this helper:

```go
// post sends body as JSON with an admin bearer token, and returns the decoded answer.
func post(ctx context.Context, path string, body any) (map[string]any, error) {
    payload, err := json.Marshal(body)
    if err != nil {
        return nil, err
    }
    req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, bytes.NewReader(payload))
    if err != nil {
        return nil, err
    }
    req.Header.Set("Content-Type", "application/json")
    req.Header.Set("Authorization", "Bearer "+adminToken)
    req.Header.Set("X-Realm-ID", realmID)
    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        return nil, err
    }
    defer resp.Body.Close()
    if resp.StatusCode >= 300 {
        return nil, fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
    }
    var out map[string]any
    return out, json.NewDecoder(resp.Body).Decode(&out)
}
```

### Agent CRUD + sign-in

The answer carries the agent's login once; the agent then signs in at the token endpoint as any
confidential client does.

```go
agentBody := map[string]interface{}{
    "display_name": "my-agent",
    "owner_type":   "user",
    "owner_id":     ownerUserID,
    "scopes":       []string{"docs:read"},
}
agent, err := post(ctx, "/v1/agents", agentBody)
if err != nil {
    return err
}
login := agent["login"].(map[string]any)

resp, err := http.PostForm(baseURL+"/realms/"+realmName+"/token", url.Values{
    "grant_type":    {"client_credentials"},
    "scope":         {"docs:read"},
    "client_id":     {login["client_id"].(string)},
    "client_secret": {login["client_secret"].(string)},
})
if err != nil {
    return err
}
defer resp.Body.Close()
```

The realm must declare each scope (`docs:read` here, under `scopes` in `hearth.yaml`); an unknown
scope is refused. On its own, an agent gets only the scopes that its login lists. `POST /v1/agents/{id}/login/secret`
issues a new secret and ends the old one.

### DPoP-bound tokens (RFC 9449)

> The SDK does not check DPoP proofs. It therefore refuses a DPoP-bound access token (one with a `cnf` claim) with `401`, in every mode, and `VerifyToken` returns `*TokenInvalidError`. An API that uses this SDK cannot be called with a bound token; Hearth's own endpoints check the proof.
>
> A direct `Introspect()` call does not refuse it: Hearth answers `active: true`, and the answer does not say that the token is bound. Code that makes this call must refuse a token with a `cnf` claim itself.

Go's `crypto/ecdsa` and `crypto/elliptic` packages support EC P-256:

```go
import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/sha256"
    "encoding/base64"
    "encoding/json"
    "math/big"
)

priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
pub := priv.Public().(*ecdsa.PublicKey)

x := base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, 32)))
y := base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, 32)))

// JWK thumbprint (RFC 7638): SHA-256 of canonical JSON with lex-sorted required members
canonical, _ := json.Marshal(map[string]string{"crv": "P-256", "kty": "EC", "x": x, "y": y})
sum := sha256.Sum256(canonical)
thumbprint := base64.RawURLEncoding.EncodeToString(sum[:])

// Build and sign DPoP proof JWT — r||s raw signature (not DER)
// with a function of your own:
//   func makeDPopProof(priv *ecdsa.PrivateKey, htm, htu, nonce string) string

// Use as:  req.Header.Set("DPoP", makeDPopProof(...))
// Issued AT will contain: cnf: { jkt: "<thumbprint>" }
```

### RFC 8693 Token Exchange

The application that the subject token was issued to must list the agent ID in
`token_exchange_clients`. The new token holds the user's tool permissions for its scopes, nothing else.

```go
vals := url.Values{
    "grant_type":            {"urn:ietf:params:oauth:grant-type:token-exchange"},
    "subject_token":         {subjectToken},
    "subject_token_type":    {"urn:ietf:params:oauth:token-type:access_token"},
    "requested_token_type":  {"urn:ietf:params:oauth:token-type:access_token"},
    "scope":                 {"docs:read"}, // at most the subject token's scope
    "client_id":             {login["client_id"].(string)},
    "client_secret":         {login["client_secret"].(string)},
}
resp, _ := http.PostForm(baseURL+"/realms/"+realmName+"/token", vals)
// Exchanged token contains: act.sub = actorClientID (RFC 8693 §4.1)
```

### AATs and Transaction Tokens (Phase D)

```go
// Issue root AAT
rootAat, _ := post(ctx, "/v1/aats", map[string]interface{}{
    "agent_id": agent["id"],
    "tools":    []map[string]interface{}{{"tool": "read_docs", "actions": []string{"read"}}},
    "scope":    []string{},
    "expires_in_secs": 3600,
})

// Derive child AAT (narrowed scope)
childAat, _ := post(ctx, "/v1/aats/derive", map[string]interface{}{
    "parent_aat": rootAat["aat"],
    "tools":      []map[string]interface{}{{"tool": "read_docs", "actions": []string{"read"}}},
    "scope":      []string{},
    "expires_in_secs": 300,
})

// Issue transaction token (agent-a → agent-b, single-use, 60s TTL)
txn, _ := post(ctx, "/v1/transaction-tokens", map[string]interface{}{
    "requesting_agent_id": agent["id"],
    "target_agent_id":     targetAgent["id"],
    "txn_id":              "txn-" + uuid.New().String(),
})

// Consume (second call returns 409 — replay prevention)
_, _ = post(ctx, "/v1/transaction-tokens/consume", map[string]interface{}{
    "token": txn["token"],
})
```

### Draft-standard tracking

See the TypeScript SDK README for the full draft tracking table. Draft owner: **@therecluse26** (CTO).
