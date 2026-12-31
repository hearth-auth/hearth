// Package hearth provides a Go client for the Hearth identity API.
package hearth

// BootstrapResponse is returned by the dev bootstrap endpoint.
type BootstrapResponse struct {
	RealmID      string `json:"realm_id"`
	UserID       string `json:"user_id"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// AuthorizeRequest contains parameters for the authorization code flow.
type AuthorizeRequest struct {
	ClientID     string `json:"client_id"`
	RedirectURI  string `json:"redirect_uri"`
	Scope        string `json:"scope"`
	State        string `json:"state"`
	ResponseType string `json:"response_type"`
	UserID       string `json:"user_id"`
	// CodeChallenge is the PKCE challenge (RFC 7636). Required for public
	// clients and, by default, confidential clients. See [GeneratePKCE].
	CodeChallenge string `json:"code_challenge,omitempty"`
	// CodeChallengeMethod must be "S256" when CodeChallenge is set; Hearth
	// rejects "plain".
	CodeChallengeMethod string `json:"code_challenge_method,omitempty"`
}

// AuthorizeResponse is returned by the authorize endpoint.
type AuthorizeResponse struct {
	Code  string `json:"code"`
	State string `json:"state"`
}

// TokenRequest contains parameters for the token exchange.
type TokenRequest struct {
	ClientID     string `json:"client_id"`
	GrantType    string `json:"grant_type,omitempty"`
	Code         string `json:"code,omitempty"`
	RedirectURI  string `json:"redirect_uri,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	// CodeVerifier is the PKCE verifier (RFC 7636) matching the challenge
	// sent at authorize time. Required when the auth code was issued with a
	// challenge. See [GeneratePKCE].
	CodeVerifier string `json:"code_verifier,omitempty"`
}

// TokenResponse is returned by the token endpoint.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// DeviceAuthorizationResponse is returned by the device authorization endpoint (RFC 8628).
type DeviceAuthorizationResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// WebAuthnAllowCredential is an entry in the allow_credentials list during authentication.
type WebAuthnAllowCredential struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// StepUpAssertion is an assertion from an already-enrolled passkey, offered as
// a step-up proof. Every field is base64url without padding.
type StepUpAssertion struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle,omitempty"`
}

// StepUpProof proves possession of a credential the account already holds.
//
// Passkey enrolment refuses a request that carries no proof: an access token
// alone is one factor, and enrolling with it would turn a stolen token into a
// permanent credential. Build one with StepUpWithPassword, StepUpWithTOTPCode
// or StepUpWithAssertion.
type StepUpProof struct {
	Password  string           `json:"password,omitempty"`
	TOTPCode  string           `json:"totp_code,omitempty"`
	Assertion *StepUpAssertion `json:"assertion,omitempty"`
}

// StepUpWithPassword proves the step-up with the account password.
func StepUpWithPassword(password string) StepUpProof {
	return StepUpProof{Password: password}
}

// StepUpWithTOTPCode proves the step-up with a current authenticator code.
func StepUpWithTOTPCode(code string) StepUpProof {
	return StepUpProof{TOTPCode: code}
}

// StepUpWithAssertion proves the step-up with an already-enrolled passkey.
func StepUpWithAssertion(assertion StepUpAssertion) StepUpProof {
	return StepUpProof{Assertion: &assertion}
}

// WebAuthnRegistrationBeginResponse holds PublicKeyCredentialCreationOptions from the server.
type WebAuthnRegistrationBeginResponse struct {
	Challenge       string `json:"challenge"`
	RPID            string `json:"rp_id"`
	RPName          string `json:"rp_name"`
	UserID          string `json:"user_id"`
	UserName        string `json:"user_name"`
	UserDisplayName string `json:"user_display_name"`
	Attestation     string `json:"attestation"`
	Timeout         uint64 `json:"timeout"`
}

// WebAuthnRegistrationCompleteRequest carries the browser credential attestation to the server.
type WebAuthnRegistrationCompleteRequest struct {
	ClientDataJSON    string `json:"client_data_json"`
	AttestationObject string `json:"attestation_object"`
	Origin            string `json:"origin"`
	Discoverable      bool   `json:"discoverable,omitempty"`
}

// WebAuthnRegistrationCompleteResponse is returned after successful credential registration.
type WebAuthnRegistrationCompleteResponse struct {
	CredentialID string `json:"credential_id"`
	Algorithm    int64  `json:"algorithm"`
	Discoverable bool   `json:"discoverable"`
}

// WebAuthnAuthenticationBeginResponse holds PublicKeyCredentialRequestOptions from the server.
type WebAuthnAuthenticationBeginResponse struct {
	Challenge        string                    `json:"challenge"`
	RPID             string                    `json:"rp_id"`
	AllowCredentials []WebAuthnAllowCredential `json:"allow_credentials"`
	UserVerification string                    `json:"user_verification"`
	Timeout          uint64                    `json:"timeout"`
}

// WebAuthnAuthenticationCompleteResponse names the user whose passkey signed.
// It carries no token and starts no session.
type WebAuthnAuthenticationCompleteResponse struct {
	CredentialID string `json:"credential_id"`
	UserID       string `json:"user_id"`
	SignCount    int64  `json:"sign_count"`
}

// WebAuthnAuthenticationCompleteRequest carries the browser-signed assertion to the server.
type WebAuthnAuthenticationCompleteRequest struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle,omitempty"`
	Origin            string `json:"origin"`
}

// UserInfoResponse is returned by the userinfo endpoint.
type UserInfoResponse struct {
	Sub           string `json:"sub"`
	Name          string `json:"name,omitempty"`
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
}

// CreateUserRequest contains parameters for creating a user.
type CreateUserRequest struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
}

// User represents a user record from the API. Status is the proto name, e.g.
// `USER_STATUS_ACTIVE`.
type User struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"`
	// CreatedAt and UpdatedAt are Unix times in microseconds (time.UnixMicro).
	CreatedAt int64 `json:"created_at,omitempty"`
	UpdatedAt int64 `json:"updated_at,omitempty"`
}

// UpdateUserRequest contains parameters for updating a user.
//
// Status takes the proto name (`USER_STATUS_ACTIVE`, `USER_STATUS_DISABLED`,
// `USER_STATUS_PENDING_VERIFICATION`) or its short form (`active`, `disabled`,
// `pending_verification`); the client sends the proto name, the only form the
// server accepts.
type UpdateUserRequest struct {
	Email       *string `json:"email,omitempty"`
	DisplayName *string `json:"display_name,omitempty"`
	Status      *string `json:"status,omitempty"`
}

// Realm represents a realm record from the API.
type Realm struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Config any    `json:"config"`
	// CreatedAt and UpdatedAt are Unix times in microseconds (time.UnixMicro).
	CreatedAt int64 `json:"created_at,omitempty"`
	UpdatedAt int64 `json:"updated_at,omitempty"`
}

// UpdateRealmRequest contains parameters for updating a realm.
//
// Retained for callers that model a realm patch locally; no client method
// sends it. Realms are provisioned from hearth.yaml and the server answers 405
// to PATCH /admin/realms/{id} (audit 2026-08-28 §25.4).
type UpdateRealmRequest struct {
	Name   *string `json:"name,omitempty"`
	Status *string `json:"status,omitempty"`
}

// PageResponse represents a paginated list response.
type PageResponse[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// TrustLevel is a client's trust level, sent as the proto ClientTrustLevel name.
type TrustLevel string

const (
	// TrustLevelFirstParty marks an operator-owned client. It needs no user
	// consent and may receive the user's RBAC claims.
	TrustLevelFirstParty TrustLevel = "CLIENT_TRUST_LEVEL_FIRST_PARTY"
	// TrustLevelThirdParty marks an external client. It needs user consent and
	// never receives first-party-only claims.
	TrustLevelThirdParty TrustLevel = "CLIENT_TRUST_LEVEL_THIRD_PARTY"
)

// RegisterClientRequest contains parameters for registering an OAuth client.
//
// TrustLevel is optional; when empty the server default (third-party) applies.
type RegisterClientRequest struct {
	ClientName   string     `json:"client_name"`
	RedirectURIs []string   `json:"redirect_uris"`
	TrustLevel   TrustLevel `json:"trust_level,omitempty"`
	// TokenEndpointAuthMethod is optional. TokenEndpointAuthClientSecretBasic
	// or TokenEndpointAuthClientSecretPost creates a confidential client: the
	// server generates its secret and returns it once, in
	// OAuthClient.ClientSecret. Empty registers a public client.
	TokenEndpointAuthMethod TokenEndpointAuthMethod `json:"token_endpoint_auth_method,omitempty"`
}

// TokenEndpointAuthMethod is how a client authenticates at the token
// endpoint (RFC 7591 §2).
type TokenEndpointAuthMethod string

const (
	// TokenEndpointAuthClientSecretBasic sends the generated secret with HTTP Basic auth.
	TokenEndpointAuthClientSecretBasic TokenEndpointAuthMethod = "client_secret_basic"
	// TokenEndpointAuthClientSecretPost sends the generated secret in the request body.
	TokenEndpointAuthClientSecretPost TokenEndpointAuthMethod = "client_secret_post"
	// TokenEndpointAuthNone registers a public client.
	TokenEndpointAuthNone TokenEndpointAuthMethod = "none"
)

// OAuthClient represents an OAuth client record.
type OAuthClient struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
	GrantTypes   []string `json:"grant_types"`
	// ClientSecret is set only on the response that created a confidential
	// client, and never returned again: store it on receipt.
	ClientSecret string `json:"client_secret,omitempty"`
}

// MePermissionsResponse is returned by GET /v1/me/permissions.
//
// It carries the freshly-resolved RBAC claim set for the bearer-token
// user. Unlike HasPermission/HasRole/InGroup/InOrg (which read the
// cached set from the JWT), this response reflects the server's
// current role and group assignments.
type MePermissionsResponse struct {
	Roles       []string `json:"roles"`
	Groups      []string `json:"groups"`
	Permissions []string `json:"permissions"`
	Scope       string   `json:"scope"`
}

// AccessTokenAuthorizationMode controls how the SDK and middleware verify
// permissions for a given resource server client.
//
// Must be configured explicitly — the middleware will NOT silently fall back
// from one mode to another based on what claims happen to be present in the
// token.
type AccessTokenAuthorizationMode string

const (
	// ModeEmbedded uses JWT claims decoded locally. Zero network calls.
	// Requires the client to be registered with access_token_authorization=embedded.
	ModeEmbedded AccessTokenAuthorizationMode = "embedded"

	// ModeIntrospection calls POST /introspect on each request.
	// The server re-resolves live RBAC and echoes the configured mode.
	// Requires ClientID + ClientSecret in MiddlewareConfig.
	ModeIntrospection AccessTokenAuthorizationMode = "introspection"

	// ModeDecision calls POST /oauth/authorize on each request.
	// The server performs a per-request permission decision and returns allowed/denied.
	// Fail-closed: network errors result in denial.
	ModeDecision AccessTokenAuthorizationMode = "decision"
)

// IntrospectRequest contains parameters for token introspection (RFC 7662).
type IntrospectRequest struct {
	// Token is the access token to introspect. Required.
	Token string `json:"token"`
	// TokenTypeHint optionally hints at the token type.
	TokenTypeHint string `json:"token_type_hint,omitempty"`
	// ClientID is the authenticating resource-server client. Required.
	ClientID string `json:"client_id"`
	// ClientSecret is the resource-server client's secret. Required: Hearth's
	// introspection endpoint serves confidential clients only and answers a
	// public client with 401 invalid_client.
	ClientSecret string `json:"client_secret,omitempty"`
}

// IntrospectResponse is the RFC 7662 introspection response returned by POST /introspect.
type IntrospectResponse struct {
	// Active indicates whether the token is currently valid.
	Active bool `json:"active"`
	// Scope is the space-separated scope string.
	Scope string `json:"scope,omitempty"`
	// ClientID is the client that was issued this token.
	ClientID string `json:"client_id,omitempty"`
	// Sub is the subject (user or client) of the token.
	Sub string `json:"sub,omitempty"`
	// Exp is the expiration time (Unix seconds).
	Exp int64 `json:"exp,omitempty"`
	// Iat is the issued-at time (Unix seconds).
	Iat int64 `json:"iat,omitempty"`
	// TokenType describes the token type.
	TokenType string `json:"token_type,omitempty"`
	// Iss is the issuer.
	Iss string `json:"iss,omitempty"`
	// Mode is the access-token authorization mode of the client that asked.
	Mode string `json:"mode,omitempty"`
	// Permissions is the live-resolved permission set (Introspection/Decision modes only).
	Permissions []string `json:"permissions,omitempty"`
	// Roles is the live-resolved role set.
	Roles []string `json:"roles,omitempty"`
	// Groups is the live-resolved group set.
	Groups []string `json:"groups,omitempty"`
}

// CheckPermissionRequest contains parameters for POST /oauth/authorize (decision endpoint).
type CheckPermissionRequest struct {
	// Permission is the permission string to check. Required.
	Permission string `json:"permission"`
	// OrganizationID scopes the check to a specific organization. Leave it nil
	// for an unscoped check; a non-nil pointer, even to "", is sent to the
	// server, which denies an empty or unparseable organization (fail-closed).
	OrganizationID *string `json:"organization_id,omitempty"`
	// Resource is an optional RFC 8707 resource indicator.
	Resource string `json:"resource,omitempty"`
}

// CheckPermissionResponse is returned by POST /oauth/authorize.
type CheckPermissionResponse struct {
	// Allowed indicates whether the token holder has the requested permission.
	Allowed bool `json:"allowed"`
}

// ListOptions controls pagination for list endpoints (spec §12).
type ListOptions struct {
	// Limit is the maximum number of items to return. The server applies its
	// own default when Limit is zero.
	Limit int
	// Cursor is an opaque continuation token from a previous PageResponse.
	// Leave empty to start from the beginning.
	Cursor string
}

// CreateClientRequest contains parameters for creating an OAuth client via the admin API.
type CreateClientRequest struct {
	ClientName   string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
	GrantTypes   []string `json:"grant_types,omitempty"`
}

// UpdateClientRequest contains parameters for updating an OAuth client via the admin API.
type UpdateClientRequest struct {
	ClientName   *string  `json:"client_name,omitempty"`
	RedirectURIs []string `json:"redirect_uris,omitempty"`
}

// Role represents a realm-level role definition.
type Role struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	// ParentRoles holds the IDs of the roles this role inherits from.
	ParentRoles []string `json:"parent_roles,omitempty"`
	// ScopeKind says where the role can be assigned: `realm`, `organization` or `any`.
	ScopeKind string `json:"scope_kind,omitempty"`
	// CreatedAt and UpdatedAt are Unix times in microseconds (time.UnixMicro).
	CreatedAt int64 `json:"created_at,omitempty"`
	UpdatedAt int64 `json:"updated_at,omitempty"`
}

// CreateRoleRequest contains parameters for creating a role via the admin API.
type CreateRoleRequest struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	// ParentRoles holds the IDs (UUIDs) of the roles to inherit from.
	ParentRoles []string `json:"parent_roles,omitempty"`
	// ScopeKind says where the role can be assigned: `realm`, `organization` or
	// `any`. Empty: `realm`.
	ScopeKind string `json:"scope_kind,omitempty"`
}

// UpdateRoleRequest contains parameters for updating a role via the admin API.
// Nil fields are unchanged; a non-nil Permissions or ParentRoles replaces the
// whole list.
type UpdateRoleRequest struct {
	Name        *string  `json:"name,omitempty"`
	Description *string  `json:"description,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	ParentRoles []string `json:"parent_roles,omitempty"`
	ScopeKind   *string  `json:"scope_kind,omitempty"`
}

// Group represents a realm-level group definition.
type Group struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description,omitempty"`
	// CreatedAt and UpdatedAt are Unix times in microseconds (time.UnixMicro).
	CreatedAt int64 `json:"created_at,omitempty"`
	UpdatedAt int64 `json:"updated_at,omitempty"`
}

// CreateGroupRequest contains parameters for creating a group via the admin
// API. Slug is required: the server refuses a group without one.
type CreateGroupRequest struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description,omitempty"`
}

// UpdateGroupRequest contains parameters for updating a group via the admin
// API. Nil fields are unchanged.
type UpdateGroupRequest struct {
	Name        *string `json:"name,omitempty"`
	Slug        *string `json:"slug,omitempty"`
	Description *string `json:"description,omitempty"`
}

// APIError represents an error from the Hearth API.
type APIError struct {
	StatusCode int
	// Message is the response body after the prefix "HTTP <status>: ".
	Message string
}

func (e *APIError) Error() string {
	return e.Message
}

// LoginOptions holds the optional parameters of [Client.BeginLoginWith]. An
// empty field is not sent.
type LoginOptions struct {
	// Scopes are joined with a space; the default is "openid".
	Scopes []string
	// Organization is the ID or slug of the organization to sign in to. The
	// tokens then carry its ID as oid. A user who is not a member comes back to
	// the redirect URI with error=access_denied.
	Organization string
	// Prompt is the OpenID Connect prompt parameter, for example "login" or
	// "none".
	Prompt string
	// Resource is the URI of the API that the access token is for (RFC 8707).
	Resource string
}

// BeginLoginResult is returned by [Client.BeginLogin].
//
// Redirect the browser to AuthorizationURL, then persist State and CodeVerifier
// in the server session so they can be verified and supplied to [Client.CompleteLogin]
// on the callback route.
type BeginLoginResult struct {
	// AuthorizationURL is the fully-constructed PKCE authorization URL.
	// Redirect the browser here.
	AuthorizationURL string
	// State is a random CSRF-protection value.
	// Persist it in session storage and verify it matches the callback parameter.
	State string
	// CodeVerifier is the PKCE verifier.
	// Persist it in session storage and pass it to CompleteLogin.
	CodeVerifier string
}
