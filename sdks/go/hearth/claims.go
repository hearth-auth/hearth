package hearth

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"

	// Unlike encoding/json, this one tells "sub" from "Sub".
	josejson "github.com/go-jose/go-jose/v4/json"
)

// Claims is the spec §4 Claims API — a typed accessor for a decoded JWT payload.
//
// Construct via ParseClaims. All methods are local; no network call is made.
// Signature verification is the caller's responsibility.
type Claims struct {
	// Standard OIDC claims — field names match spec §4 identifiers so that
	// spec conformance tooling can locate them.
	subject     string
	issuer      string
	audiences   []string
	expiry      int64
	notBefore   int64
	issuedAt    int64
	jwtID       string
	scope       string
	scopes      []string
	roles       []string
	permissions []string
	groups      []string
	orgID       string
	orgGroups   []string
	tokenType   string
	raw         map[string]json.RawMessage
}

// rawClaims is the internal JSON shape of a Hearth JWT payload.
type rawClaims struct {
	Sub         string          `json:"sub"`
	Iss         string          `json:"iss"`
	Aud         audClaim        `json:"aud"`
	Exp         int64           `json:"exp"`
	Nbf         int64           `json:"nbf"`
	Iat         int64           `json:"iat"`
	Jti         string          `json:"jti"`
	Scope       string          `json:"scope"`
	Roles       []string        `json:"roles"`
	Permissions []string        `json:"permissions"`
	Groups      []string        `json:"groups"`
	OID         string          `json:"oid"`
	OrgGroups   []string        `json:"org_groups"`
	TokenType   string          `json:"token_type"`
	Extra       json.RawMessage `json:"-"`
}

// audClaim handles both single-string and array-of-string aud values.
type audClaim []string

func (a *audClaim) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*a = []string{s}
		return nil
	}
	var arr []string
	if err := json.Unmarshal(b, &arr); err != nil {
		return err
	}
	*a = arr
	return nil
}

// ParseClaims decodes the middle segment of a JWT and returns a Claims
// accessor. The signature is NOT verified.
//
// Returns TokenInvalidError when the string is not a valid JWT.
func ParseClaims(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, &TokenInvalidError{Reason: "expected three dot-separated segments"}
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, &TokenInvalidError{Reason: "base64 decode of payload failed: " + err.Error()}
		}
	}

	var rc rawClaims
	if err := josejson.Unmarshal(payload, &rc); err != nil {
		return nil, &TokenInvalidError{Reason: "JSON unmarshal of payload failed: " + err.Error()}
	}

	var rawMap map[string]json.RawMessage
	_ = josejson.Unmarshal(payload, &rawMap)

	scopes := splitScope(rc.Scope)

	return &Claims{
		subject:     rc.Sub,
		issuer:      rc.Iss,
		audiences:   []string(rc.Aud),
		expiry:      rc.Exp,
		notBefore:   rc.Nbf,
		issuedAt:    rc.Iat,
		jwtID:       rc.Jti,
		scope:       rc.Scope,
		scopes:      scopes,
		roles:       rc.Roles,
		permissions: rc.Permissions,
		groups:      rc.Groups,
		orgID:       rc.OID,
		orgGroups:   rc.OrgGroups,
		tokenType:   rc.TokenType,
		raw:         rawMap,
	}, nil
}

// Subject returns the sub (subject) claim.
func (c *Claims) Subject() string { return c.subject }

// Scope returns the raw space-delimited scope string from the scope claim.
func (c *Claims) Scope() string { return c.scope }

// Issuer returns the iss (issuer) claim.
func (c *Claims) Issuer() string { return c.issuer }

// Audiences returns the aud (audiences) claim, normalised to a slice.
func (c *Claims) Audiences() []string { return c.audiences }

// Expiry returns the exp claim as a Unix timestamp, or 0 if absent.
func (c *Claims) Expiry() int64 { return c.expiry }

// NotBefore returns the nbf claim as a Unix timestamp, or 0 if absent.
func (c *Claims) NotBefore() int64 { return c.notBefore }

// IssuedAt returns the iat claim as a Unix timestamp, or 0 if absent.
func (c *Claims) IssuedAt() int64 { return c.issuedAt }

// JwtID returns the jti claim, or an empty string if absent.
func (c *Claims) JwtID() string { return c.jwtID }

// Scopes returns the individual scopes from the scope claim.
func (c *Claims) Scopes() []string { return c.scopes }

// HasScope reports whether the token contains the given scope.
// Spec §4 predicate — delegates to the unexported hasScope helper.
func (c *Claims) HasScope(scope string) bool { return hasScope(c.scopes, scope) }

// HasRole reports whether the token's roles claim contains the given role.
// Spec §4 predicate — delegates to the unexported hasRole helper.
func (c *Claims) HasRole(role string) bool { return hasRole(c.roles, role) }

// HasPermission reports whether the token's permissions claim contains perm.
// Spec §4 predicate — delegates to the unexported hasPermission helper.
func (c *Claims) HasPermission(perm string) bool { return hasPermission(c.permissions, perm) }

// InGroup reports whether the token's groups claim contains the given group ID.
// Returns false when the claim is absent — never errors.
func (c *Claims) InGroup(groupID string) bool {
	return slices.Contains(c.groups, groupID)
}

// InOrg reports whether the token's oid claim matches the given org ID.
// Returns false when the claim is absent or orgID is empty — never errors.
func (c *Claims) InOrg(orgID string) bool {
	return orgID != "" && c.orgID == orgID
}

// TokenType returns the token_type claim value ("access", "refresh", or
// "required_action"). Returns an empty string when the claim is absent.
func (c *Claims) TokenType() string { return c.tokenType }

// OrganizationId returns the oid claim value, or an empty string when absent.
func (c *Claims) OrganizationId() string { return c.orgID }

// OrgGroups returns the org_groups claim (Keycloak-style group paths scoped to
// the organization). Returns nil when the claim is absent — never errors.
func (c *Claims) OrgGroups() []string { return c.orgGroups }

// Get returns a raw JSON message for the given claim key, or nil if absent.
func (c *Claims) Get(key string) json.RawMessage { return c.raw[key] }

// hasScope is an unexported predicate used by Claims.HasScope (spec §4).
func hasScope(scopes []string, scope string) bool { return slices.Contains(scopes, scope) }

// hasRole is an unexported predicate used by Claims.HasRole (spec §4).
func hasRole(roles []string, role string) bool { return slices.Contains(roles, role) }

// hasPermission is an unexported predicate used by Claims.HasPermission (spec §4).
func hasPermission(permissions []string, perm string) bool {
	return slices.Contains(permissions, perm)
}

func splitScope(scope string) []string {
	if scope == "" {
		return nil
	}
	parts := strings.Fields(scope)
	if len(parts) == 0 {
		return nil
	}
	return parts
}
