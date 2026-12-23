package hearth

import (
	"context"
	"errors"
	"net/http"
)

// MiddlewareConfig configures a RequirePermission middleware factory.
type MiddlewareConfig struct {
	// ExpectedMode is required. Controls how the middleware evaluates permissions.
	//   ModeEmbedded      — verifies the JWT against the cached JWKS, then reads
	//                       its permissions claim. No per-request network call.
	//   ModeIntrospection — calls POST /introspect; requires ClientID + ClientSecret.
	//   ModeDecision      — calls POST /oauth/authorize; fail-closed on network errors.
	//
	// The middleware never silently falls back from one mode to another regardless
	// of what claims are present in the token.
	ExpectedMode AccessTokenAuthorizationMode

	// ClientID and ClientSecret are required when ExpectedMode is ModeIntrospection.
	ClientID     string
	ClientSecret string

	// TokenExtractor extracts the bearer token from an incoming request.
	// Defaults to extracting from the Authorization: Bearer <token> header.
	TokenExtractor func(r *http.Request) string

	// OnDenied is called when the middleware rejects a request with a valid
	// token that lacks the permission, or when introspection or the mode check
	// fails (403 Forbidden). Defaults to writing HTTP 403.
	OnDenied func(w http.ResponseWriter, r *http.Request)

	// OnUnauthorized is called when the middleware rejects a request for its
	// token (401 Unauthorized): no token, a token that does not verify, a token
	// that introspection reports inactive, or a session version that is revoked
	// or stale. Defaults to writing HTTP 401.
	//
	// Before calling it, the middleware sets the WWW-Authenticate challenge
	// (RFC 6750 §3): `Bearer realm="hearth"` for a request without a token,
	// with `error="invalid_token"` added for a token it rejects.
	//
	// It is not called when the keys cannot be fetched: the middleware then
	// answers 503 itself, because the token was never checked.
	//
	// Note: when cfg.ExpectedMode is ModeEmbedded and WithSessionVersions was
	// configured on the client, sv-related rejections call OnUnauthorized, not
	// OnDenied, to match the 401 semantics prescribed by RFC HEA-930 § 8.
	OnUnauthorized func(w http.ResponseWriter, r *http.Request)

	// OnRequiredAction is called when the token has token_type == "required_action"
	// (spec §6 rule 6) and verifies. It must answer HTTP 401; the middleware
	// never calls next for such a token, and sets the WWW-Authenticate challenge first.
	//
	// When nil, the middleware falls back to OnUnauthorized. Providing this
	// handler lets callers distinguish a required-action rejection (and access the
	// typed RequiredActionError with pending action names) from a generic 401.
	OnRequiredAction func(w http.ResponseWriter, r *http.Request, err *RequiredActionError)
}

// contextKey is the type of the request-context keys this package sets.
type contextKey struct{ name string }

// ClaimsContextKey is the request-context key under which RequirePermission
// stores the verified token's *Claims before it calls the next handler. Read
// it with ClaimsFromContext.
var ClaimsContextKey = &contextKey{"hearth-claims"}

// ClaimsFromContext returns the claims of the token that RequirePermission
// accepted for this request, in every mode. In ModeIntrospection the roles,
// permissions and groups are the live ones from the introspection answer. It
// reports false when the request did not pass RequirePermission.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	claims, ok := ctx.Value(ClaimsContextKey).(*Claims)
	return claims, ok && claims != nil
}

// bearerToken is the default TokenExtractor: strips "Bearer " prefix.
func bearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if len(auth) > 7 && auth[:7] == "Bearer " {
		return auth[7:]
	}
	return ""
}

// forbiddenHandler is the default OnDenied handler.
func forbiddenHandler(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "Forbidden", http.StatusForbidden)
}

// unauthorizedHandler is the default OnUnauthorized handler.
func unauthorizedHandler(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

// RequirePermission returns a middleware that enforces a permission check before
// calling next. The check strategy is controlled by cfg.ExpectedMode.
//
// No token, a token for another audience (WithAudience), or a required_action
// token → OnUnauthorized (401 with a WWW-Authenticate challenge), in every
// mode. A valid token without the permission → OnDenied (403). The next handler
// runs only when the check passes, with the token's *Claims in its context
// (ClaimsFromContext).
//
// Behavior per mode:
//   - ModeEmbedded:      verifies the token locally (AuthenticateToken: EdDSA
//     signature against the realm's cached JWKS, exp, nbf, iss and aud), then
//     reads its permissions claim. A token that does not verify →
//     OnUnauthorized (401). Keys that cannot be fetched → 503. When the client
//     has a SessionVersionCache configured, the sv claim is validated first
//     (RFC HEA-930 § 8). Revoked or stale → OnUnauthorized (401).
//   - ModeIntrospection: the live permissions of the introspection answer. An
//     inactive token → OnUnauthorized (401). An answer whose mode is missing or
//     is not "introspection" is denied.
//   - ModeDecision:      POST /oauth/authorize; fail-closed on any error. The
//     endpoint answers a bad token like a missing permission, so both are
//     denied with 403.
//
// The middleware NEVER silently falls back from decision→embedded or
// introspection→embedded based on whether `permissions` is absent in the token.
func RequirePermission(c *Client, permission string, cfg MiddlewareConfig) func(http.Handler) http.Handler {
	extract := cfg.TokenExtractor
	if extract == nil {
		extract = bearerToken
	}
	deny := cfg.OnDenied
	if deny == nil {
		deny = forbiddenHandler
	}
	unauth := cfg.OnUnauthorized
	if unauth == nil {
		unauth = unauthorizedHandler
	}
	onRequiredAction := cfg.OnRequiredAction

	// challenge answers 401 with the WWW-Authenticate value RFC 7235 §3.1
	// requires on every 401.
	challenge := func(w http.ResponseWriter, r *http.Request, value string) {
		w.Header().Set("WWW-Authenticate", value)
		unauth(w, r)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := extract(r)
			var claims *Claims
			var err error
			if cfg.ExpectedMode == ModeEmbedded {
				claims, err = c.AuthenticateToken(r.Context(), token)
			} else {
				claims, err = c.claimsBeforeAsking(token)
			}
			if err != nil {
				status, value := RefusalResponse(err)
				var rae *RequiredActionError
				switch {
				case status == http.StatusServiceUnavailable:
					http.Error(w, http.StatusText(status), status)
				case errors.As(err, &rae) && onRequiredAction != nil:
					w.Header().Set("WWW-Authenticate", value)
					onRequiredAction(w, r, rae)
				default:
					challenge(w, r, value)
				}
				return
			}

			var allowed bool

			switch cfg.ExpectedMode {
			case ModeEmbedded:
				raw := decodeClaims(token)
				if raw == nil {
					challenge(w, r, invalidTokenChallenge)
					return
				}
				// Session-version check when cache is configured (RFC HEA-930 § 8).
				if c.svCache != nil {
					svPresent := raw.SV != nil
					var sv uint64
					if svPresent {
						sv = *raw.SV
					}
					result := c.svCache.Check(svPresent, sv, raw.Sid)
					switch result {
					case SvRevoked:
						challenge(w, r, invalidTokenChallenge)
						return
					case SvStale:
						challenge(w, r, invalidTokenChallenge)
						return
					case SvOK, SvSkip:
						// continue to permission check
					}
				}
				allowed = claims.HasPermission(permission)

			case ModeIntrospection:
				resp, err := c.Introspect(r.Context(), IntrospectRequest{
					Token:        token,
					ClientID:     cfg.ClientID,
					ClientSecret: cfg.ClientSecret,
				})
				if err != nil {
					deny(w, r)
					return
				}
				if !resp.Active {
					// An inactive token is invalid, not short of a permission.
					challenge(w, r, invalidTokenChallenge)
					return
				}
				// Verify the echoed mode matches the configured expectation.
				// An answer without a mode is refused too.
				if resp.Mode != string(cfg.ExpectedMode) {
					// Hard rejection — do not fall back to local check.
					deny(w, r)
					return
				}
				allowed = contains(resp.Permissions, permission)
				claims = claims.withLiveRBAC(resp)

			case ModeDecision:
				// CheckPermission is fail-closed: network errors return Allowed=false.
				resp, _ := c.CheckPermission(r.Context(), token, CheckPermissionRequest{
					Permission: permission,
				})
				allowed = resp != nil && resp.Allowed

			default:
				// Unknown mode is a misconfiguration — deny.
				deny(w, r)
				return
			}

			if !allowed {
				deny(w, r)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), ClaimsContextKey, claims))
			next.ServeHTTP(w, r)
		})
	}
}
