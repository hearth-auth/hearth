// Package middleware provides Gin middleware for JWT authentication and RBAC.
package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/hearth-auth/hearth/sdks/go/v4/hearth"
)

// KeyRawToken is the gin.Context key under which the raw Bearer token string
// is stored after successful authentication.
//
// Downstream handlers forward this raw token to Hearth's Admin API so the
// original signature is preserved — re-serializing the parsed token would risk
// stripping claims or changing the canonical form, which could break Hearth's
// validation on the admin side.
const KeyRawToken = "raw_token"

// Auth returns a Gin middleware that validates the Authorization: Bearer token.
// On success the raw token string is stored under KeyRawToken.
//
// The SDK checks signature, issuer, audience and expiry locally. It caches the
// realm's signing keys, fetches them again when a token names a new key (key
// rotation), and limits how often it does so: junk tokens must not turn into
// requests to Hearth.
//
// A signature cannot express revocation: a session logged out or killed at
// Hearth still carries a validly signed token until it expires. So revoker then
// confirms the token is still active at Hearth (RFC 7662 introspection,
// short-TTL cached). A resource server that cares about revocation MUST layer
// this check on top. It fails closed: an introspection outage answers 503.
func Auth(client *hearth.Client, revoker *RevocationChecker) gin.HandlerFunc {
	return func(c *gin.Context) {
		raw, ok := extractBearer(c)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "missing or malformed Authorization header",
			})
			return
		}

		if _, err := client.AuthenticateToken(c.Request.Context(), raw); err != nil {
			// 401 for a bad token, 503 when the signing keys cannot be fetched.
			// Do not echo the error: it can leak the expected token structure.
			status, challenge := hearth.RefusalResponse(err)
			if status == http.StatusUnauthorized {
				c.Header("WWW-Authenticate", challenge)
			}
			c.AbortWithStatusJSON(status, gin.H{"error": "token not accepted"})
			return
		}

		active, err := revoker.IsActive(c.Request.Context(), raw)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
				"error": "token validation temporarily unavailable",
			})
			return
		}
		if !active {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "token revoked"})
			return
		}

		c.Set(KeyRawToken, raw)
		c.Next()
	}
}

func extractBearer(c *gin.Context) (string, bool) {
	// Validate the Authorization scheme before touching the token value.
	// Rejecting non-Bearer credentials here prevents accidentally accepting
	// Basic or Digest auth strings as JWTs, which would produce confusing
	// parse errors rather than a clean 401.
	h := c.GetHeader("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return "", false
	}
	tok := strings.TrimPrefix(h, "Bearer ")
	if tok == "" {
		return "", false
	}
	return tok, true
}
