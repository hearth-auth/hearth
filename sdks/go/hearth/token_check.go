package hearth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
)

// ErrNoToken is returned by AuthenticateToken for an empty token.
var ErrNoToken = errors.New("no bearer token")

// AuthenticateToken is the token check that the net/http, gin and echo
// middleware share. It returns the token's claims after VerifyToken accepted
// it, ErrNoToken for an empty token, and *RequiredActionError for a token that
// is only good for completing pending actions. RefusalResponse turns the error
// into an HTTP answer.
func (c *Client) AuthenticateToken(ctx context.Context, token string) (*Claims, error) {
	if token == "" {
		return nil, ErrNoToken
	}
	claims, err := c.VerifyToken(ctx, token)
	if err != nil {
		return nil, err
	}
	return refuseRequiredAction(claims)
}

// claimsBeforeAsking makes the checks of ModeIntrospection and ModeDecision
// that Hearth does not make: the answer does not say which API the token was
// issued for. The signature is not checked here, so the claims may be used
// only after Hearth accepted the same token.
func (c *Client) claimsBeforeAsking(token string) (*Claims, error) {
	if token == "" {
		return nil, ErrNoToken
	}
	claims, err := ParseClaims(token)
	if err != nil {
		return nil, err
	}
	if want := c.expectedAudience(); !contains(claims.Audiences(), want) {
		return nil, &TokenAudienceError{Expected: want, Actual: claims.Audiences()}
	}
	if err := refuseSenderBound(claims); err != nil {
		return nil, err
	}
	return refuseRequiredAction(claims)
}

const senderBoundReason = "the token is bound to a DPoP key, and this SDK does not check DPoP proofs"

// refuseSenderBound refuses a token that is only good together with a proof
// of its key (cnf, RFC 9449), because the SDK does not check such proofs.
func refuseSenderBound(claims *Claims) error {
	if cnf := claims.Get("cnf"); len(cnf) > 0 && string(cnf) != "null" {
		return &TokenInvalidError{Reason: senderBoundReason}
	}
	return nil
}

func refuseRequiredAction(claims *Claims) (*Claims, error) {
	if claims.TokenType() == "required_action" {
		var actions []string
		_ = json.Unmarshal(claims.Get("required_actions"), &actions)
		return nil, &RequiredActionError{RequiredActions: actions}
	}
	return claims, nil
}

// WWW-Authenticate challenges for a 401 (RFC 6750 §3).
const (
	// bearerChallenge answers a request without a bearer token.
	bearerChallenge = `Bearer realm="hearth"`
	// invalidTokenChallenge answers a token the middleware rejects.
	invalidTokenChallenge = `Bearer realm="hearth", error="invalid_token"`
)

// RefusalResponse returns the HTTP status and the WWW-Authenticate value that
// answer an error of AuthenticateToken: 401 with a challenge, or 503 without
// one when the keys could not be fetched. In that case the token was never
// checked, so the answer must not say that it is invalid.
func RefusalResponse(err error) (status int, challenge string) {
	var discovery *DiscoveryError
	var jwks *JWKSFetchError
	var invalid *TokenInvalidError
	var cfg *ConfigurationError
	switch {
	case errors.Is(err, ErrNoToken):
		return http.StatusUnauthorized, bearerChallenge
	case errors.As(err, &discovery), errors.As(err, &jwks), errors.As(err, &cfg):
		// A construction-time misconfiguration (a realm UUID, a realm that
		// disagrees with the address) is the operator's fault, not the token's:
		// answer 5xx so it is not read as an invalid token.
		return http.StatusServiceUnavailable, ""
	case errors.As(err, &invalid) && invalid.Reason == senderBoundReason:
		return http.StatusUnauthorized, invalidTokenChallenge + `, error_description="` + senderBoundReason + `"`
	default:
		return http.StatusUnauthorized, invalidTokenChallenge
	}
}

// withLiveRBAC returns a copy of the claims whose roles, permissions and
// groups are the ones the introspection endpoint resolved now. Its answer has no
// organization groups, so there are none.
func (c *Claims) withLiveRBAC(live *IntrospectResponse) *Claims {
	out := *c
	out.roles, out.permissions, out.groups = live.Roles, live.Permissions, live.Groups
	out.orgGroups = nil
	out.raw = make(map[string]json.RawMessage, len(c.raw))
	for k, v := range c.raw {
		out.raw[k] = v
	}
	for k, v := range map[string][]string{
		"roles": live.Roles, "permissions": live.Permissions, "groups": live.Groups, "org_groups": nil,
	} {
		// Append to an empty slice so that a missing list reads [], not null.
		out.raw[k], _ = json.Marshal(append([]string{}, v...))
	}
	return &out
}

// sharedCall runs one fetch at a time and gives its result to every caller
// that waits for it.
type sharedCall struct {
	mu      sync.Mutex
	running *callResult
}

type callResult struct {
	done chan struct{}
	err  error
}

// do waits for the running fetch, or starts fetch. A caller whose context ends
// stops waiting; the fetch goes on for the others, bounded by the HTTP
// client's timeout.
func (s *sharedCall) do(ctx context.Context, fetch func(context.Context) error) error {
	s.mu.Lock()
	call := s.running
	if call == nil {
		call = &callResult{done: make(chan struct{})}
		s.running = call
		go func() {
			call.err = fetch(context.WithoutCancel(ctx))
			s.mu.Lock()
			s.running = nil
			s.mu.Unlock()
			close(call.done)
		}()
	}
	s.mu.Unlock()

	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}
