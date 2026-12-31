package hearth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// getJwksCache lazily creates the JWKS cache.
//
// If jwksURLOverride is set (test use), that URL is used directly. Otherwise
// the JWKS URI is the discovery document's jwks_uri. No path is guessed: a
// failed discovery, or a document without jwks_uri, is a *DiscoveryError.
func (c *Client) getJwksCache(ctx context.Context) (*JwksCache, error) {
	c.jwksMu.Lock()
	cache := c.jwksCache
	c.jwksMu.Unlock()
	if cache != nil {
		return cache, nil
	}

	jwksURL := c.jwksURLOverride
	if jwksURL == "" {
		var err error
		jwksURL, err = c.discoveredEndpoint(ctx, endpointJWKS)
		if err != nil {
			return nil, err
		}
	}

	// Another caller may have created the cache during the discovery.
	c.jwksMu.Lock()
	defer c.jwksMu.Unlock()
	if c.jwksCache != nil {
		return c.jwksCache, nil
	}
	c.jwksCache = NewJwksCache(jwksURL, c.http, c.jwksTTL)
	return c.jwksCache, nil
}

// Discovery-document fields that name an endpoint.
const (
	endpointJWKS                = "jwks_uri"
	endpointToken               = "token_endpoint"
	endpointDeviceAuthorization = "device_authorization_endpoint"
	endpointIntrospection       = "introspection_endpoint"
	endpointUserinfo            = "userinfo_endpoint"
)

// discoveredEndpoint returns the URL that the discovery document advertises
// under name (one of the endpoint* constants). It never builds a path itself:
// a failed discovery, or a document without that endpoint, is a
// *DiscoveryError.
func (c *Client) discoveredEndpoint(ctx context.Context, name string) (string, error) {
	disc, err := c.getDiscovery(ctx)
	if err != nil {
		return "", err
	}
	var endpoint string
	switch name {
	case endpointJWKS:
		endpoint = disc.JwksURI
	case endpointToken:
		endpoint = disc.TokenEndpoint
	case endpointDeviceAuthorization:
		endpoint = disc.DeviceAuthorizationEndpoint
	case endpointIntrospection:
		endpoint = disc.IntrospectionEndpoint
	case endpointUserinfo:
		endpoint = disc.UserinfoEndpoint
	}
	if endpoint == "" {
		return "", &DiscoveryError{
			URL:   c.discoveryURL(),
			Cause: fmt.Errorf("the discovery document names no %s", name),
		}
	}
	return endpoint, nil
}

// discoveryURL is the OIDC discovery document of the issuer at baseURL.
func (c *Client) discoveryURL() string {
	return c.issuer + "/.well-known/openid-configuration"
}

// getDiscovery fetches the OIDC discovery document once and caches it for the
// lifetime of the client. Concurrent callers share one fetch, and a caller
// whose ctx ends stops waiting. A failed fetch is not cached, so the next call
// retries.
func (c *Client) getDiscovery(ctx context.Context) (*oidcDiscovery, error) {
	cached := func() *oidcDiscovery {
		c.discMu.Lock()
		defer c.discMu.Unlock()
		return c.discDoc
	}
	if doc := cached(); doc != nil {
		return doc, nil
	}
	if err := c.discFetch.do(ctx, c.fetchDiscovery); err != nil {
		var discErr *DiscoveryError
		if !errors.As(err, &discErr) {
			err = &DiscoveryError{URL: c.discoveryURL(), Cause: err}
		}
		return nil, err
	}
	return cached(), nil
}

// These bound the response bodies the SDK reads into memory, so a malfunctioning
// or hostile endpoint cannot exhaust it. A page of an admin list can be large.
const (
	maxMetadataBody = 1 << 20  // 1 MiB: discovery and JWKS
	maxAnswerBody   = 16 << 20 // 16 MiB: every other answer
)

var errBodyTooLarge = errors.New("response body exceeds the size limit")

// readLimited reads r into memory, refusing a body larger than limit bytes.
func readLimited(r io.Reader, limit int) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > limit {
		return nil, fmt.Errorf("%w of %d bytes", errBodyTooLarge, limit)
	}
	return body, nil
}

// fetchDiscovery fetches the discovery document and stores it.
func (c *Client) fetchDiscovery(ctx context.Context) error {
	discURL := c.discoveryURL()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return &DiscoveryError{URL: discURL, Cause: err}
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return &DiscoveryError{URL: discURL, Cause: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &DiscoveryError{URL: discURL, Cause: fmt.Errorf("HTTP %d", resp.StatusCode)}
	}

	body, err := readLimited(resp.Body, maxMetadataBody)
	if err != nil {
		return &DiscoveryError{URL: discURL, Cause: err}
	}

	var doc oidcDiscovery
	if err := json.Unmarshal(body, &doc); err != nil {
		return &DiscoveryError{URL: discURL, Cause: err}
	}
	if !doc.hasAnyEndpoint() {
		return &DiscoveryError{
			URL:   discURL,
			Cause: fmt.Errorf("the discovery document names no endpoints"),
		}
	}
	// RFC 8414 section 3.3: the document's issuer MUST be identical to the
	// address it was fetched for, or the data MUST NOT be used.
	if strings.TrimSuffix(doc.Issuer, "/") != c.issuer {
		got := doc.Issuer
		if got == "" {
			got = "(absent)"
		}
		return &DiscoveryError{
			URL: discURL,
			Cause: fmt.Errorf(
				"discovery issuer mismatch: expected %q, got %s; set the public issuer URL",
				c.issuer, got,
			),
		}
	}
	if err := validateDiscoveryEndpoints(&doc, c.baseURL); err != nil {
		return &DiscoveryError{URL: discURL, Cause: err}
	}

	c.discMu.Lock()
	defer c.discMu.Unlock()
	c.discDoc = &doc
	return nil
}

// validateDiscoveryEndpoints refuses a discovery document that points any
// endpoint at an origin other than the client's base URL, or that serves one
// over plain http on a non-loopback host. Endpoint paths may differ from the
// base URL (a realm issuer sits under it); only scheme, host and port must
// match, so a document cannot redirect token or JWKS traffic to another host.
func validateDiscoveryEndpoints(doc *oidcDiscovery, baseURL string) error {
	base, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Errorf("invalid base URL %q: %w", baseURL, err)
	}
	for _, ep := range []struct{ name, raw string }{
		{"issuer", doc.Issuer},
		{"jwks_uri", doc.JwksURI},
		{"token_endpoint", doc.TokenEndpoint},
		{"device_authorization_endpoint", doc.DeviceAuthorizationEndpoint},
		{"introspection_endpoint", doc.IntrospectionEndpoint},
		{"userinfo_endpoint", doc.UserinfoEndpoint},
	} {
		if ep.raw == "" {
			continue
		}
		u, err := url.Parse(ep.raw)
		if err != nil {
			return fmt.Errorf("discovery %s is not a valid URL: %w", ep.name, err)
		}
		if !sameOrigin(u, base) {
			return fmt.Errorf("discovery %s %q is not on the client base URL origin %q://%s", ep.name, ep.raw, base.Scheme, base.Host)
		}
		if u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("discovery %s %q must use https (or http on a loopback address)", ep.name, ep.raw)
		}
	}
	return nil
}

// sameOrigin reports whether u shares scheme, host and port with base. The
// loopback forms localhost and 127.0.0.1 reach the same server, so either is
// accepted for the other on the same port (a token issued under one is still
// checked against the configured issuer elsewhere).
func sameOrigin(u, base *url.URL) bool {
	if originKey(u) == originKey(base) {
		return true
	}
	return isLoopbackHost(u.Hostname()) && isLoopbackHost(base.Hostname()) &&
		effectivePort(u) == effectivePort(base)
}

func originKey(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + effectivePort(u)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// VerifyToken verifies a JWT using JWKS-based Ed25519/EdDSA local signature
// verification through go-jose and the mandatory validation steps from the
// sdk-support-contract spec.
//
// The aud claim must always contain the expected audience (step 4): the
// optional audience argument when given and non-empty, else the client's
// audience (WithAudience, default DefaultAudience).
// Only an access token (header typ at+jwt, RFC 9068) is accepted.
// A sender-bound token (cnf, RFC 9449) is refused with *TokenInvalidError: the
// SDK does not check DPoP proofs yet.
// Returns a typed Claims on success, or one of the §5 typed errors on failure.
//
// This method MUST NOT silently fall back to introspection.
func (c *Client) VerifyToken(ctx context.Context, token string, audience ...string) (*Claims, error) {
	// A construction-time misconfiguration surfaces as itself, so errors.As
	// finds *ConfigurationError, rather than being wrapped in a fetch error.
	if c.configErr != nil {
		return nil, c.configErr
	}
	if strings.Count(token, ".") != 2 {
		return nil, &TokenInvalidError{Reason: "expected three dot-separated segments"}
	}

	// 1. Parse the compact JWS. go-jose enforces the algorithm allow-list
	// (EdDSA only, spec §2 — so `alg: none` and RS256 ID tokens are refused)
	// and rejects unknown critical headers (RFC 7515 §4.1.11).
	jws, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		return nil, &TokenInvalidError{Reason: "invalid token: " + err.Error()}
	}
	if len(jws.Headers) != 1 {
		return nil, &TokenInvalidError{Reason: "expected exactly one signature"}
	}

	// RFC 9068 §4: a refresh or ID token is signed with a key of the same realm.
	typ, _ := jws.Headers[0].ExtraHeaders[jose.HeaderType].(string)
	if t := strings.ToLower(typ); t != "at+jwt" && t != "application/at+jwt" {
		return nil, &TokenInvalidError{Reason: fmt.Sprintf("not an access token: the header typ is %q, not \"at+jwt\" (Hearth before v5.0.0 does not send it)", typ)}
	}

	// 2. Look up the signing key by kid from the JWKS cache.
	kid := jws.Headers[0].KeyID
	if kid == "" {
		return nil, &TokenInvalidError{Reason: "the header names no signing key (kid)"}
	}
	cache, err := c.getJwksCache(ctx)
	if err != nil {
		return nil, err
	}

	pubKey, err := cache.GetKeyContext(ctx, kid)
	if errors.Is(err, errKidNotFound) {
		// openspec/specs/sdk-support-contract/spec.md: the JWKS endpoint answered; the token names a key it
		// does not publish. That is a bad token, not a fetch failure.
		return nil, &TokenInvalidError{Reason: "unknown signing key: kid=" + kid}
	}
	if err != nil {
		return nil, err
	}

	// 3. Verify the Ed25519 signature (RFC 8037) through go-jose.
	var registered jwt.Claims
	if err := jws.Claims(pubKey, &registered); err != nil {
		return nil, &TokenInvalidError{Reason: "signature verification failed"}
	}

	// 4. Parse the payload into a typed Claims object.
	claims, err := ParseClaims(token)
	if err != nil {
		return nil, err
	}

	// 5. Registered claims (spec §2): go-jose checks iss, aud, nbf, exp and
	// iat with one 5 s clock-skew allowance.
	// openspec/specs/sdk-support-contract/spec.md step 3: compare with the CONFIGURED issuer (the client's
	// base URL), never with what discovery reports.
	issuer := strings.TrimRight(c.issuer, "/")
	wantAud := c.expectedAudience()
	if len(audience) > 0 && audience[0] != "" {
		wantAud = audience[0]
	}
	expected := jwt.Expected{Issuer: issuer, AnyAudience: jwt.Audience{wantAud}, Time: c.clock()}

	switch err := registered.ValidateWithLeeway(expected, clockSkew); {
	case err == nil && registered.Expiry == nil:
		return nil, &TokenInvalidError{Reason: "the token has no exp claim"}
	case err == nil:
		if err := refuseSenderBound(claims); err != nil {
			return nil, err
		}
		return claims, nil
	case errors.Is(err, jwt.ErrExpired):
		return nil, &TokenExpiredError{ExpiredAt: claims.Expiry()}
	case errors.Is(err, jwt.ErrInvalidIssuer):
		return nil, &TokenIssuerError{Expected: issuer, Actual: claims.Issuer()}
	case errors.Is(err, jwt.ErrInvalidAudience):
		return nil, &TokenAudienceError{Expected: wantAud, Actual: claims.Audiences()}
	case errors.Is(err, jwt.ErrNotValidYet):
		return nil, &TokenNotYetValidError{NotBefore: claims.NotBefore()}
	case errors.Is(err, jwt.ErrIssuedInTheFuture):
		return nil, &TokenNotYetValidError{NotBefore: claims.IssuedAt()}
	default:
		return nil, &TokenInvalidError{Reason: "invalid registered claims: " + err.Error()}
	}
}

// expectedAudience is the client's audience, or DefaultAudience.
func (c *Client) expectedAudience() string {
	if c.audience == "" {
		return DefaultAudience
	}
	return c.audience
}

// errKidNotFound marks a JWKS lookup whose kid is absent after the re-fetch.
var errKidNotFound = errors.New("key not found")

// clockSkew is the one allowance applied to exp, nbf and iat (spec §2).
const clockSkew = 5 * time.Second

// clock returns the time VerifyToken validates against.
func (c *Client) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}
