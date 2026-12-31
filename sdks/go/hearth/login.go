package hearth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

// BeginLogin generates a PKCE pair, builds the authorization URL, and returns
// the values the caller must persist before redirecting the browser.
//
// Developer flow:
//  1. Call BeginLogin — get AuthorizationURL, State, CodeVerifier.
//  2. Persist State and CodeVerifier in your session (one line you own).
//  3. Redirect the browser to AuthorizationURL.
//  4. On the callback route, call CompleteLogin(code, codeVerifier, redirectURI).
//
// The scopes are joined with a space; the default is "openid".
// [Client.BeginLoginWith] takes further options, for example the organization.
func (c *Client) BeginLogin(ctx context.Context, redirectURI string, scopes ...string) (BeginLoginResult, error) {
	return c.BeginLoginWith(ctx, redirectURI, LoginOptions{Scopes: scopes})
}

// BeginLoginWith is [Client.BeginLogin] with the parameters in opts.
func (c *Client) BeginLoginWith(ctx context.Context, redirectURI string, opts LoginOptions) (BeginLoginResult, error) {
	if c.configErr != nil {
		return BeginLoginResult{}, c.configErr
	}
	if c.clientID == "" {
		return BeginLoginResult{}, &ConfigurationError{
			Field:   "client_id",
			Message: "required for BeginLogin",
		}
	}

	pkce, err := GeneratePKCE()
	if err != nil {
		return BeginLoginResult{}, err
	}

	state, err := generateRandomState()
	if err != nil {
		return BeginLoginResult{}, err
	}

	scope := joinScopes(opts.Scopes)
	if scope == "" {
		scope = "openid"
	}

	authURL, err := url.Parse(c.issuer + "/authorize")
	if err != nil {
		return BeginLoginResult{}, fmt.Errorf("invalid base_url: %w", err)
	}
	if err := requireSecureURL(authURL); err != nil {
		return BeginLoginResult{}, err
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", scope)
	q.Set("state", state)
	q.Set("code_challenge", pkce.Challenge)
	q.Set("code_challenge_method", pkce.Method)
	for name, value := range map[string]string{
		"organization": opts.Organization,
		"prompt":       opts.Prompt,
		"resource":     opts.Resource,
	} {
		if value != "" {
			q.Set(name, value)
		}
	}
	authURL.RawQuery = q.Encode()

	return BeginLoginResult{
		AuthorizationURL: authURL.String(),
		State:            state,
		CodeVerifier:     pkce.Verifier,
	}, nil
}

// CompleteLogin exchanges the authorization code from the callback URL for
// tokens. codeVerifier must be the value returned by [Client.BeginLogin].
func (c *Client) CompleteLogin(ctx context.Context, code, codeVerifier, redirectURI string) (*TokenResponse, error) {
	if codeVerifier == "" {
		return nil, &ConfigurationError{Field: "codeVerifier", Message: "the verifier from BeginLogin is required"}
	}
	return c.ExchangeCode(ctx, TokenRequest{
		ClientID:     c.clientID,
		GrantType:    "authorization_code",
		Code:         code,
		RedirectURI:  redirectURI,
		CodeVerifier: codeVerifier,
	})
}

// joinScopes returns the scope parameter (RFC 6749 §3.3): the scopes joined with
// one space, without empty ones.
func joinScopes(scopes []string) string {
	return strings.Join(strings.Fields(strings.Join(scopes, " ")), " ")
}

// generateRandomState returns 16 bytes of CSPRNG entropy encoded as base64url.
func generateRandomState() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generateRandomState: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
