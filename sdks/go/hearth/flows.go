package hearth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// ClientCredentials performs the OAuth 2.0 client credentials grant (RFC 6749 §4.4).
//
// Requires the client to be configured with WithClientCredentials. The
// credentials go in a form-encoded body (RFC 6749 §2.3.1) to the discovered
// token endpoint. The scopes are joined with a space.
func (c *Client) ClientCredentials(ctx context.Context, scope ...string) (*TokenResponse, error) {
	if c.clientID == "" {
		return nil, &ConfigurationError{Field: "client_id", Message: "required for client credentials grant"}
	}
	if c.clientSecret == "" {
		return nil, &ConfigurationError{Field: "client_secret", Message: "required for client credentials grant"}
	}

	body := url.Values{}
	body.Set("grant_type", "client_credentials")
	body.Set("client_id", c.clientID)
	if joined := joinScopes(scope); joined != "" {
		body.Set("scope", joined)
	}

	var result TokenResponse
	if err := c.postTokenRequest(ctx, endpointToken, body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// StartDeviceFlow begins an OAuth 2.0 device authorization flow (RFC 8628).
//
// Requires the client to be configured with WithClientCredentials (client_id at minimum).
// Posts a form-encoded body to the discovered device authorization endpoint.
// Returns the DeviceAuthorizationResponse containing the user code and verification URI.
// The scopes are joined with a space.
func (c *Client) StartDeviceFlow(ctx context.Context, scope ...string) (*DeviceAuthorizationResponse, error) {
	if c.clientID == "" {
		return nil, &ConfigurationError{Field: "client_id", Message: "required for device authorization flow"}
	}

	body := url.Values{}
	body.Set("client_id", c.clientID)
	if joined := joinScopes(scope); joined != "" {
		body.Set("scope", joined)
	}

	var result DeviceAuthorizationResponse
	if err := c.postTokenRequest(ctx, endpointDeviceAuthorization, body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// deviceOAuthError is the error shape returned by the token endpoint for device flow.
type deviceOAuthError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// PollDeviceToken polls the discovered token endpoint for a device authorization
// result (RFC 8628 §3.4, §3.5), with a form-encoded body.
//
// Returns (nil, nil) when the server signals authorization_pending or slow_down —
// the caller should wait and poll again.
// Returns (*TokenResponse, nil) when the user approved the request.
// Returns (nil, *TokenExpiredError) when the device code has expired (expired_token).
// Returns (nil, *APIError) for any other error response.
func (c *Client) PollDeviceToken(ctx context.Context, deviceCode string) (*TokenResponse, error) {
	if c.clientID == "" {
		return nil, &ConfigurationError{Field: "client_id", Message: "required for device flow polling"}
	}

	body := url.Values{}
	body.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	body.Set("device_code", deviceCode)
	body.Set("client_id", c.clientID)

	req, err := c.newFormRequest(ctx, endpointToken, body)
	if err != nil {
		return nil, err
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := readAnswer(resp)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusOK {
		var result TokenResponse
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, err
		}
		return &result, nil
	}

	// 4xx: parse the OAuth error code.
	var oauthErr deviceOAuthError
	_ = json.Unmarshal(raw, &oauthErr)

	switch oauthErr.Error {
	case "authorization_pending", "slow_down":
		// Still waiting — caller should poll again after the interval.
		return nil, nil
	case "expired_token":
		return nil, &TokenExpiredError{}
	default:
		return nil, answerError(resp.StatusCode, raw)
	}
}

// RequestMagicLink sends a magic-link email to the given address (spec §4.5.3).
//
// Per spec and enumeration-resistance requirements, the server always returns
// 202 whether or not the email address is registered.  Any 202 response
// succeeds without surfacing detail.  HTTP 429 raises *APIError.
func (c *Client) RequestMagicLink(ctx context.Context, email string) error {
	return c.requestMagicLink(ctx, map[string]string{"email": email})
}

// RequestMagicLinkTo is RequestMagicLink for a sign-in that ends in your
// application: returnTo is an authorization URL of the realm, and the browser
// continues there after the link is opened.
func (c *Client) RequestMagicLinkTo(ctx context.Context, email, returnTo string) error {
	return c.requestMagicLink(ctx, map[string]string{"email": email, "return_to": returnTo})
}

func (c *Client) requestMagicLink(ctx context.Context, fields map[string]string) error {
	path := fmt.Sprintf("/v1/%s/auth/magic-link", c.realm)
	body, err := json.Marshal(fields)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := readAnswer(resp)

	if resp.StatusCode == http.StatusAccepted {
		return nil
	}
	if err != nil {
		return err
	}

	return answerError(resp.StatusCode, raw)
}

// ExchangeMagicLink exchanges a magic-link token for tokens (spec §4.5.3 / §7.2 C-12).
//
// Completes the passwordless flow started by RequestMagicLink: posts
// grant_type=urn:hearth:grant-type:magic-link with the opaque token from the
// magic-link URL to the discovered token endpoint. The token is sent in the
// form-encoded request body, never the URL.
func (c *Client) ExchangeMagicLink(ctx context.Context, token string) (*TokenResponse, error) {
	body := url.Values{}
	body.Set("grant_type", "urn:hearth:grant-type:magic-link")
	body.Set("token", token)
	if c.clientID != "" {
		body.Set("client_id", c.clientID)
	}

	var result TokenResponse
	if err := c.postTokenRequest(ctx, endpointToken, body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// postTokenRequest posts body, form-encoded (RFC 6749 §2.3.1, RFC 8628 §3.1),
// to the endpoint that discovery advertises under endpoint, and decodes the
// JSON response into result.
func (c *Client) postTokenRequest(ctx context.Context, endpoint string, body url.Values, result any) error {
	req, err := c.newFormRequest(ctx, endpoint, body)
	if err != nil {
		return err
	}
	return doRequest(c.http, req, result)
}

// newFormRequest builds a form-encoded POST to the endpoint that discovery
// advertises under endpoint. A request for the configured client carries its
// secret, when it has one (RFC 6749 §2.3.1). The endpoint sits under the realm
// issuer, so no X-Realm-ID is sent.
func (c *Client) newFormRequest(ctx context.Context, endpoint string, body url.Values) (*http.Request, error) {
	if c.clientSecret != "" && body.Get("client_id") == c.clientID {
		body.Set("client_secret", c.clientSecret)
	}
	target, err := c.discoveredEndpoint(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req, nil
}
