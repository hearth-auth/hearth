package hearth

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// A confidential client must authenticate on every grant (RFC 6749 §3.2.1).
func TestFormRequestsCarryTheClientSecret(t *testing.T) {
	var form map[string]string
	srv := newOAuthServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		form = readForm(t, r)
		writeJSON(t, w, map[string]any{"access_token": "at", "device_code": "dc"})
	}))
	defer srv.Close()
	ctx := context.Background()

	calls := map[string]func(c *Client, id string) error{
		"CompleteLogin": func(c *Client, _ string) error {
			_, err := c.CompleteLogin(ctx, "code", "verifier", "https://app/cb")
			return err
		},
		"ExchangeCode": func(c *Client, id string) error {
			_, err := c.ExchangeCode(ctx, TokenRequest{ClientID: id, GrantType: "authorization_code", Code: "code"})
			return err
		},
		"RefreshTokens":   func(c *Client, id string) error { _, err := c.RefreshTokens(ctx, id, "rt"); return err },
		"StartDeviceFlow": func(c *Client, _ string) error { _, err := c.StartDeviceFlow(ctx); return err },
		"PollDeviceToken": func(c *Client, _ string) error { _, err := c.PollDeviceToken(ctx, "dc"); return err },
	}
	for name, call := range calls {
		for _, secret := range []string{"s3cret", ""} {
			if err := call(NewClient(srv.URL, "r1", WithClientCredentials("web", secret)), "web"); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got, sent := form["client_secret"]
			if form["client_id"] != "web" || got != secret || sent != (secret != "") {
				t.Errorf("%s with secret %q sent %v", name, secret, form)
			}
		}
	}
	for _, name := range []string{"ExchangeCode", "RefreshTokens"} {
		if err := calls[name](NewClient(srv.URL, "r1", WithClientCredentials("web", "s3cret")), "other"); err != nil {
			t.Fatal(err)
		}
		if _, sent := form["client_secret"]; sent {
			t.Errorf("%s sent this client's secret for another client", name)
		}
	}
}

func TestPollDeviceTokenNeedsAClientID(t *testing.T) {
	var config *ConfigurationError
	if _, err := NewClient("http://localhost:1", "r1").PollDeviceToken(context.Background(), "dc"); !errors.As(err, &config) {
		t.Fatalf("got %v, want *ConfigurationError", err)
	}
}
