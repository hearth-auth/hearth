package hearth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

type countingRT struct{ n int }

func (c *countingRT) RoundTrip(*http.Request) (*http.Response, error) {
	c.n++
	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(strings.NewReader("{}")),
		Header:     make(http.Header),
	}, nil
}

func TestSchemeGuardRefusesPlaintextAndSendsNothing(t *testing.T) {
	base := &countingRT{}
	g := schemeGuard{base: base}
	req, _ := http.NewRequest("GET", "http://auth.example.com/x", nil)
	_, err := g.RoundTrip(req)
	var cfg *ConfigurationError
	if !errors.As(err, &cfg) {
		t.Fatalf("plaintext non-loopback: got %v, want *ConfigurationError", err)
	}
	if base.n != 0 {
		t.Fatalf("the request reached the transport %d times, want 0", base.n)
	}

	for _, ok := range []string{"https://auth.example.com/x", "http://127.0.0.1:9/x", "http://localhost:9/x"} {
		req, _ := http.NewRequest("GET", ok, nil)
		if _, err := g.RoundTrip(req); err != nil {
			t.Fatalf("%s: got %v, want pass-through", ok, err)
		}
	}
	if base.n != 3 {
		t.Fatalf("https and loopback reached the transport %d times, want 3", base.n)
	}
}

// Every exported *Client method that talks to Hearth must refuse a plaintext,
// non-loopback base URL with a *ConfigurationError, and never send the request.
// The reflection sweep below fails when a new exported method is added without
// being classified here, so the guard cannot be forgotten.
func TestEveryCallRefusesPlaintextBaseURL(t *testing.T) {
	ti := newTestIssuer(t)
	token := ti.sign(t, nil)
	c := NewClient("http://auth.example.com", "acme", WithClientCredentials("app", "s"))
	ctx := context.Background()

	wantsConfigError := map[string]func() error{
		"VerifyToken":       func() error { _, e := c.VerifyToken(ctx, token); return e },
		"AuthenticateToken": func() error { _, e := c.AuthenticateToken(ctx, token); return e },
		"Permissions":       func() error { _, e := c.Permissions(ctx, token); return e },
		"UserInfo":          func() error { _, e := c.UserInfo(ctx, token); return e },
		"Introspect":        func() error { _, e := c.Introspect(ctx, IntrospectRequest{Token: token}); return e },
		"RegisterClient":    func() error { _, e := c.RegisterClient(ctx, RegisterClientRequest{}, token); return e },
		"Authorize":         func() error { _, e := c.Authorize(ctx, AuthorizeRequest{}, token); return e },
		"ExchangeCode":      func() error { _, e := c.ExchangeCode(ctx, TokenRequest{}); return e },
		"RefreshTokens":     func() error { _, e := c.RefreshTokens(ctx, "app", "r"); return e },
		"ClientCredentials": func() error { _, e := c.ClientCredentials(ctx); return e },
		"StartDeviceFlow":   func() error { _, e := c.StartDeviceFlow(ctx); return e },
		"PollDeviceToken":   func() error { _, e := c.PollDeviceToken(ctx, "d"); return e },
		"RequestMagicLink":  func() error { return c.RequestMagicLink(ctx, "user@example.com") },
		"RequestMagicLinkTo": func() error {
			return c.RequestMagicLinkTo(ctx, "user@example.com", "https://auth.example.com/realms/acme/authorize?client_id=app")
		},
		"ExchangeMagicLink": func() error { _, e := c.ExchangeMagicLink(ctx, "t"); return e },
		"BeginLogin":        func() error { _, e := c.BeginLogin(ctx, "https://app.example.com/cb"); return e },
		"BeginLoginWith": func() error {
			_, e := c.BeginLoginWith(ctx, "https://app.example.com/cb", LoginOptions{})
			return e
		},
		"CompleteLogin": func() error { _, e := c.CompleteLogin(ctx, "code", "ver", "https://app.example.com/cb"); return e },

		"StartWebAuthnRegistration": func() error { _, e := c.StartWebAuthnRegistration(ctx, token, StepUpProof{}); return e },
		"FinishWebAuthnRegistration": func() error {
			_, e := c.FinishWebAuthnRegistration(ctx, token, WebAuthnRegistrationCompleteRequest{})
			return e
		},
		"StartWebAuthnAuthentication": func() error { _, e := c.StartWebAuthnAuthentication(ctx, "user@example.com"); return e },
		"FinishWebAuthnAuthentication": func() error {
			_, e := c.FinishWebAuthnAuthentication(ctx, WebAuthnAuthenticationCompleteRequest{})
			return e
		},
	}
	for name, call := range wantsConfigError {
		var cfg *ConfigurationError
		if err := call(); !errors.As(err, &cfg) {
			t.Errorf("%s: got %v, want *ConfigurationError", name, err)
		}
	}

	// HasPermission/HasRole/InGroup/InOrg verify the token (a Hearth call) and
	// return a bool; a refused base URL must fail closed to false.
	wantsFalse := map[string]func() bool{
		"HasPermission": func() bool { return c.HasPermission(ctx, token, "p") },
		"HasRole":       func() bool { return c.HasRole(ctx, token, "r") },
		"InGroup":       func() bool { return c.InGroup(ctx, token, "g") },
		"InOrg":         func() bool { return c.InOrg(ctx, token, "o") },
		// CheckPermission posts to the decision endpoint but fails closed: the
		// refused request must leave it denying, never allowing.
		"CheckPermission": func() bool {
			r, _ := c.CheckPermission(ctx, token, CheckPermissionRequest{Permission: "p"})
			return r == nil || r.Allowed
		},
	}
	for name, call := range wantsFalse {
		if call() {
			t.Errorf("%s: returned true for a refused base URL, want false", name)
		}
	}

	noNetwork := map[string]bool{"Admin": true}

	typ := reflect.TypeOf(c)
	for i := 0; i < typ.NumMethod(); i++ {
		name := typ.Method(i).Name
		if wantsConfigError[name] == nil && wantsFalse[name] == nil && !noNetwork[name] {
			t.Errorf("exported method %s is not classified: add it to wantsConfigError, wantsFalse or noNetwork", name)
		}
	}
}
