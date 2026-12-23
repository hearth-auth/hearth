package hearthecho

import (
	"net/http"
	"net/http/httptest"
	"testing"

	hearth "github.com/hearth-auth/hearth/sdks/go/v5/hearth"
)

func TestRefusalStatusAndChallenge(t *testing.T) {
	ti := newTestIssuer(t)
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	const noToken = `Bearer realm="hearth"`
	const badToken = `Bearer realm="hearth", error="invalid_token"`
	pending := ti.sign(t, map[string]any{"token_type": "required_action"})

	for name, tc := range map[string]struct {
		client    *hearth.Client
		token     string
		status    int
		challenge string
	}{
		"no token":        {ti.client(), "", http.StatusUnauthorized, noToken},
		"forged token":    {ti.client(), forgeJWT(t, nil), http.StatusUnauthorized, badToken},
		"required action": {ti.client(), pending, http.StatusUnauthorized, badToken},
		"issuer down":     {hearth.NewClient(down.URL, "r1"), ti.sign(t, nil), http.StatusServiceUnavailable, ""},
	} {
		rr := serve(newEcho(tc.client), tc.token)
		if rr.Code != tc.status || rr.Header().Get("WWW-Authenticate") != tc.challenge {
			t.Errorf("%s: got %d %q, want %d %q", name, rr.Code, rr.Header().Get("WWW-Authenticate"), tc.status, tc.challenge)
		}
	}
}

func TestBearerSchemeIgnoresCase(t *testing.T) {
	ti := newTestIssuer(t)
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("Authorization", "bearer "+ti.sign(t, nil))
	rr := httptest.NewRecorder()
	newEcho(ti.client()).ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rr.Code)
	}
}
