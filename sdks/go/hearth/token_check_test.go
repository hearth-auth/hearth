package hearth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// introspectionAnswer mounts an introspection endpoint on the issuer.
func (ti *testIssuer) introspectionAnswer(t *testing.T, answer map[string]any) {
	t.Helper()
	ti.handle("/introspect", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	}))
}

var introspectionConfig = MiddlewareConfig{
	ExpectedMode: ModeIntrospection,
	ClientID:     "res-server",
	ClientSecret: "secret",
}

// silentServer accepts connections and never answers.
func silentServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return "http://" + l.Addr().String()
}

func TestVerifyTokenRefusesKeyThatLeftTheJWKS(t *testing.T) {
	ti := newTestIssuer(t)
	c := ti.client()
	token := ti.sign(t, nil)
	if _, err := c.VerifyToken(context.Background(), token); err != nil {
		t.Fatalf("published key: %v", err)
	}

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rotated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeBody(t, w, makeJWKS(base64.RawURLEncoding.EncodeToString(pub), "test-key-2"))
	}))
	defer rotated.Close()
	c.jwksCache.url = rotated.URL
	c.jwksCache.fetchedAt = time.Now().Add(-48 * time.Hour)

	var invalid *TokenInvalidError
	if _, err := c.VerifyToken(context.Background(), token); !errors.As(err, &invalid) {
		t.Fatalf("withdrawn key: got %v, want *TokenInvalidError", err)
	}
}

func TestJwksCacheRefusesDocumentWithoutKeys(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, map[string]any{"error": "not a key set"})
	}))
	defer srv.Close()
	_, err := NewJwksCache(srv.URL, nil, 0).GetKey("k")
	if err == nil || errors.Is(err, errKidNotFound) {
		t.Fatalf("got %v, want a fetch error", err)
	}
}

func TestVerifyTokenRefusesTokenWithoutKid(t *testing.T) {
	ti := newTestIssuer(t)
	ti.kid = ""
	var invalid *TokenInvalidError
	if _, err := ti.client().VerifyToken(context.Background(), ti.sign(t, nil)); !errors.As(err, &invalid) {
		t.Fatalf("got %v, want *TokenInvalidError", err)
	}
}

func TestVerifyTokenCallersShareOneDiscoveryWait(t *testing.T) {
	const timeout = 300 * time.Millisecond
	c := NewClient(silentServer(t), "r1", WithHTTPTimeout(timeout))
	token := newTestIssuer(t).sign(t, nil)

	start := time.Now()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := c.VerifyToken(context.Background(), token); err == nil {
				t.Error("verified without keys")
			}
		})
	}
	wg.Wait()
	if took := time.Since(start); took > 4*timeout {
		t.Fatalf("8 callers took %s, want about one timeout of %s", took, timeout)
	}
}

func TestVerifyTokenHonoursContextDuringJWKSFetch(t *testing.T) {
	ti := newTestIssuer(t)
	c := ti.client()
	c.jwksURLOverride = silentServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := c.VerifyToken(ctx, ti.sign(t, nil))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want context.DeadlineExceeded", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("returned after %s, the deadline was 100ms", took)
	}
}

// A caller that gives up must not cancel the fetch other callers wait for.
func TestCancelledCallerDoesNotFailTheOthers(t *testing.T) {
	ti := newTestIssuer(t)
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		r.URL.Path = "/.well-known/jwks.json"
		ti.mux.ServeHTTP(w, r)
	}))
	defer slow.Close()
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	c := NewClient(ti.URL(), "r1", WithHTTPTimeout(2*time.Second))
	c.jwksURLOverride = slow.URL
	token := ti.sign(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := c.VerifyToken(ctx, token); first <- err }()
	<-started
	second := make(chan error, 1)
	go func() { _, err := c.VerifyToken(context.Background(), token); second <- err }()
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: got %v", err)
	}
	releaseOnce()
	if err := <-second; err != nil {
		t.Fatalf("waiting caller: %v", err)
	}
}

func TestMiddlewareAnswers503WhenKeysCannotBeFetched(t *testing.T) {
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	token := newTestIssuer(t).sign(t, map[string]any{"permissions": []string{"docs.edit"}})
	rr := applyMiddleware(t, NewClient(down.URL, "r1"), "docs.edit", MiddlewareConfig{ExpectedMode: ModeEmbedded}, token)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("got %d, want 503", rr.Code)
	}
	if got := rr.Header().Get("WWW-Authenticate"); got != "" {
		t.Errorf("WWW-Authenticate = %q, want none", got)
	}
}

func TestMiddlewareChecksAudienceInNetworkModes(t *testing.T) {
	for _, mode := range []AccessTokenAuthorizationMode{ModeIntrospection, ModeDecision} {
		ti := newTestIssuer(t)
		ti.introspectionAnswer(t, map[string]any{
			"active": true, "mode": "introspection", "permissions": []string{"docs.edit"},
		})
		ti.handle("/oauth/authorize", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, map[string]any{"allowed": true})
		}))
		c := NewClient(ti.URL(), "r1", WithAudience("https://api.example.com"))
		cfg := introspectionConfig
		cfg.ExpectedMode = mode

		if rr := applyMiddleware(t, c, "docs.edit", cfg, ti.sign(t, nil)); rr.Code != http.StatusUnauthorized {
			t.Errorf("%s: token for another audience got %d, want 401", mode, rr.Code)
		}
		own := ti.sign(t, map[string]any{"aud": []string{"hearth", "https://api.example.com"}})
		if rr := applyMiddleware(t, c, "docs.edit", cfg, own); rr.Code != http.StatusOK {
			t.Errorf("%s: token for this API got %d, want 200", mode, rr.Code)
		}
		// With the server root as base URL the token's issuer is the realm's.
		realm := ti.sign(t, map[string]any{"iss": ti.URL() + "/realms/acme", "aud": "https://api.example.com"})
		if rr := applyMiddleware(t, c, "docs.edit", cfg, realm); rr.Code != http.StatusOK {
			t.Errorf("%s: base URL is the server root: got %d, want 200", mode, rr.Code)
		}
	}
}

func TestMiddlewareIntrospectionHandsOverLiveClaims(t *testing.T) {
	ti := newTestIssuer(t)
	ti.introspectionAnswer(t, map[string]any{
		"active": true, "mode": "introspection",
		"permissions": []string{"docs.edit"}, "groups": []string{"/live"},
	})
	token := ti.sign(t, map[string]any{
		"sub": "user_1", "roles": []string{"editor"}, "permissions": []string{"docs.delete"},
		"org_groups": []string{"/acme/leads"},
	})

	var claims *Claims
	h := RequirePermission(ti.client(), "docs.edit", introspectionConfig)(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { claims, _ = ClaimsFromContext(r.Context()) }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if claims == nil {
		t.Fatal("no claims in the request context")
	}
	if claims.Subject() != "user_1" || !claims.HasPermission("docs.edit") || !claims.InGroup("/live") {
		t.Errorf("claims miss the live values: %+v", claims)
	}
	if claims.HasRole("editor") || claims.HasPermission("docs.delete") {
		t.Error("claims still hold roles or permissions from issue time")
	}
	if len(claims.OrgGroups()) != 0 || string(claims.Get("org_groups")) != `[]` {
		t.Errorf("claims still hold organization groups from issue time: %v", claims.OrgGroups())
	}
	if string(claims.Get("permissions")) != `["docs.edit"]` || string(claims.Get("roles")) != `[]` {
		t.Errorf("Get returns issue-time values: %s %s", claims.Get("permissions"), claims.Get("roles"))
	}
}

// The SDK has no proof check, so a token that needs one is refused.
func TestMiddlewareRefusesDPoPBoundToken(t *testing.T) {
	for _, mode := range []AccessTokenAuthorizationMode{ModeEmbedded, ModeIntrospection, ModeDecision} {
		ti := newTestIssuer(t)
		ti.introspectionAnswer(t, map[string]any{
			"active": true, "mode": "introspection", "permissions": []string{"docs.edit"},
		})
		ti.handle("/oauth/authorize", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, map[string]any{"allowed": true})
		}))
		cfg := introspectionConfig
		cfg.ExpectedMode = mode
		claims := map[string]any{"permissions": []string{"docs.edit"}}
		if rr := applyMiddleware(t, ti.client(), "docs.edit", cfg, ti.sign(t, claims)); rr.Code != http.StatusOK {
			t.Errorf("%s: unbound token got %d, want 200", mode, rr.Code)
		}
		claims["cnf"] = map[string]string{"jkt": "thumbprint"}
		rr := applyMiddleware(t, ti.client(), "docs.edit", cfg, ti.sign(t, claims))
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("%s: bound token got %d, want 401", mode, rr.Code)
		}
		if got := rr.Header().Get("WWW-Authenticate"); !strings.Contains(got, "does not check DPoP proofs") {
			t.Errorf("%s: WWW-Authenticate %q does not say why", mode, got)
		}
	}
}

func TestMiddlewareCallsCustomHandlersOnRefusal(t *testing.T) {
	ti := newTestIssuer(t)
	answer := func(code int) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	h := RequirePermission(ti.client(), "docs.edit", MiddlewareConfig{
		ExpectedMode:   ModeEmbedded,
		OnUnauthorized: answer(http.StatusTeapot),
		OnDenied:       answer(http.StatusGone),
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the handler ran") }))
	for token, want := range map[string]struct {
		status    int
		challenge string
	}{
		"junk":          {http.StatusTeapot, `Bearer realm="hearth", error="invalid_token"`},
		ti.sign(t, nil): {http.StatusGone, ""},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("WWW-Authenticate"); rec.Code != want.status || got != want.challenge {
			t.Errorf("status %d, challenge %q; want %d, %q", rec.Code, got, want.status, want.challenge)
		}
	}
}

func TestVerifyTokenRefusesTokenWithoutExp(t *testing.T) {
	ti := newTestIssuer(t)
	var invalid *TokenInvalidError
	if _, err := ti.client().VerifyToken(context.Background(), ti.sign(t, map[string]any{"exp": nil})); !errors.As(err, &invalid) {
		t.Fatalf("got %v, want *TokenInvalidError", err)
	}
}

func TestBearerSchemeIgnoresCase(t *testing.T) {
	for header, want := range map[string]string{"bearer tok": "tok", "BEARER tok": "tok", "Bearer tok": "tok", "Basic tok1": "", "bearer": ""} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", header)
		if got := bearerToken(r); got != want {
			t.Errorf("%q: got %q, want %q", header, got, want)
		}
	}
}
