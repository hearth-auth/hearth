package hearth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// okHandler is a sentinel inner handler — if the middleware passes through,
// it writes HTTP 200 with "ok".
var okHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
})

// applyMiddleware wires up RequirePermission around okHandler and records the response.
func applyMiddleware(t *testing.T, c *Client, permission string, cfg MiddlewareConfig, token string) *httptest.ResponseRecorder {
	t.Helper()
	mw := RequirePermission(c, permission, cfg)
	handler := mw(okHandler)
	req := httptest.NewRequest("GET", "/test", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

// ─── ModeEmbedded ────────────────────────────────────────────────────────────

func TestMiddlewareEmbeddedAllowed(t *testing.T) {
	ti := newTestIssuer(t)
	c := ti.client()
	token := ti.sign(t, map[string]any{"permissions": []string{"docs.edit"}})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeEmbedded}, token)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
}

func TestMiddlewareEmbeddedDenied(t *testing.T) {
	ti := newTestIssuer(t)
	c := ti.client()
	token := ti.sign(t, map[string]any{"permissions": []string{"docs.view"}})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeEmbedded}, token)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
}

// Regression — Go middleware without a token: 401 with
// `WWW-Authenticate: Bearer realm="hearth"`, not 403, in every mode, and the
// handler does not run.
func TestMiddlewareMissingTokenReturns401WithChallenge(t *testing.T) {
	for _, mode := range []AccessTokenAuthorizationMode{ModeEmbedded, ModeIntrospection, ModeDecision} {
		c := NewClient("http://localhost", "r1")
		nextCalled := false
		handler := RequirePermission(c, "docs.edit", MiddlewareConfig{
			ExpectedMode: mode, ClientID: "rs", ClientSecret: "rs-secret",
		})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			nextCalled = true
			w.WriteHeader(http.StatusOK)
		}))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest("GET", "/test", nil))
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("%s: expected 401, got %d", mode, rr.Code)
		}
		if got := rr.Header().Get("WWW-Authenticate"); got != `Bearer realm="hearth"` {
			t.Errorf("%s: WWW-Authenticate = %q, want %q", mode, got, `Bearer realm="hearth"`)
		}
		if nextCalled {
			t.Errorf("%s: the handler ran for a request without a token", mode)
		}
	}
}

// A token that does not verify is an invalid token: 401 with
// `error="invalid_token"`, and the handler does not run.
func TestMiddlewareEmbeddedInvalidTokenReturns401WithChallenge(t *testing.T) {
	ti := newTestIssuer(t)
	forged := forgeJWT(t, map[string]any{"iss": ti.URL(), "permissions": []string{"docs.edit"}})
	nextCalled := false
	handler := RequirePermission(ti.client(), "docs.edit", MiddlewareConfig{ExpectedMode: ModeEmbedded})(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			nextCalled = true
			w.WriteHeader(http.StatusOK)
		}))
	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+forged)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rr.Code)
	}
	want := `Bearer realm="hearth", error="invalid_token"`
	if got := rr.Header().Get("WWW-Authenticate"); got != want {
		t.Errorf("WWW-Authenticate = %q, want %q", got, want)
	}
	if nextCalled {
		t.Error("the handler ran for a token that does not verify")
	}
}

// Regression — Go middleware hides the claims: the handler reads the verified
// claims from the request context.
func TestMiddlewareEmbeddedPutsVerifiedClaimsInContext(t *testing.T) {
	ti := newTestIssuer(t)
	token := ti.sign(t, map[string]any{"sub": "user_1", "permissions": []string{"docs.edit"}})
	var (
		claims *Claims
		found  bool
	)
	handler := RequirePermission(ti.client(), "docs.edit", MiddlewareConfig{ExpectedMode: ModeEmbedded})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, found = ClaimsFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))
	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if !found || claims == nil {
		t.Fatal("the handler found no verified claims in the request context")
	}
	if claims.Subject() != "user_1" || !claims.HasPermission("docs.edit") {
		t.Fatalf("claims in context: sub=%q permissions ok=%v", claims.Subject(), claims.HasPermission("docs.edit"))
	}
}

// A request that never passed the middleware has no claims.
func TestClaimsFromContextEmpty(t *testing.T) {
	if claims, ok := ClaimsFromContext(httptest.NewRequest("GET", "/", nil).Context()); ok || claims != nil {
		t.Fatalf("expected no claims, got %v %v", claims, ok)
	}
}

func TestMiddlewareEmbeddedNeverFallsBackToNetwork(t *testing.T) {
	// Token verifies but has NO permissions claim. Embedded mode must deny
	// locally and must never reach for /introspect or /oauth/authorize to
	// second-guess the answer. Discovery and JWKS are expected traffic — they
	// are how the signature gets checked — so only other paths are counted.
	ti := newTestIssuer(t)
	authzCalls := 0
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		authzCalls++
		w.WriteHeader(http.StatusInternalServerError)
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"}) // no permissions claim
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeEmbedded}, token)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
	if authzCalls != 0 {
		t.Fatalf("embedded mode must not fall back to a network authorization call, but made %d", authzCalls)
	}
}

// ─── ModeDecision ────────────────────────────────────────────────────────────

func TestMiddlewareDecisionAllowed(t *testing.T) {
	ti := newTestIssuer(t)
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/authorize" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(CheckPermissionResponse{Allowed: true})
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeDecision}, token)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
}

func TestMiddlewareDecisionDenied(t *testing.T) {
	ti := newTestIssuer(t)
	// The token carries no permissions claim, so a 403 alone does not prove the
	// decision path ran — embedded fail-closed would also 403. Count the calls
	// to /oauth/authorize to prove the middleware actually consulted the
	// decision endpoint and denied on its Allowed=false verdict.
	decisionCalls := 0
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/authorize" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		decisionCalls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(CheckPermissionResponse{Allowed: false})
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeDecision}, token)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
	if decisionCalls != 1 {
		t.Fatalf("decision endpoint must be consulted exactly once, got %d calls", decisionCalls)
	}
}

func TestMiddlewareDecisionFailClosed(t *testing.T) {
	ti := newTestIssuer(t)
	// Server returns 500 — middleware must deny (fail-closed).
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeDecision}, token)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 (fail-closed), got %d", rr.Code)
	}
}

func TestMiddlewareDecisionSendsToken(t *testing.T) {
	ti := newTestIssuer(t)
	// Verify the correct Authorization header is forwarded to /oauth/authorize.
	var receivedAuth string
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(CheckPermissionResponse{Allowed: true})
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeDecision}, token)
	if receivedAuth != "Bearer "+token {
		t.Fatalf("expected Authorization header %q, got %q", "Bearer "+token, receivedAuth)
	}
}

// A construction-time misconfiguration (here, the realm UUID in place of its
// name) is not a decision. Decision mode must answer 5xx, not deny every user
// as 403. Reverting CheckPermission to swallow the error turns this 500 into a
// 403 and the test goes red.
func TestMiddlewareDecisionConfigErrorIs5xx(t *testing.T) {
	ti := newTestIssuer(t)
	c := NewClient(ti.URL(), "11111111-1111-1111-1111-111111111111")
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeDecision}, token)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("a construction-time misconfiguration must answer 5xx, got %d", rr.Code)
	}
}

// The decision endpoint is reached under the realm issuer, not at the host
// root: the realm is in the path. If CheckPermission posts to the base URL
// instead of the issuer, the recorded path loses /realms/realm-1 and this fails.
func TestCheckPermission_PostsUnderTheIssuer(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(CheckPermissionResponse{Allowed: true})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "realm-1")
	if _, err := c.CheckPermission(t.Context(), "tok", CheckPermissionRequest{Permission: "docs.edit"}); err != nil {
		t.Fatalf("CheckPermission: %v", err)
	}
	if gotPath != "/realms/realm-1/oauth/authorize" {
		t.Fatalf("decision posted to %q, want /realms/realm-1/oauth/authorize", gotPath)
	}
}

// Embedded mode is the default. A construction-time misconfiguration must answer
// 5xx, not read as an invalid token (401). RefusalResponse mapping the
// *ConfigurationError away flips this back to 401 and the test goes red.
func TestMiddlewareEmbeddedConfigErrorIs5xx(t *testing.T) {
	ti := newTestIssuer(t)
	c := NewClient(ti.URL(), "11111111-1111-1111-1111-111111111111")
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeEmbedded}, token)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a misconfigured client in embedded mode must answer 5xx, got %d", rr.Code)
	}
}

// RefusalResponse is shared by the net/http, gin and echo middleware, so this
// guards the status for all three.
func TestRefusalResponse_ConfigurationErrorIs5xx(t *testing.T) {
	status, _ := RefusalResponse(&ConfigurationError{Field: "realmID", Message: "realm looks like a UUID"})
	if status != http.StatusServiceUnavailable {
		t.Fatalf("a *ConfigurationError must map to 503, got %d", status)
	}
}

// ─── ModeIntrospection ───────────────────────────────────────────────────────

func TestMiddlewareIntrospectionWithoutCredentialsPanicsAtConstruction(t *testing.T) {
	for _, cfg := range []MiddlewareConfig{
		{ExpectedMode: ModeIntrospection},
		{ExpectedMode: ModeIntrospection, ClientID: "res-server"},
		{ExpectedMode: ModeIntrospection, ClientSecret: "secret"},
	} {
		func() {
			defer func() {
				err, _ := recover().(error)
				var cfgErr *ConfigurationError
				if !errors.As(err, &cfgErr) {
					t.Errorf("ClientID %q: expected a *ConfigurationError, got %v", cfg.ClientID, err)
				}
			}()
			RequirePermission(NewClient("https://auth.test", "acme"), "docs.edit", cfg)
		}()
	}
}

func introspectResponse(active bool, mode string, permissions []string) IntrospectResponse {
	return IntrospectResponse{
		Active:      active,
		Mode:        mode,
		Permissions: permissions,
		Sub:         "user_1",
	}
}

func TestMiddlewareIntrospectionAllowed(t *testing.T) {
	ti := newTestIssuer(t)
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/introspect" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(introspectResponse(true, "introspection", []string{"docs.edit"}))
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{
		ExpectedMode: ModeIntrospection,
		ClientID:     "res-server",
		ClientSecret: "secret",
	}, token)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
}

func TestMiddlewareIntrospectionInactiveTokenReturns401(t *testing.T) {
	ti := newTestIssuer(t)
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/introspect" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(introspectResponse(false, "", nil))
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{
		ExpectedMode: ModeIntrospection,
		ClientID:     "res-server",
		ClientSecret: "secret",
	}, token)
	// An inactive token is an invalid token, not a missing permission.
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for inactive token, got %d", rr.Code)
	}
	want := `Bearer realm="hearth", error="invalid_token"`
	if got := rr.Header().Get("WWW-Authenticate"); got != want {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, want)
	}
}

func TestMiddlewareIntrospectionModeMismatchRejected(t *testing.T) {
	ti := newTestIssuer(t)
	// Server echoes mode="embedded" but the middleware expects "introspection".
	// Must reject — never fall back to local check.
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/introspect" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// mode="embedded" echoed — mismatch with configured ModeIntrospection
		_ = json.NewEncoder(w).Encode(introspectResponse(true, "embedded", []string{"docs.edit"}))
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"permissions": []string{"docs.edit"}})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{
		ExpectedMode: ModeIntrospection,
		ClientID:     "res-server",
		ClientSecret: "secret",
	}, token)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("mode mismatch must deny (got %d), not fall through to embedded check", rr.Code)
	}
}

func TestMiddlewareIntrospectionAbsentModeRejected(t *testing.T) {
	ti := newTestIssuer(t)
	// An answer without a mode does not say how the token was judged, so deny.
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/introspect" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(introspectResponse(true, "", []string{"docs.edit"}))
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{
		ExpectedMode: ModeIntrospection,
		ClientID:     "res-server",
		ClientSecret: "secret",
	}, token)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("an answer without a mode must be denied (403), got %d", rr.Code)
	}
}

func TestMiddlewareIntrospectionMissingPermission(t *testing.T) {
	ti := newTestIssuer(t)
	ti.handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/introspect" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// Active with correct mode but no "docs.edit" permission.
		_ = json.NewEncoder(w).Encode(introspectResponse(true, "introspection", []string{"docs.view"}))
	}))

	c := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{
		ExpectedMode: ModeIntrospection,
		ClientID:     "res-server",
		ClientSecret: "secret",
	}, token)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when permission absent, got %d", rr.Code)
	}
}

// ─── Required-action token guard (spec §6 rule 6) ────────────────────────────

func TestMiddlewareRequiredActionTokenReturns401(t *testing.T) {
	ti := newTestIssuer(t)
	// A token with token_type="required_action" must yield 401, even when the
	// permission claim is present. The middleware must reject before checking perms.
	c := ti.client()
	token := ti.sign(t, map[string]any{
		"token_type":       "required_action",
		"required_actions": []string{"VERIFY_EMAIL"},
		"permissions":      []string{"docs.edit"},
	})
	rr := applyMiddleware(t, c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeEmbedded}, token)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("required_action token must return 401, got %d", rr.Code)
	}
	// RFC 7235 §3.1: a 401 carries a WWW-Authenticate challenge.
	want := `Bearer realm="hearth", error="invalid_token"`
	if got := rr.Header().Get("WWW-Authenticate"); got != want {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, want)
	}
}

func TestMiddlewareRequiredActionOnRequiredActionCallback(t *testing.T) {
	ti := newTestIssuer(t)
	// When OnRequiredAction is provided, it must be called with the typed error.
	c := ti.client()
	token := ti.sign(t, map[string]any{
		"token_type":       "required_action",
		"required_actions": []string{"VERIFY_EMAIL", "UPDATE_PASSWORD"},
	})

	var capturedErr *RequiredActionError
	cfg := MiddlewareConfig{
		ExpectedMode: ModeEmbedded,
		OnRequiredAction: func(w http.ResponseWriter, _ *http.Request, err *RequiredActionError) {
			capturedErr = err
			http.Error(w, "required action pending", http.StatusUnauthorized)
		},
	}
	rr := applyMiddleware(t, c, "docs.edit", cfg, token)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
	if capturedErr == nil {
		t.Fatal("OnRequiredAction was not called")
	}
	if len(capturedErr.RequiredActions) != 2 {
		t.Errorf("RequiredActions: %v", capturedErr.RequiredActions)
	}
	if capturedErr.RequiredActions[0] != "VERIFY_EMAIL" {
		t.Errorf("first action: %q", capturedErr.RequiredActions[0])
	}
}

func TestMiddlewareRequiredActionDoesNotCallNext(t *testing.T) {
	ti := newTestIssuer(t)
	// next must NOT be called when token_type is required_action.
	c := ti.client()
	token := ti.sign(t, map[string]any{
		"token_type":       "required_action",
		"required_actions": []string{"VERIFY_EMAIL"},
		"permissions":      []string{"docs.edit"},
	})
	nextCalled := false
	mw := RequirePermission(c, "docs.edit", MiddlewareConfig{ExpectedMode: ModeEmbedded})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if nextCalled {
		t.Error("next must not be called when token_type=required_action")
	}
}

// ─── CheckPermission direct API ──────────────────────────────────────────────

func TestCheckPermissionAllowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hearth serves the decision at the realm path (a named realm) as well as root.
		if (r.URL.Path != "/oauth/authorize" && r.URL.Path != "/realms/r1/oauth/authorize") || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		var body CheckPermissionRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Permission != "docs.edit" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(CheckPermissionResponse{Allowed: false})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(CheckPermissionResponse{Allowed: true})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "r1")
	resp, err := c.CheckPermission(t.Context(), "my-token", CheckPermissionRequest{Permission: "docs.edit"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resp.Allowed {
		t.Fatal("expected Allowed=true")
	}
}

func TestCheckPermissionNetworkErrorFailClosed(t *testing.T) {
	// Point at a closed server — CheckPermission must return Allowed=false, not error.
	c := NewClient("http://127.0.0.1:1", "r1")
	resp, err := c.CheckPermission(t.Context(), "tok", CheckPermissionRequest{Permission: "x"})
	if err != nil {
		t.Fatalf("CheckPermission should absorb network errors (fail-closed), got: %v", err)
	}
	if resp == nil || resp.Allowed {
		t.Fatal("expected Allowed=false on network error")
	}
}

func TestCheckPermissionBadRequestIsConfigError(t *testing.T) {
	// A 400 means the request is malformed (e.g. a misconfigured realm), not a
	// decision; it must raise, not be hidden as a fail-closed denial.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"X-Realm-ID must be a valid UUID"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "r1")
	resp, err := c.CheckPermission(t.Context(), "tok", CheckPermissionRequest{Permission: "x"})
	var cfgErr *ConfigurationError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("expected *ConfigurationError, got %T: %v (resp %+v)", err, err, resp)
	}
}

func TestCheckPermissionOmitsUnsetOrgButSendsExplicitEmpty(t *testing.T) {
	var gotRaw map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRaw = nil
		_ = json.NewDecoder(r.Body).Decode(&gotRaw)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(CheckPermissionResponse{Allowed: true})
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "r1")

	_, _ = c.CheckPermission(t.Context(), "tok", CheckPermissionRequest{Permission: "p"})
	if _, ok := gotRaw["organization_id"]; ok {
		t.Fatalf("an unset organization must be omitted so the check stays unscoped, got %v", gotRaw)
	}

	empty := ""
	_, _ = c.CheckPermission(t.Context(), "tok",
		CheckPermissionRequest{Permission: "p", OrganizationID: &empty})
	if v, ok := gotRaw["organization_id"]; !ok || v != "" {
		t.Fatalf("an explicit empty organization must be sent so the server fails closed, got %v present=%v", v, ok)
	}
}

// ─── Introspect direct API ───────────────────────────────────────────────────

func TestIntrospectActive(t *testing.T) {
	srv := newOAuthServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/introspect" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(IntrospectResponse{
			Active:      true,
			Sub:         "user_xyz",
			Mode:        "introspection",
			Permissions: []string{"billing.read"},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "r1")
	resp, err := c.Introspect(t.Context(), IntrospectRequest{
		Token:        "access-token",
		ClientID:     "res-server",
		ClientSecret: "secret",
	})
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	if !resp.Active {
		t.Fatal("expected active=true")
	}
	if resp.Sub != "user_xyz" {
		t.Fatalf("sub: %q", resp.Sub)
	}
	if len(resp.Permissions) != 1 || resp.Permissions[0] != "billing.read" {
		t.Fatalf("permissions: %v", resp.Permissions)
	}
}

// Hearth's introspection endpoint serves confidential clients only (task
// 26.43): a public client presenting client_id alone gets 401 invalid_client.
// Introspect therefore refuses a missing secret before any network call.
func TestIntrospectRequiresClientSecret(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "r1")
	_, err := c.Introspect(t.Context(), IntrospectRequest{
		Token:    "access-token",
		ClientID: "public-client",
	})
	var cfgErr *ConfigurationError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("expected *ConfigurationError for a missing client secret, got %T: %v", err, err)
	}
	if called {
		t.Fatal("Introspect must not send a request without a client secret")
	}
}
