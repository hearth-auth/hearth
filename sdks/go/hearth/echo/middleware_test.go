package hearthecho

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	hearth "github.com/hearth-auth/hearth/sdks/go/v5/hearth"
	"github.com/labstack/echo/v5"
)

// forgeJWT builds a syntactically valid three-segment JWT with a garbage
// signature segment. It models an attacker's token: HearthMiddleware verifies
// every bearer token against the realm's JWKS, so this must always be refused.
// Use testIssuer.sign for a token the middleware should accept.
func forgeJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := map[string]string{"alg": "EdDSA", "typ": "at+jwt"}
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("forge JWT header: %v", err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("forge JWT claims: %v", err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(hb) + "." + enc.EncodeToString(cb) + ".c2ln"
}

// newEcho builds a minimal Echo engine with HearthMiddleware applied globally
// and a GET /test route that writes HTTP 200 "ok".
func newEcho(client *hearth.Client, opts ...MiddlewareOption) *echo.Echo {
	e := echo.New()
	e.Use(HearthMiddleware(client, opts...))
	e.GET("/test", func(c *echo.Context) error {
		return c.String(http.StatusOK, "ok")
	})
	return e
}

// serve fires a GET /test request against e with an optional bearer token.
func serve(e *echo.Echo, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)
	return rr
}

// ─── HearthMiddleware ────────────────────────────────────────────────────────

func TestHearthMiddlewareAllowsValidToken(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := serve(newEcho(client), token)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
}

func TestHearthMiddlewareMissingTokenReturns401(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	rr := serve(newEcho(client), "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing token, got %d", rr.Code)
	}
}

// A client built with a realm UUID instead of its name is misconfigured; the
// middleware must answer 5xx, not send the user to reauthenticate with a 401.
func TestHearthMiddlewareConfigErrorIs5xx(t *testing.T) {
	ti := newTestIssuer(t)
	client := hearth.NewClient(ti.server.URL, "11111111-1111-1111-1111-111111111111")
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := serve(newEcho(client), token)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a misconfigured client must answer 5xx, got %d", rr.Code)
	}
}

func TestHearthMiddlewareStoresTokenInContext(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})

	e := echo.New()
	e.Use(HearthMiddleware(client))

	var capturedToken string
	e.GET("/test", func(c *echo.Context) error {
		capturedToken = GetToken(c)
		return c.NoContent(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	e.ServeHTTP(httptest.NewRecorder(), req)

	if capturedToken != token {
		t.Fatalf("expected token %q in context, got %q", token, capturedToken)
	}
}

func TestHearthMiddlewareCustomExtractor(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})

	// Extract from X-Auth-Token header instead of Authorization.
	extractor := func(c *echo.Context) string {
		return c.Request().Header.Get("X-Auth-Token")
	}

	e := echo.New()
	e.Use(HearthMiddleware(client, WithTokenExtractor(extractor)))
	e.GET("/test", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("X-Auth-Token", token)
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("custom extractor: expected 200, got %d", rr.Code)
	}
}

func TestHearthMiddlewareCustomUnauthorizedHandler(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()

	customHandler := func(c *echo.Context) error {
		return c.JSON(http.StatusUnauthorized, map[string]string{"error": "no token"})
	}

	e := echo.New()
	e.Use(HearthMiddleware(client, WithOnUnauthorized(customHandler)))
	e.GET("/test", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })

	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/test", nil))

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from custom handler, got %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct == "" {
		t.Fatal("expected JSON body from custom unauthorized handler")
	}
}

// ─── GetToken ────────────────────────────────────────────────────────────────

func TestGetTokenReturnsEmptyWhenNotSet(t *testing.T) {
	e := echo.New()
	var capturedToken string
	e.GET("/test", func(c *echo.Context) error {
		capturedToken = GetToken(c)
		return c.NoContent(http.StatusOK)
	})
	e.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/test", nil))
	if capturedToken != "" {
		t.Fatalf("expected empty string when key absent, got %q", capturedToken)
	}
}

// ─── RequirePermission ───────────────────────────────────────────────────────

func TestRequirePermissionAllowed(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"permissions": []string{"docs.edit"}})

	e := echo.New()
	e.Use(HearthMiddleware(client))
	e.Use(RequirePermission("docs.edit"))
	e.GET("/test", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })

	rr := serve(e, token)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for permitted token, got %d", rr.Code)
	}
}

func TestRequirePermissionDenied(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"permissions": []string{"docs.view"}})

	e := echo.New()
	e.Use(HearthMiddleware(client))
	e.Use(RequirePermission("docs.edit"))
	e.GET("/test", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })

	rr := serve(e, token)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for insufficient permission, got %d", rr.Code)
	}
}

func TestRequirePermissionNoToken(t *testing.T) {
	// RequirePermission without HearthMiddleware — no token in context.
	e := echo.New()
	e.Use(RequirePermission("docs.edit"))
	e.GET("/test", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })

	rr := serve(e, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when no token in context, got %d", rr.Code)
	}
}

func TestRequirePermissionNoClientInContext(t *testing.T) {
	// Client is stored under ClientContextKey; if it is absent (e.g. RequirePermission
	// used without HearthMiddleware) the middleware must not panic — it returns 500.
	e := echo.New()
	// Manually set the token but not the client.
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			c.Set(TokenContextKey, "some.token.stub")
			return next(c)
		}
	})
	e.Use(RequirePermission("docs.edit"))
	e.GET("/test", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })

	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/test", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when client absent from context, got %d", rr.Code)
	}
}

// ─── Integration: route-group-level protection ───────────────────────────────

func TestRouteGroupProtection(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	editToken := ti.sign(t, map[string]any{"permissions": []string{"docs.edit"}})
	viewToken := ti.sign(t, map[string]any{"permissions": []string{"docs.view"}})

	e := echo.New()
	e.Use(HearthMiddleware(client))

	// Public route — any authenticated user.
	e.GET("/public", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })

	// Protected group — requires docs.edit.
	protected := e.Group("/protected")
	protected.Use(RequirePermission("docs.edit"))
	protected.GET("/resource", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })

	cases := []struct {
		name   string
		path   string
		token  string
		expect int
	}{
		{"public with edit token", "/public", editToken, http.StatusOK},
		{"public with view token", "/public", viewToken, http.StatusOK},
		{"protected with edit token", "/protected/resource", editToken, http.StatusOK},
		{"protected with view token", "/protected/resource", viewToken, http.StatusForbidden},
		{"protected with no token", "/protected/resource", "", http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rr := httptest.NewRecorder()
			e.ServeHTTP(rr, req)
			if rr.Code != tc.expect {
				t.Fatalf("%s: expected %d, got %d", tc.name, tc.expect, rr.Code)
			}
		})
	}
}
