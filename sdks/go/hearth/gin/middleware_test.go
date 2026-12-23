package hearthgin

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	hearth "github.com/hearth-auth/hearth/sdks/go/v5/hearth"
)

func init() {
	gin.SetMode(gin.TestMode)
}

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

// newRouter builds a minimal Gin engine with HearthMiddleware applied globally
// and a GET /test route that writes HTTP 200 "ok".
func newRouter(client *hearth.Client, opts ...MiddlewareOption) *gin.Engine {
	r := gin.New()
	r.Use(HearthMiddleware(client, opts...))
	r.GET("/test", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})
	return r
}

// serve fires a GET /test request against router with an optional bearer token.
func serve(router *gin.Engine, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	return rr
}

// ─── HearthMiddleware ────────────────────────────────────────────────────────

func TestHearthMiddlewareAllowsValidToken(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})
	rr := serve(newRouter(client), token)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
}

func TestHearthMiddlewareMissingTokenReturns401(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	rr := serve(newRouter(client), "")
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
	rr := serve(newRouter(client), token)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a misconfigured client must answer 5xx, got %d", rr.Code)
	}
}

func TestHearthMiddlewareStoresTokenInContext(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})

	r := gin.New()
	r.Use(HearthMiddleware(client))

	var capturedToken string
	r.GET("/test", func(c *gin.Context) {
		capturedToken = GetToken(c)
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	r.ServeHTTP(httptest.NewRecorder(), req)

	if capturedToken != token {
		t.Fatalf("expected token %q in context, got %q", token, capturedToken)
	}
}

func TestHearthMiddlewareCustomExtractor(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"sub": "user_1"})

	// Extract from X-Auth-Token header instead of Authorization.
	extractor := func(c *gin.Context) string {
		return c.GetHeader("X-Auth-Token")
	}

	r := gin.New()
	r.Use(HearthMiddleware(client, WithTokenExtractor(extractor)))
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("X-Auth-Token", token)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("custom extractor: expected 200, got %d", rr.Code)
	}
}

func TestHearthMiddlewareCustomUnauthorizedHandler(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()

	customHandler := func(c *gin.Context) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "no token"})
	}

	r := gin.New()
	r.Use(HearthMiddleware(client, WithOnUnauthorized(customHandler)))
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/test", nil))

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from custom handler, got %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct == "" {
		t.Fatal("expected JSON body from custom unauthorized handler")
	}
}

// ─── GetToken ────────────────────────────────────────────────────────────────

func TestGetTokenReturnsEmptyWhenNotSet(t *testing.T) {
	r := gin.New()
	var capturedToken string
	r.GET("/test", func(c *gin.Context) {
		capturedToken = GetToken(c)
		c.Status(http.StatusOK)
	})
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/test", nil))
	if capturedToken != "" {
		t.Fatalf("expected empty string when key absent, got %q", capturedToken)
	}
}

// ─── RequirePermission ───────────────────────────────────────────────────────

func TestRequirePermissionAllowed(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"permissions": []string{"docs.edit"}})

	r := gin.New()
	r.Use(HearthMiddleware(client))
	r.Use(RequirePermission("docs.edit"))
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	rr := serve(r, token)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for permitted token, got %d", rr.Code)
	}
}

func TestRequirePermissionDenied(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	token := ti.sign(t, map[string]any{"permissions": []string{"docs.view"}})

	r := gin.New()
	r.Use(HearthMiddleware(client))
	r.Use(RequirePermission("docs.edit"))
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	rr := serve(r, token)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for insufficient permission, got %d", rr.Code)
	}
}

func TestRequirePermissionNoToken(t *testing.T) {
	// Exercise the full HearthMiddleware + RequirePermission chain against real
	// requests: a missing token must be rejected with 401 before the protected
	// handler runs, and a valid token carrying the permission must pass through
	// and reach the handler. The previous version built a client and discarded
	// it (`_ = client`), never exercising the middleware's use of it.
	ti := newTestIssuer(t)
	client := ti.client()

	handlerCalled := false
	r := gin.New()
	r.Use(HearthMiddleware(client))
	r.Use(RequirePermission("docs.edit"))
	r.GET("/test", func(c *gin.Context) {
		handlerCalled = true
		c.Status(http.StatusOK)
	})

	// Missing token → 401, protected handler must not run.
	rr := serve(r, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when no token supplied, got %d", rr.Code)
	}
	if handlerCalled {
		t.Fatal("protected handler must not run without a token")
	}

	// Valid token carrying docs.edit → 200, handler runs.
	token := ti.sign(t, map[string]any{"permissions": []string{"docs.edit"}})
	rr = serve(r, token)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for permitted token, got %d", rr.Code)
	}
	if !handlerCalled {
		t.Fatal("protected handler must run for a permitted token")
	}
}

func TestRequirePermissionNoClientInContext(t *testing.T) {
	// Client is stored under ClientContextKey; if it is absent (e.g. RequirePermission
	// used without HearthMiddleware) the middleware must not panic — it returns 500.
	r := gin.New()
	// Manually set the token but not the client.
	r.Use(func(c *gin.Context) {
		c.Set(TokenContextKey, "some.token.stub")
		c.Next()
	})
	r.Use(RequirePermission("docs.edit"))
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/test", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when client absent from context, got %d", rr.Code)
	}
}

// ─── Integration: route-level protection via router.Use ─────────────────────

func TestRouteGroupProtection(t *testing.T) {
	ti := newTestIssuer(t)
	client := ti.client()
	editToken := ti.sign(t, map[string]any{"permissions": []string{"docs.edit"}})
	viewToken := ti.sign(t, map[string]any{"permissions": []string{"docs.view"}})

	r := gin.New()
	r.Use(HearthMiddleware(client))

	// Public route — any authenticated user.
	r.GET("/public", func(c *gin.Context) { c.Status(http.StatusOK) })

	// Protected group — requires docs.edit.
	protected := r.Group("/protected")
	protected.Use(RequirePermission("docs.edit"))
	protected.GET("/resource", func(c *gin.Context) { c.Status(http.StatusOK) })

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
			r.ServeHTTP(rr, req)
			if rr.Code != tc.expect {
				t.Fatalf("%s: expected %d, got %d", tc.name, tc.expect, rr.Code)
			}
		})
	}
}
