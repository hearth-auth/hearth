package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/hearth-auth/hearth/sdks/go/v5/hearth"
)

var b64 = base64.RawURLEncoding.EncodeToString

// newIssuer serves one realm's discovery document and signing key.
func newIssuer(t *testing.T) (*httptest.Server, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "openid-configuration") {
			issuer := "http://" + r.Host + "/realms/demo"
			fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, issuer, issuer+"/.well-known/jwks.json")
			return
		}
		fmt.Fprintf(w, `{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"k1","x":%q}]}`, b64(pub))
	}))
	t.Cleanup(srv.Close)
	return srv, key
}

func sign(key ed25519.PrivateKey, iss, aud, permission string) string {
	payload := fmt.Sprintf(`{"sub":"user_1","iss":%q,"aud":[%q],"exp":%d,"permissions":[%q]}`,
		iss, aud, time.Now().Add(time.Minute).Unix(), permission)
	signed := b64([]byte(`{"alg":"EdDSA","typ":"at+jwt","kid":"k1"}`)) + "." + b64([]byte(payload))
	return signed + "." + b64(ed25519.Sign(key, []byte(signed)))
}

func TestProtectedRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv, key := newIssuer(t)
	other, otherKey := newIssuer(t)
	issuer := srv.URL + "/realms/demo"
	router := newRouter(hearth.NewClient(issuer, "demo"))

	for _, tc := range []struct {
		name, path, token string
		want              int
	}{
		{"public route", "/", "", http.StatusOK},
		{"no token", "/api/me", "", http.StatusUnauthorized},
		{"valid token", "/api/me", sign(key, issuer, "hearth", "x"), http.StatusOK},
		{"token for another API", "/api/me", sign(key, issuer, "https://other.example.com", "x"), http.StatusUnauthorized},
		{"another issuer's key", "/api/me", sign(otherKey, issuer, "hearth", "x"), http.StatusUnauthorized},
		{"another issuer", "/api/me", sign(otherKey, other.URL+"/realms/demo", "hearth", "x"), http.StatusUnauthorized},
		{
			"another host after the issuer's address", "/api/me",
			sign(otherKey, issuer+"@"+other.Listener.Addr().String()+"/x", "hearth", "x"), http.StatusUnauthorized,
		},
		{"without the permission", "/api/admin-only", sign(key, issuer, "hearth", "x"), http.StatusForbidden},
		{"with the permission", "/api/admin-only", sign(key, issuer, "hearth", "hearth.admin"), http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("got %d %s, want %d", rec.Code, rec.Body, tc.want)
			}
		})
	}
}
