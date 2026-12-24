package middleware

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/hearth-auth/hearth/sdks/go/v5/hearth"
)

// Anyone can send junk tokens, so they must not turn into requests to Hearth.
func TestAuth_JunkTokensDoNotFetchKeysEachTime(t *testing.T) {
	var fetches atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "openid-configuration") {
			fmt.Fprintf(w, `{"issuer":"http://%s/realms/demo","jwks_uri":"http://%s/realms/demo/jwks"}`, r.Host, r.Host)
			return
		}
		fetches.Add(1)
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer srv.Close()
	stub := newIntrospectStub()
	defer stub.close()

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/", Auth(hearth.NewClient(srv.URL, "demo"),
		NewRevocationChecker(stub.server.URL, stubClientID, stubClientSecret, time.Second)))

	b64 := base64.RawURLEncoding.EncodeToString
	for i := range 20 {
		token := b64(fmt.Appendf(nil, `{"alg":"EdDSA","typ":"at+jwt","kid":"junk-%d"}`, i)) + "." + b64([]byte(`{}`)) + "." + b64(make([]byte, 64))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("junk token: got %d, want 401", rec.Code)
		}
	}
	if n := fetches.Load(); n > 2 {
		t.Errorf("20 junk tokens fetched the keys %d times", n)
	}
	if n := stub.calls.Load(); n != 0 {
		t.Errorf("20 junk tokens caused %d introspection calls", n)
	}
}
