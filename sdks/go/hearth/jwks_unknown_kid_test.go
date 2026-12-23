package hearth

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Spec: sdk-support-contract, "JWKS cache rules" — anyone can send a token that
// names an unknown key, so such tokens must not each cost a request to Hearth.
func TestJwksCache_UnknownKidsShareOneRefetch(t *testing.T) {
	var fetches atomic.Int64
	var kid atomic.Value
	kid.Store("k1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		fmt.Fprintf(w, `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":%q,"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`, kid.Load())
	}))
	defer srv.Close()
	cache := NewJwksCache(srv.URL, nil, 0)

	if _, err := cache.GetKey("k1"); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		if _, err := cache.GetKey(fmt.Sprintf("junk-%d", i)); !errors.Is(err, errKidNotFound) {
			t.Fatalf("junk kid: got %v, want errKidNotFound", err)
		}
	}
	if n := fetches.Load(); n != 2 {
		t.Errorf("20 unknown kids after the first fetch: %d fetches in all, want 2", n)
	}

	// A rotated key is found when the pause is over.
	kid.Store("k2")
	cache.missFetchedAt = time.Now().Add(-unknownKidPause)
	if _, err := cache.GetKey("k2"); err != nil {
		t.Errorf("rotated key after the pause: %v", err)
	}
}
