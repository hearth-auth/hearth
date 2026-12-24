package hearth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestClientRefusesRedirects(t *testing.T) {
	var secondHits atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer first.Close()

	c := NewClient(first.URL, "acme")
	if err := c.RequestMagicLink(context.Background(), "x@example.com"); err == nil {
		t.Fatal("a call that is answered with a redirect must fail")
	}
	if n := secondHits.Load(); n != 0 {
		t.Fatalf("the redirect target must receive nothing, got %d request(s)", n)
	}
}
