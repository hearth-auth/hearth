package hearth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBootstrap_GivesUpOnAServerThatNeverAnswers(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), DefaultHTTPTimeout+5*time.Second)
	defer cancel()
	if _, err := Bootstrap(ctx, srv.URL); err == nil {
		t.Fatal("no error")
	}
	if ctx.Err() != nil {
		t.Fatal("Bootstrap waited for the caller's deadline instead of its own")
	}
}
