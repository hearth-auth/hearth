package main

import (
	"log/slog"
	"net/http"
	"os"

	"github.com/hearth-auth/hearth/sdks/go/v6/hearth"
	hearthecho "github.com/hearth-auth/hearth/sdks/go/v6/hearth/echo"
	"github.com/labstack/echo/v5"
)

func main() {
	// The realm's issuer is the only place signing keys come from. Never derive
	// it from the token: a caller chooses what an unverified token says.
	client := hearth.NewClient(mustEnv("HEARTH_URL"), mustEnv("HEARTH_REALM"))
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	if err := newServer(client).Start(":" + port); err != nil {
		slog.Error("server error", "err", err)
		os.Exit(1)
	}
}

func newServer(client *hearth.Client) *echo.Echo {
	e := echo.New()

	// Public routes: no authentication required.
	e.GET("/health", func(c *echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
	})
	e.GET("/", func(c *echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{
			"message": "Hearth Go/Echo example: call /api/me with a Bearer token",
		})
	})

	// Protected routes. HearthMiddleware checks signature, issuer, audience and
	// expiry, and answers 401 when a check fails (503 without signing keys).
	api := e.Group("/api", hearthecho.HearthMiddleware(client))
	api.GET("/me", handleMe)
	api.GET("/admin-only", handleAdminOnly, hearthecho.RequirePermission("hearth.admin"))
	return e
}

func handleMe(c *echo.Context) error {
	claims := hearthecho.GetClaims(c)
	return c.JSON(http.StatusOK, map[string]any{
		"sub":         claims.Subject(),
		"roles":       claims.Get("roles"),
		"groups":      claims.Get("groups"),
		"permissions": claims.Get("permissions"),
	})
}

func handleAdminOnly(c *echo.Context) error {
	return c.JSON(http.StatusOK, map[string]string{
		"message": "Welcome, admin! This endpoint requires hearth.admin.",
	})
}

func mustEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		slog.Error("required env var not set", "key", key)
		os.Exit(1)
	}
	return v
}
