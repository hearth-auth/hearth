package main

import (
	"log/slog"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/hearth-auth/hearth/sdks/go/v4/hearth"
	hearthgin "github.com/hearth-auth/hearth/sdks/go/v4/hearth/gin"
)

func main() {
	// The realm's issuer is the only place signing keys come from. Never derive
	// it from the token: a caller chooses what an unverified token says.
	client := hearth.NewClient(mustEnv("HEARTH_ISSUER"), mustEnv("HEARTH_REALM_ID"))
	port := getenv("PORT", "8080")

	slog.Info("listening", "port", port)
	if err := newRouter(client).Run(":" + port); err != nil {
		slog.Error("server error", "err", err)
		os.Exit(1)
	}
}

func newRouter(client *hearth.Client) *gin.Engine {
	r := gin.Default()

	// Public routes — no authentication required.
	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})
	r.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"message": "Hearth Go/Gin example — authenticate via /api/me with a Bearer token",
		})
	})

	// Protected routes. HearthMiddleware checks signature, issuer, audience and
	// expiry, and answers 401 when a check fails (503 without signing keys).
	protected := r.Group("/api", hearthgin.HearthMiddleware(client))
	protected.GET("/me", handleMe)
	protected.GET("/admin-only", hearthgin.RequirePermission("hearth.admin"), handleAdminOnly)
	return r
}

// handleMe returns claims from the verified token.
func handleMe(c *gin.Context) {
	claims := hearthgin.GetClaims(c)
	c.JSON(http.StatusOK, gin.H{
		"sub":         claims.Subject(),
		"roles":       claims.Get("roles"),
		"groups":      claims.Get("groups"),
		"permissions": claims.Get("permissions"),
	})
}

// handleAdminOnly is an example permission-gated endpoint.
func handleAdminOnly(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"message": "Welcome, admin! This endpoint requires hearth.admin permission.",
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

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
