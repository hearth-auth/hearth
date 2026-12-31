---
title: Authenticate a Gin app with Hearth
sidebar_label: Gin
description: >
  Protect Gin routes with Hearth tokens using the dedicated hearthgin middleware adapter.
  Covers HearthMiddleware, RequirePermission, GetToken, and functional options.
---

# Authenticate a Gin app with Hearth

This guide is for **Gin developers** who want to protect routes with Hearth tokens. The Go SDK ships a dedicated Gin adapter in the `hearthgin` sub-package (`hearth/gin`) that extracts the bearer token from `Authorization: Bearer`, stores it in the Gin context, and provides a `RequirePermission` middleware for per-group permission gates.

:::note[Dedicated adapter vs generic net/http middleware]
This page covers the `hearthgin` adapter (`hearth/gin`), which works with Gin's `gin.HandlerFunc` type. For **net/http** `ServeMux`, Gorilla Mux, or any standard `http.Handler`-compatible router, use the generic [`hearth.RequirePermission`](./go.mdx#framework-middleware) from the base `hearth` package instead.
:::

## Install

```bash
go get github.com/hearth-auth/hearth/sdks/go/v6/hearth/gin
```

The Gin adapter lives inside the SDK module at `hearth/gin`. This command also fetches the base package `hearth` and Gin itself.

## Set up the middleware

Import both the base SDK and the `hearthgin` adapter:

```go
import (
    hearth    "github.com/hearth-auth/hearth/sdks/go/v6/hearth"
    hearthgin "github.com/hearth-auth/hearth/sdks/go/v6/hearth/gin"
    "github.com/gin-gonic/gin"
)

client := hearth.NewClient(
    "https://hearth.example.com",
    "<realm-name>",
    // Optional: the `aud` this API accepts. Default "hearth".
    hearth.WithAudience("https://api.example.com"),
)

r := gin.Default()
r.Use(hearthgin.HearthMiddleware(client))
```

Token verification always checks `aud`. Leave out `WithAudience` to accept
`"hearth"`, the audience Hearth mints when a client names no resource; an API
registered as a protected resource sets its resource URI. The client ID is not
the audience.

`HearthMiddleware` reads `Authorization: Bearer <token>` and verifies the token, and stores three values in the Gin context for downstream handlers and middleware to use:

| Context key | Constant | Value |
|-------------|----------|-------|
| `"hearth_token"` | `hearthgin.TokenContextKey` | Raw JWT string |
| `"hearth_claims"` | `hearthgin.ClaimsContextKey` | `*hearth.Claims`, read with `hearthgin.GetClaims` |
| `"hearth_client"` | `hearthgin.ClientContextKey` | `*hearth.Client` |

A request without a token, or with a token that does not verify, receives `HTTP 401 Unauthorized` with a `WWW-Authenticate` header. When Hearth's keys cannot be fetched, the answer is `HTTP 503 Service Unavailable`. In both cases the next handler does not run.

## Read the token in a handler

Use `hearthgin.GetToken` to retrieve the JWT string stored in context, then call RBAC helpers on the client:

```go
r.GET("/profile", func(c *gin.Context) {
    token := hearthgin.GetToken(c)
    // HasPermission verifies the token before reading its claims
    if !client.HasPermission(c.Request.Context(), token, "profile.read") {
        c.AbortWithStatus(http.StatusForbidden)
        return
    }
    c.JSON(http.StatusOK, gin.H{"sub": "..."})
})
```

`GetToken` returns an empty string when `HearthMiddleware` has not run or when the request carried no token.

## Per-group permission gate with RequirePermission

Use `hearthgin.RequirePermission` as group middleware to gate a set of routes on a single permission. Permissions come from the claims that `HearthMiddleware` verified — no network call on the request path.

```go
import (
    "net/http"

    hearth    "github.com/hearth-auth/hearth/sdks/go/v6/hearth"
    hearthgin "github.com/hearth-auth/hearth/sdks/go/v6/hearth/gin"
    "github.com/gin-gonic/gin"
)

func main() {
    client := hearth.NewClient("https://hearth.example.com", "<realm-name>")

    r := gin.Default()
    r.Use(hearthgin.HearthMiddleware(client)) // authenticate all routes

    // Any valid token passes through
    r.GET("/health", func(c *gin.Context) {
        c.JSON(http.StatusOK, gin.H{"status": "ok"})
    })

    // Admin group — requires admin.write permission
    admin := r.Group("/admin")
    admin.Use(hearthgin.RequirePermission("admin.write"))
    admin.GET("/users", func(c *gin.Context) {
        c.JSON(http.StatusOK, gin.H{"users": []string{}})
    })

    r.Run(":8080")
}
```

`RequirePermission` response matrix:

| Condition | Response |
|-----------|----------|
| No token in context (HearthMiddleware not wired) | `401 Unauthorized` |
| Token lacks the required permission | `403 Forbidden` |
| Token passes the permission check | Calls `c.Next()` |

:::info[Middleware ordering]
`HearthMiddleware` must appear before `RequirePermission` in the chain. `HearthMiddleware` sets both `hearth_token` and `hearth_client` in the Gin context; `RequirePermission` reads both. Without `HearthMiddleware` in front of it, `RequirePermission` finds no token and answers `401 Unauthorized` to every request, also to one with a valid token.
:::

## Functional options

`HearthMiddleware` accepts optional `MiddlewareOption` arguments to replace default behaviour.

### Custom token extractor

The default extractor strips `Bearer ` from the `Authorization` header. Replace it to read from a cookie or custom header:

```go
r.Use(hearthgin.HearthMiddleware(client,
    hearthgin.WithTokenExtractor(func(c *gin.Context) string {
        // Read from an httpOnly cookie instead of the Authorization header
        cookie, err := c.Cookie("access_token")
        if err != nil {
            return ""
        }
        return cookie
    }),
))
```

### Custom unauthorized handler

Replace the default `HTTP 401` answer when no token is found or the token does not verify. The middleware stops the handler chain after your function, so you only write the response:

```go
r.Use(hearthgin.HearthMiddleware(client,
    hearthgin.WithOnUnauthorized(func(c *gin.Context) {
        c.JSON(http.StatusUnauthorized, gin.H{
            "error":     "unauthorized",
            "login_url": "https://hearth.example.com/authorize",
        })
    }),
))
```

## Full working example

```go
package main

import (
    "net/http"

    hearth    "github.com/hearth-auth/hearth/sdks/go/v6/hearth"
    hearthgin "github.com/hearth-auth/hearth/sdks/go/v6/hearth/gin"
    "github.com/gin-gonic/gin"
)

func main() {
    client := hearth.NewClient(
        "https://hearth.example.com",
        "<realm-name>",
    )

    r := gin.Default()

    // Authenticate every request
    r.Use(hearthgin.HearthMiddleware(client))

    r.GET("/profile", func(c *gin.Context) {
        token := hearthgin.GetToken(c)
        c.JSON(http.StatusOK, gin.H{
            "authenticated": true,
            "has_admin":     client.HasPermission(c.Request.Context(), token, "admin.write"),
        })
    })

    // Admin routes — require admin.write permission
    admin := r.Group("/admin")
    admin.Use(hearthgin.RequirePermission("admin.write"))

    admin.GET("/users", func(c *gin.Context) {
        c.JSON(http.StatusOK, gin.H{"users": []string{}})
    })
    admin.POST("/users", func(c *gin.Context) {
        c.JSON(http.StatusCreated, gin.H{"created": true})
    })

    r.Run(":8080")
}
```

Run against the Hearth dev server:

```bash
make dev &                         # start Hearth on http://127.0.0.1:8420
go run .                           # start Gin on :8080
curl -H "Authorization: Bearer <token>" http://localhost:8080/profile
```

A complete runnable example with dev bootstrap is at
[`examples/go-gin/`](https://github.com/hearth-auth/hearth/tree/main/examples/go-gin).

## Next steps

- [Go SDK quickstart](./go.mdx) — `NewClient`, PKCE login, RBAC helpers, and the `net/http` generic middleware
- [Echo adapter](./go-echo.md) — `hearthecho` for Echo v5 applications
- [RBAC guide](/docs/rbac) — roles, groups, permissions, and JWT claim structure
