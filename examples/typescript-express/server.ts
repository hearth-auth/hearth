import express from "express";
import { HearthClient, hearthMiddleware } from "@hearth-auth/sdk";

// The realm's issuer is the only place signing keys come from. Never derive it
// from the token: a caller chooses what an unverified token says.
const client = new HearthClient({
  issuerUrl: `${mustEnv("HEARTH_URL")}/realms/${mustEnv("HEARTH_REALM")}`,
});

const app = express();

// Public routes: no authentication required.
app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});
app.get("/", (_req, res) => {
  res.json({ message: "Hearth Express example: call /api/me with a Bearer token" });
});

// Protected routes. The middleware checks signature, issuer, audience and
// expiry, and answers 401 when a check fails (503 without signing keys).
app.get("/api/me", hearthMiddleware({ client }), (req, res) => {
  const claims = req.hearthClaims!;
  res.json({
    sub: claims.subject(),
    roles: claims.get("roles"),
    groups: claims.get("groups"),
    permissions: claims.get("permissions"),
  });
});

app.get(
  "/api/admin-only",
  hearthMiddleware({ client, requiredPermission: "hearth.admin" }),
  (_req, res) => {
    res.json({ message: "Welcome, admin! This endpoint requires hearth.admin." });
  },
);

app.listen(Number(process.env.PORT ?? 8080));

function mustEnv(key: string): string {
  const value = process.env[key];
  if (!value) throw new Error(`${key} is not set`);
  return value;
}
