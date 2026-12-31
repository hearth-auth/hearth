import Fastify from "fastify";
import { HearthClient, hearthFastifyHook } from "@hearth-auth/sdk";

// The realm's issuer is the only place signing keys come from. Never derive it
// from the token: a caller chooses what an unverified token says.
const client = new HearthClient({
  issuerUrl: `${mustEnv("HEARTH_URL")}/realms/${mustEnv("HEARTH_REALM")}`,
});

const app = Fastify({ logger: true });

// Public routes: no authentication required.
app.get("/health", async () => ({ status: "ok" }));
app.get("/", async () => ({
  message: "Hearth Fastify example: call /api/me with a Bearer token",
}));

// Protected routes. The hook checks signature, issuer, audience and expiry, and
// answers 401 when a check fails (503 without signing keys).
app.get("/api/me", { onRequest: hearthFastifyHook({ client }) }, async (request) => {
  const claims = request.hearthClaims!;
  return {
    sub: claims.subject(),
    roles: claims.get("roles"),
    groups: claims.get("groups"),
    permissions: claims.get("permissions"),
  };
});

app.get(
  "/api/admin-only",
  { onRequest: hearthFastifyHook({ client, requiredPermission: "hearth.admin" }) },
  async () => ({ message: "Welcome, admin! This endpoint requires hearth.admin." }),
);

await app.listen({ port: Number(process.env.PORT ?? 8080) });

function mustEnv(key: string): string {
  const value = process.env[key];
  if (!value) throw new Error(`${key} is not set`);
  return value;
}
