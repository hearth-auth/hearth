import { UnsecuredJWT } from "jose";
/**
 * The token check that every request adapter shares: the mode decides which
 * answer counts, a bad token is never "anonymous", and an unreachable issuer
 * is not the caller's fault.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { HearthClient } from "../src/hearth-client.js";
import { IntrospectionClient } from "../src/introspection-client.js";
import type { IntrospectionResult } from "../src/introspection-client.js";
import { Claims } from "../src/claims.js";
import { ConfigurationError, JWKSFetchError, TokenInvalidError } from "../src/errors.js";
import {
  authenticateRequest,
  hearthFastifyHook,
  hearthMiddleware,
  requirePermission,
} from "../src/middleware.js";
import type {
  FastifyReplyLike,
  FastifyRequestLike,
  MiddlewareRequest,
  MiddlewareResponse,
} from "../src/middleware.js";
import { getHearthClaims } from "../src/nextjs/index.js";
import { hearthEdgeMiddleware } from "../src/nextjs/edge.js";
import { makeIssuer } from "./issuer.js";

const ISSUER = "https://auth.example.com/realms/acme";

function makeClient(overrides: Partial<ConstructorParameters<typeof HearthClient>[0]> = {}) {
  return new HearthClient({
    issuerUrl: ISSUER,
    clientId: "app",
    clientSecret: "secret",
    introspectionEndpoint: `${ISSUER}/introspect`,
    ...overrides,
  });
}

function verifiesAs(payload: Record<string, unknown> = {}) {
  const claims = new Claims({ sub: "user1", iss: ISSUER, exp: 9_999_999_999, ...payload });
  vi.spyOn(HearthClient.prototype, "verifyToken").mockResolvedValue(claims);
  return claims;
}

function introspectsAs(result: IntrospectionResult) {
  return vi.spyOn(IntrospectionClient.prototype, "introspect").mockResolvedValue(result);
}

function request(token?: string) {
  return { headers: { get: () => (token ? `Bearer ${token}` : null) } };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

/** A token whose signature only the server judges. */
const payloadOnly = (aud = "hearth") => new UnsecuredJWT({ aud }).encode();

describe("requiredRole follows the mode", () => {
  it("introspection: refuses a role that only the JWT still carries", async () => {
    verifiesAs({ roles: ["editor"] });
    introspectsAs({ active: true, mode: "introspection", roles: [] });
    const result = await authenticateRequest("Bearer t", {
      client: makeClient(),
      mode: "introspection",
      requiredRole: "editor",
    });
    expect(result).toMatchObject({ ok: false, status: 403 });
  });

  it("introspection: accepts a role that only the live answer carries", async () => {
    verifiesAs({});
    introspectsAs({ active: true, mode: "introspection", roles: ["editor"] });
    const result = await authenticateRequest("Bearer t", {
      client: makeClient(),
      mode: "introspection",
      requiredRole: "editor",
    });
    expect(result.ok).toBe(true);
  });

  it.each([{ requiredRole: "editor" }, { requiredScope: "docs" }, {}])(
    "decision: %j without requiredPermission is refused at setup",
    (guards) => {
      const opts = { client: makeClient(), mode: "decision" as const, ...guards };
      expect(() => hearthMiddleware(opts)).toThrow(ConfigurationError);
      expect(() => hearthFastifyHook(opts)).toThrow(ConfigurationError);
      expect(() => hearthEdgeMiddleware(opts)).toThrow(ConfigurationError);
    },
  );

  it.each([
    [{ requiredRole: "" }, "requiredRole is empty"],
    [{ requiredScope: "" }, "requiredScope is empty"],
    [{ requiredPermission: "" }, "requiredPermission is empty"],
    [{ requiredRole: undefined }, "requiredRole is empty"],
    [{ required: false, requiredRole: "editor" }, "required: false"],
    [{ required: false, requiredPermission: "docs.write" }, "required: false"],
  ])("a guard that would not hold is refused at setup: %o", (guards, message) => {
    const opts = { client: makeClient(), ...guards };
    for (const setUp of [hearthMiddleware, hearthFastifyHook, hearthEdgeMiddleware]) {
      expect(() => setUp(opts)).toThrow(ConfigurationError);
      expect(() => setUp(opts)).toThrow(message);
    }
  });

  it("decision: a role beside the permission is refused at setup", () => {
    expect(() =>
      hearthMiddleware({
        client: makeClient(),
        mode: "decision",
        requiredPermission: "docs.write",
        requiredRole: "editor",
      }),
    ).toThrow(ConfigurationError);
  });
});

describe("introspection answers", () => {
  it("only the boolean true is active", async () => {
    verifiesAs({});
    introspectsAs({
      active: "false" as unknown as boolean,
      mode: "introspection",
      permissions: ["docs.write"],
    });
    const opts = { client: makeClient(), mode: "introspection" as const };
    expect(await authenticateRequest("Bearer t", opts)).toMatchObject({ ok: false, status: 401 });
    expect(await requirePermission("docs.write", opts)(payloadOnly())).toBe(false);
  });

  it("an answer without a mode is refused", async () => {
    verifiesAs({});
    introspectsAs({ active: true, permissions: ["docs.write"] });
    const opts = { client: makeClient(), mode: "introspection" as const };
    expect(await authenticateRequest("Bearer t", opts)).toMatchObject({ ok: false, status: 403 });
    await expect(requirePermission("docs.write", opts)(payloadOnly())).rejects.toThrow(
      "introspection",
    );
  });
});

describe("requirePermission checks the audience in every mode", () => {
  it.each(["introspection", "decision"] as const)("%s", async (mode) => {
    introspectsAs({ active: true, mode: "introspection", permissions: ["docs.write"] });
    vi.spyOn(HearthClient.prototype, "authorize").mockResolvedValue(true);
    const check = requirePermission("docs.write", { client: makeClient(), mode });
    expect(await check(payloadOnly())).toBe(true);
    expect(await check(payloadOnly("https://other.example.com"))).toBe(false);
  });
});

describe("a bad token on an optional route", () => {
  it("is refused, while a request without a token passes as anonymous", async () => {
    vi.spyOn(HearthClient.prototype, "verifyToken").mockRejectedValue(
      new TokenInvalidError("bad signature"),
    );
    const opts = { client: makeClient(), required: false };
    expect(await authenticateRequest("Bearer t", opts)).toMatchObject({ ok: false, status: 401 });
    expect(await authenticateRequest(undefined, opts)).toEqual({ ok: true, claims: null });
  });
});

describe("the issuer's keys cannot be fetched", () => {
  it("answers 503, so that the client keeps its token", async () => {
    const issuer = await makeIssuer();
    const token = await issuer.sign();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => Promise.reject(new Error("connection refused"))),
    );
    const client = new HearthClient({ issuerUrl: issuer.issuer });
    const response = await hearthEdgeMiddleware({ client })(request(token));
    expect(response?.status).toBe(503);
    expect(response?.headers.get("WWW-Authenticate")).toBeNull();
    expect(await response?.json()).toMatchObject({ error: "temporarily_unavailable" });
  });

  it("getHearthClaims throws instead of reporting a bad token", async () => {
    vi.spyOn(HearthClient.prototype, "verifyToken").mockRejectedValue(
      new JWKSFetchError("JWKS fetch failed with HTTP 502"),
    );
    await expect(getHearthClaims(request("t"), makeClient())).rejects.toThrow(JWKSFetchError);
  });
});

describe("getHearthClaims follows the client's mode", () => {
  it("introspection: returns null for a revoked token", async () => {
    verifiesAs({});
    introspectsAs({ active: false });
    const client = makeClient({ expectedMode: "introspection" });
    expect(await getHearthClaims(request("t"), client)).toBeNull();
  });

  it("introspection: returns the claims of an active token", async () => {
    verifiesAs({ sub: "user7", oid: "org1" });
    introspectsAs({ active: true, mode: "introspection" });
    const client = makeClient({ expectedMode: "introspection" });
    const claims = await getHearthClaims(request("t"), client);
    expect(claims?.raw()).toMatchObject({ sub: "user7", iss: ISSUER, oid: "org1" });
  });

  /** What the route gets as `hearthClaims` from each adapter, in introspection mode. */
  const adapters: Record<string, () => Promise<Claims>> = {
    getHearthClaims: async () => {
      const client = makeClient({ expectedMode: "introspection" });
      return (await getHearthClaims(request("t"), client))!;
    },
    hearthMiddleware: async () => {
      const req = { headers: { authorization: "Bearer t" } } as MiddlewareRequest;
      await hearthMiddleware({ client: makeClient(), mode: "introspection" })(
        req,
        {} as MiddlewareResponse,
        () => {},
      );
      return req.hearthClaims!;
    },
    hearthFastifyHook: async () => {
      const req = { headers: { authorization: "Bearer t" } } as FastifyRequestLike;
      const hook = hearthFastifyHook({ client: makeClient(), mode: "introspection" });
      await new Promise<void>((done) => hook(req, {} as FastifyReplyLike, () => done()));
      return req.hearthClaims!;
    },
  };

  it.each(Object.keys(adapters))("%s: the route gets the live roles", async (name) => {
    verifiesAs({
      roles: ["admin"],
      groups: ["eng"],
      permissions: ["docs.write"],
      org_groups: ["/acme/eng"],
    });
    introspectsAs({ active: true, mode: "introspection", roles: ["viewer"], groups: [] });
    const claims = await adapters[name]();
    expect(claims.subject()).toBe("user1");
    expect([claims.hasRole("admin"), claims.hasRole("viewer")]).toEqual([false, true]);
    // A list that the answer lacks is empty, not the one of the token.
    expect([claims.hasPermission("docs.write"), claims.inGroup("eng")]).toEqual([false, false]);
    expect(claims.orgGroups()).toEqual([]);
  });

  it("decision: asks the server for the permission it is given", async () => {
    const claims = verifiesAs({});
    const authorize = vi.spyOn(HearthClient.prototype, "authorize").mockResolvedValue(false);
    const client = makeClient({ expectedMode: "decision" });
    const guards = { requiredPermission: "docs.write" };
    expect(await getHearthClaims(request("t"), client, guards)).toBeNull();
    authorize.mockResolvedValue(true);
    expect(await getHearthClaims(request("t"), client, guards)).toBe(claims);
    await expect(getHearthClaims(request("t"), client)).rejects.toThrow(ConfigurationError);
  });
});

describe("a DPoP-bound token", () => {
  it.each(["embedded", "introspection", "decision"] as const)(
    "%s: is refused, and the answer says why",
    async (mode) => {
      const issuer = await makeIssuer(ISSUER);
      vi.stubGlobal("fetch", vi.fn(issuer.fetchImpl()));
      introspectsAs({ active: true, mode: "introspection", permissions: ["docs.edit"] });
      vi.spyOn(HearthClient.prototype, "authorize").mockResolvedValue(true);
      const client = makeClient();
      const check = async (claims: Record<string, unknown>) => {
        const token = await issuer.sign({ permissions: ["docs.edit"], ...claims });
        return {
          answer: await authenticateRequest(`Bearer ${token}`, {
            client,
            mode,
            requiredPermission: "docs.edit",
          }),
          allowed: await requirePermission("docs.edit", { mode, client })(token),
        };
      };

      expect(await check({})).toMatchObject({ answer: { ok: true }, allowed: true });
      expect(await check({ cnf: { jkt: "thumbprint" } })).toMatchObject({
        answer: {
          ok: false,
          status: 401,
          body: { error_description: expect.stringContaining("does not check DPoP proofs") },
        },
        allowed: false,
      });
    },
  );
});
