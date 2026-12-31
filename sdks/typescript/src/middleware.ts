import {
  AuthorizationModeMismatchError,
  ConfigurationError,
  DiscoveryError,
  JWKSFetchError,
  TokenVerificationError,
} from "./errors.js";
import { Claims, refuseSenderBound } from "./claims.js";
import type { HearthClient } from "./hearth-client.js";
import type { IntrospectionResult } from "./introspection-client.js";
import type { AccessTokenAuthorizationMode, AuthorizePermissionOptions } from "./types.js";

/** Options for {@link requirePermission}. */
export interface RequirePermissionOptions extends AuthorizePermissionOptions {
  /**
   * Which permission delivery mode the resource server expects.
   *
   * MUST be set explicitly — the middleware MUST NOT auto-detect the mode from
   * JWT claim presence. Absence of a `permissions` claim in the token does not
   * change behavior (per HEA-923 design constraint).
   */
  mode: AccessTokenAuthorizationMode;
  /** HearthClient instance used for network calls in decision/introspection modes. */
  client: HearthClient;
}

/**
 * A synchronous-or-async gate that returns `true` iff the token holder has
 * the given permission under the configured mode.
 */
export type PermissionChecker = (token: string) => Promise<boolean>;

/**
 * Returns a mode-aware permission checker for the given `permission`.
 *
 * Every mode returns `false` for a token whose `aud` does not contain the client's
 * `audience`, for a `required_action` token and for a sender-bound (DPoP) token. Then, by mode:
 * - **embedded** — verifies the JWT with `client.verifyToken()` (EdDSA signature
 *   against the realm's cached JWKS, plus `exp`, `nbf`, `iss` and `aud`), then
 *   checks the `permissions` claim. No per-request network traffic
 *   once the JWKS is warm. DOES NOT fall back to network when the claim is absent
 *   (design constraint: absence of claims ≠ switch mode).
 * - **decision** — calls `client.authorize(token, permission, opts)` which
 *   POSTs to `POST /oauth/authorize`. Fail-closed on network/server errors.
 * - **introspection** — calls `client.introspectionClient().introspect(token)`,
 *   validates the echoed `mode` field, then checks the returned `permissions`
 *   array. Throws {@link AuthorizationModeMismatchError} if the server echoes no
 *   mode, or one that differs from `opts.mode`.
 *
 * @param permission - The permission string to check (e.g. `"docs.write"`).
 * @param opts - Mode, client reference, and optional scoping parameters.
 * @throws {@link ConfigurationError} at setup, when the client cannot serve the
 *   mode: see {@link assertMiddlewareOptions}.
 */
export function requirePermission(
  permission: string,
  opts: RequirePermissionOptions,
): PermissionChecker {
  const { mode, client, organizationId, resource } = opts;
  assertMiddlewareOptions({ client, mode, requiredPermission: permission });

  return async (token: string): Promise<boolean> => {
    // Embedded mode reads permissions from the claims, so it must verify them.
    // In the other modes the server judges the token, but its answer does not
    // say which API the token was issued for: check that part here.
    let claims: Claims;
    try {
      claims = mode === "embedded" ? await client.verifyToken(token) : Claims.decode(token);
      refuseSenderBound(claims);
    } catch {
      return false;
    }
    if (!claims.audiences().includes(client.audience)) return false;
    if (claims.tokenType() === "required_action") return false;

    switch (mode) {
      case "embedded":
        return claims.hasPermission(permission);

      case "decision":
        return client.authorize(token, permission, { organizationId, resource });

      case "introspection": {
        const ic = await client.introspectionClient();
        const result = await ic.introspect(token);
        if (result.active !== true) return false;
        if (result.mode !== "introspection") {
          throw new AuthorizationModeMismatchError("introspection", String(result.mode));
        }
        return includes(result.permissions, permission);
      }

      default:
        return false;
    }
  };
}

/**
 * The claims with the roles, permissions and groups of the live answer. A list
 * that the answer lacks is empty: the one in the token can be out of date.
 * Hearth's answer has no `org_groups`.
 */
function withLiveRbac(claims: Claims, live: IntrospectionResult): Claims {
  const list = (value: unknown): string[] => (Array.isArray(value) ? value : []);
  return new Claims({
    ...claims.raw(),
    roles: list(live.roles),
    permissions: list(live.permissions),
    groups: list(live.groups),
    org_groups: list(live.org_groups),
  });
}

/** Whether `list` is an array that holds `value`. */
function includes(list: unknown, value: string): boolean {
  return Array.isArray(list) && list.includes(value);
}

// ── Request middleware (Express, Fastify, Next.js) ─────────────────────────

/** Options for {@link hearthMiddleware}, {@link hearthFastifyHook} and the Next.js helpers. */
export interface HearthMiddlewareOptions extends AuthorizePermissionOptions {
  /** Client used to verify tokens and, in non-embedded modes, to call the server. */
  client: HearthClient;
  /**
   * How the permission check is made. Defaults to the client's `expectedMode`,
   * then to `"embedded"`.
   *
   * - `"embedded"` — read `permissions` from the verified JWT. No network call.
   * - `"introspection"` — introspect the token on every request. An inactive
   *   token answers 401; a missing live role or permission, a missing or
   *   different echoed mode, or a failed introspection call answers 403. The
   *   claims that the route gets hold the live roles, permissions and groups.
   * - `"decision"` — ask `POST /oauth/authorize` for `requiredPermission` on
   *   every request. Any failure counts as a denial (403). Needs
   *   `requiredPermission`, and refuses `requiredRole`: the endpoint decides
   *   permissions only.
   *
   * A token without a `permissions` claim never changes the mode (HEA-923).
   */
  mode?: AccessTokenAuthorizationMode;
  /**
   * When `true` (default), a request without a bearer token answers 401. When
   * `false`, it passes without claims; a token that is sent must still be valid.
   * `false` cannot be combined with a scope, role or permission guard.
   */
  required?: boolean;
  /** Answer 403 unless the token's `scope` contains this value. */
  requiredScope?: string;
  /**
   * Answer 403 unless the token holder has this role: from the JWT in embedded
   * mode, from the live answer in introspection mode.
   */
  requiredRole?: string;
  /** Answer 403 unless the token holder has this permission (checked per `mode`). */
  requiredPermission?: string;
}

/** JSON error body sent with a 401, 403 or 503. */
export interface HearthAuthErrorBody {
  error: "unauthorized" | "forbidden" | "temporarily_unavailable";
  error_description: string;
}

/**
 * Outcome of {@link authenticateRequest}.
 *
 * `ok: true` means the request may proceed; `claims` is `null` when no token
 * was sent and `required` is `false`. In introspection mode its roles,
 * permissions and groups are the live ones. `ok: false` carries the response to send.
 */
export type HearthAuthResult =
  | { ok: true; claims: Claims | null }
  | {
      ok: false;
      status: 401 | 403 | 503;
      body: HearthAuthErrorBody;
      headers: Record<string, string>;
      /** With status 503: why the issuer's keys could not be fetched. */
      cause?: DiscoveryError | JWKSFetchError;
    };

const WWW_AUTHENTICATE = 'Bearer realm="hearth"';

function unauthorized(description: string): HearthAuthResult {
  return {
    ok: false,
    status: 401,
    body: { error: "unauthorized", error_description: description },
    headers: { "WWW-Authenticate": WWW_AUTHENTICATE },
  };
}

const FORBIDDEN: HearthAuthResult = {
  ok: false,
  status: 403,
  body: { error: "forbidden", error_description: "Insufficient scope, role, or permission" },
  headers: {},
};

/** The token from an `Authorization: Bearer <token>` header, or `null`. */
function bearerToken(header: string | null | undefined): string | null {
  const match = /^Bearer[ ]+(\S+)\s*$/i.exec(header ?? "");
  return match ? match[1] : null;
}

/** The mode in force for `opts`, after defaults. */
function resolveMode(opts: HearthMiddlewareOptions): AccessTokenAuthorizationMode {
  return opts.mode ?? opts.client.expectedMode ?? "embedded";
}

/**
 * Check at setup time that the client can serve the configured mode, so a
 * misconfiguration fails at startup rather than on the first request. The
 * middleware factories call it; call it yourself when building on
 * {@link authenticateRequest}.
 *
 * @throws {@link ConfigurationError}
 */
export function assertMiddlewareOptions(opts: HearthMiddlewareOptions): void {
  const mode = resolveMode(opts);
  const { client } = opts;
  for (const guard of ["requiredScope", "requiredRole", "requiredPermission"] as const) {
    if (guard in opts && !opts[guard]) throw new ConfigurationError(`${guard} is empty`);
    if (opts[guard] && opts.required === false) {
      throw new ConfigurationError(
        `required: false lets a request without a token pass, so it cannot go with ${guard}`,
      );
    }
  }
  if (mode === "introspection" && (!client.clientId || !client.clientSecret)) {
    throw new ConfigurationError(
      "introspection mode needs a client with clientId and clientSecret",
    );
  }
  if (mode === "decision") {
    if (!client.realm) {
      throw new ConfigurationError(
        "decision mode needs a client with a realm (a realmId or a /realms/{name} issuerUrl)",
      );
    }
    // Without a permission there is nothing to ask the server, so the live
    // check that decision mode stands for would silently not happen.
    if (!opts.requiredPermission) {
      throw new ConfigurationError("decision mode needs requiredPermission");
    }
    if (opts.requiredRole) {
      throw new ConfigurationError(
        "decision mode cannot check requiredRole; use introspection mode, or a permission",
      );
    }
  }
}

/**
 * Authenticate and authorize one request from its `Authorization` header.
 *
 * Framework-neutral core of {@link hearthMiddleware}, {@link hearthFastifyHook}
 * and the Next.js helpers; use it to adapt Hearth to another framework.
 *
 * Steps: extract the bearer token, verify it (EdDSA signature, `exp`, `nbf`,
 * `iss`, `aud`), refuse `required_action` tokens, check `requiredScope` against
 * the JWT, then check `requiredRole` and `requiredPermission` per `mode`. When
 * the issuer's keys cannot be fetched, the answer is 503: the token may be good.
 */
export async function authenticateRequest(
  authorization: string | null | undefined,
  opts: HearthMiddlewareOptions,
): Promise<HearthAuthResult> {
  const required = opts.required !== false;
  const token = bearerToken(authorization);
  if (!token) {
    return required ? unauthorized("Bearer token required") : { ok: true, claims: null };
  }

  let claims: Claims;
  try {
    claims = await opts.client.verifyToken(token);
  } catch (err) {
    if (err instanceof JWKSFetchError || err instanceof DiscoveryError) {
      return {
        ok: false,
        status: 503,
        body: {
          error: "temporarily_unavailable",
          error_description: "The token cannot be checked at the moment",
        },
        headers: {},
        cause: err,
      };
    }
    return unauthorized(
      err instanceof TokenVerificationError ? err.message : "Token verification failed",
    );
  }

  // A required_action token is only good for completing the pending actions,
  // never for general API access (spec §6 rule 6) — even on optional routes.
  if (claims.tokenType() === "required_action") {
    return unauthorized("Token requires completion of required actions");
  }

  if (opts.requiredScope && !claims.hasScope(opts.requiredScope)) return FORBIDDEN;

  switch (resolveMode(opts)) {
    case "embedded":
      if (opts.requiredRole && !claims.hasRole(opts.requiredRole)) return FORBIDDEN;
      if (opts.requiredPermission && !claims.hasPermission(opts.requiredPermission)) {
        return FORBIDDEN;
      }
      return { ok: true, claims };

    case "decision": {
      if (!opts.requiredPermission || opts.requiredRole) return FORBIDDEN;
      const allowed = await opts.client.authorize(token, opts.requiredPermission, {
        organizationId: opts.organizationId,
        resource: opts.resource,
      });
      return allowed ? { ok: true, claims } : FORBIDDEN;
    }

    case "introspection": {
      let result;
      try {
        const ic = await opts.client.introspectionClient();
        result = await ic.introspect(token, "access_token");
      } catch {
        return FORBIDDEN; // fail closed
      }
      if (result.active !== true) return unauthorized("Token is no longer active");
      if (result.mode !== "introspection") return FORBIDDEN;
      if (opts.requiredRole && !includes(result.roles, opts.requiredRole)) return FORBIDDEN;
      if (opts.requiredPermission && !includes(result.permissions, opts.requiredPermission)) {
        return FORBIDDEN;
      }
      return { ok: true, claims: withLiveRbac(claims, result) };
    }

    default:
      return FORBIDDEN;
  }
}

// ── Express ────────────────────────────────────────────────────────────────

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** Verified claims, set by `hearthMiddleware()`. */
      hearthClaims?: Claims;
    }
  }
}

/** The request fields {@link hearthMiddleware} reads and writes (Express-compatible). */
export interface MiddlewareRequest {
  headers: Record<string, string | string[] | undefined>;
  hearthClaims?: Claims;
}

/** The response methods {@link hearthMiddleware} calls (Express-compatible). */
export interface MiddlewareResponse {
  status(code: number): unknown;
  setHeader(name: string, value: string): unknown;
  json(body: unknown): unknown;
}

function headerValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

/**
 * Express (or Connect-style) middleware.
 *
 * On success it sets `req.hearthClaims` and calls `next()`. Otherwise it
 * answers 401 (with `WWW-Authenticate: Bearer realm="hearth"`), 403 or 503 with
 * a JSON body and does not call `next`. An unexpected error goes to `next(err)`.
 *
 * @throws {@link ConfigurationError} when the client cannot serve the mode.
 */
export function hearthMiddleware(opts: HearthMiddlewareOptions) {
  assertMiddlewareOptions(opts);
  return async (
    req: MiddlewareRequest,
    res: MiddlewareResponse,
    next: (err?: unknown) => void,
  ): Promise<void> => {
    let result: HearthAuthResult;
    try {
      result = await authenticateRequest(headerValue(req.headers["authorization"]), opts);
    } catch (err) {
      next(err);
      return;
    }
    if (!result.ok) {
      for (const [name, value] of Object.entries(result.headers)) res.setHeader(name, value);
      res.status(result.status);
      res.json(result.body);
      return;
    }
    if (result.claims) req.hearthClaims = result.claims;
    next();
  };
}

// ── Fastify ────────────────────────────────────────────────────────────────

// Without Fastify there is no module to extend, and with it `ts-expect-error`
// would fail. A JSDoc comment, because tsc copies only that into the .d.ts file.
/* eslint-disable @typescript-eslint/ban-ts-comment */
/** @ts-ignore */
declare module "fastify" {
  interface FastifyRequest {
    /** Verified claims, set by `hearthFastifyHook()`. */
    hearthClaims?: Claims;
  }
}
/* eslint-enable @typescript-eslint/ban-ts-comment */

/** The request fields {@link hearthFastifyHook} reads and writes. */
export interface FastifyRequestLike {
  headers: Record<string, string | string[] | undefined>;
  hearthClaims?: Claims;
}

/** The reply methods {@link hearthFastifyHook} calls. */
export interface FastifyReplyLike {
  code(statusCode: number): FastifyReplyLike;
  header(name: string, value: string): FastifyReplyLike;
  send(body: unknown): unknown;
}

/**
 * Fastify `onRequest` / `preHandler` hook.
 *
 * On success it sets `request.hearthClaims` and calls `done()`. Otherwise it
 * sends 401, 403 or 503 with a JSON body and never calls `done`, so the route
 * handler cannot run. An async hook would not be safe: Fastify goes on when its
 * promise settles, and before 5.12.10 also when the client hangs up early.
 *
 * @throws {@link ConfigurationError} when the client cannot serve the mode.
 */
export function hearthFastifyHook(opts: HearthMiddlewareOptions) {
  assertMiddlewareOptions(opts);
  const mayProceed = async (
    request: FastifyRequestLike,
    reply: FastifyReplyLike,
  ): Promise<boolean> => {
    const result = await authenticateRequest(headerValue(request.headers["authorization"]), opts);
    if (!result.ok) {
      for (const [name, value] of Object.entries(result.headers)) reply.header(name, value);
      reply.code(result.status).send(result.body);
      return false;
    }
    if (result.claims) request.hearthClaims = result.claims;
    return true;
  };
  return (
    request: FastifyRequestLike,
    reply: FastifyReplyLike,
    done: (err?: Error) => void,
  ): void => {
    // Without `done` the caller could not learn of a refusal, and would go on.
    if (typeof done !== "function") {
      throw new TypeError(
        "hearthFastifyHook: pass the hook to addHook, or call it with Fastify's done callback",
      );
    }
    mayProceed(request, reply).then(
      (proceed) => {
        if (proceed) done();
      },
      // Fastify reads any falsy value as "go on".
      (err?: Error) => done(err || new Error("the token check failed")),
    );
  };
}
