import type { Claims } from "./claims.js";
import { HearthApiClient } from "./client.js";
import { HearthClient } from "./hearth-client.js";
import type { MePermissionsResponse } from "./types.js";

/** Options for creating a {@link HearthFacade} via {@link createHearth}. */
export interface HearthOptions {
  /** Base URL of the Hearth server, e.g. `https://hearth.example.com`. */
  baseUrl: string;
  /** Realm ID to scope all requests to. */
  realmId: string;
  /**
   * The realm's issuer URL, e.g. `https://hearth.example.com/realms/acme`.
   * Tokens are verified against the JWKS this issuer publishes, and their
   * `iss` must equal it.
   */
  issuerUrl: string;
  /**
   * Expected `aud` of the token: the name of the API that checks it
   * (RFC 9068 §4). Default `"hearth"`, the audience Hearth mints when a
   * client names no resource. The check is always on.
   */
  audience?: string;
  /**
   * Called on every `hasPermission` / `hasRole` / `inGroup` / `inOrg`
   * check. Return `null`/`undefined` when the caller is unauthenticated.
   */
  getToken: () => string | null | undefined | Promise<string | null | undefined>;
  /**
   * Calls `listener` each time the token changes, and returns a function that
   * stops it. With it, the React hooks check again by themselves after a login,
   * a refresh or a logout. Pass `auth.onTokenChange` of `createHearthAuth`.
   */
  onTokenChange?: (listener: () => void) => () => void;
}

/**
 * Minimum HTTP surface exposed by the facade.
 *
 * For the full API (auth code flow, admin, JWKS, etc.) construct a
 * {@link HearthClient} directly.
 */
export interface HearthHttpClient {
  /**
   * Calls `GET /v1/me/permissions` and returns the freshly-resolved
   * RBAC claim set for the current bearer token.
   */
  permissions(): Promise<MePermissionsResponse>;
}

/**
 * RBAC claim-oriented facade over the Hearth SDK.
 *
 * Every predicate verifies the token returned by `getToken()` before it
 * reads a claim: the EdDSA signature against the realm JWKS (fetched once,
 * then cached), plus `exp`, `nbf`, `iat`, `iss` and `aud`. A token that is
 * absent or does not verify holds nothing, and the predicate resolves to
 * `false`.
 */
export interface HearthFacade {
  /**
   * Resolves `true` iff the token verifies and its `permissions` claim
   * contains `permission`.
   */
  hasPermission(permission: string): Promise<boolean>;
  /**
   * Resolves `true` iff the token verifies and its `roles` claim contains `role`.
   */
  hasRole(role: string): Promise<boolean>;
  /**
   * Resolves `true` iff the token verifies and its `groups` claim contains `group`.
   */
  inGroup(group: string): Promise<boolean>;
  /**
   * Resolves `true` iff the token verifies and its `oid` claim equals `org`.
   */
  inOrg(org: string): Promise<boolean>;
  /** Narrow HTTP surface for live RBAC resolution. */
  client: HearthHttpClient;
  /** The `onTokenChange` option of {@link createHearth}; the React hooks listen to it. */
  onTokenChange?: (listener: () => void) => () => void;
}

function arrayContains(claim: unknown, value: string): boolean {
  return Array.isArray(claim) && claim.includes(value);
}

/**
 * Create a {@link HearthFacade} over the RBAC claims of the token returned
 * by `opts.getToken()`. Each check verifies that token first.
 */
export function createHearth(opts: HearthOptions): HearthFacade {
  const http = new HearthApiClient({
    baseUrl: opts.baseUrl,
    realmId: opts.realmId,
  });
  // Discovery and the JWKS are fetched on the first check and cached.
  const verifier = new HearthClient({ issuerUrl: opts.issuerUrl, audience: opts.audience });

  /**
   * The verified claims of the current token, or `null` when there is no
   * token or it does not verify.
   */
  async function verifiedClaims(): Promise<Claims | null> {
    const token = await opts.getToken();
    if (!token || typeof token !== "string") return null;
    try {
      return await verifier.verifyToken(token);
    } catch {
      return null;
    }
  }

  return {
    async hasPermission(permission: string): Promise<boolean> {
      const c = await verifiedClaims();
      return c !== null && arrayContains(c.get("permissions"), permission);
    },
    async hasRole(role: string): Promise<boolean> {
      const c = await verifiedClaims();
      return c !== null && arrayContains(c.get("roles"), role);
    },
    async inGroup(group: string): Promise<boolean> {
      const c = await verifiedClaims();
      return c !== null && arrayContains(c.get("groups"), group);
    },
    async inOrg(org: string): Promise<boolean> {
      const c = await verifiedClaims();
      const oid = c?.get("oid");
      return typeof oid === "string" && oid === org;
    },
    client: {
      async permissions(): Promise<MePermissionsResponse> {
        const token = await opts.getToken();
        if (!token) {
          throw new Error("getToken() returned no token; cannot call permissions()");
        }
        return http.permissions(token);
      },
    },
    onTokenChange: opts.onTokenChange,
  };
}
