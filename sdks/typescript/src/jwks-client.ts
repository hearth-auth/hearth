import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, errors as joseErrors } from "jose";
import type { GetKeyFunction, JWSHeaderParameters, FlattenedJWSInput } from "jose";
import type { JsonWebKey } from "./types.js";
import { Claims, refuseSenderBound } from "./claims.js";
import {
  ConfigurationError,
  failureReason,
  JWKSFetchError,
  TokenExpiredError,
  TokenInvalidError,
  TokenIssuerError,
  TokenAudienceError,
  TokenNotYetValidError,
  TokenVerificationError,
} from "./errors.js";
import { readJsonCapped, ResponseTooLargeError } from "./read-capped.js";
import { requireSecureUrl } from "./secure-url.js";

/** Options for {@link JwksClient.verify}. */
export interface VerifyOptions {
  /** Expected `iss` claim. When provided, verification fails if the token's issuer differs. */
  issuer?: string;
  /**
   * Expected `aud` claim(s) for this call. Overrides the client's configured
   * `audience`; the check itself always runs.
   */
  audience?: string | string[];
  /** Clock skew tolerance in seconds, applied to `exp`, `nbf` and `iat`. Default: 5. */
  clockSkewSeconds?: number;
}

/** Configuration for {@link JwksClient}. */
export interface JwksClientConfig {
  /** URL of the JWKS endpoint (e.g. from OIDC discovery `jwks_uri`). */
  jwksUri: string;
  /**
   * Expected `iss` claim, pinned for every {@link JwksClient.verify} call that
   * does not override it.
   *
   * Required in practice: `verify` throws {@link ConfigurationError} when
   * neither this nor `options.issuer` is set, because a signature-only check
   * would accept a token any realm sharing this JWKS had issued.
   */
  issuer?: string;
  /**
   * Expected `aud` claim(s): the name of the API that verifies the token
   * (RFC 9068 §4). Pinned for every {@link JwksClient.verify} call that does not
   * override it. Default: {@link DEFAULT_AUDIENCE} (`"hearth"`), the audience
   * Hearth mints when a client names no resource. An API registered as a
   * protected resource sets its resource URI. The check is always on.
   */
  audience?: string | string[];
  /**
   * Override cache TTL in milliseconds.
   * Default: 5 minutes. `Cache-Control` is not read.
   */
  ttl?: number;
  /** Timeout for outbound HTTP calls in milliseconds. Default: 10 000. */
  httpTimeout?: number;
}

/**
 * The audience Hearth puts in an access token when the client names no
 * resource. Every verifier checks `aud` against it unless configured otherwise.
 */
export const DEFAULT_AUDIENCE = "hearth";

/**
 * Least time in milliseconds between two re-fetches for a `kid` that is not
 * cached. Anyone can send tokens that name unknown keys.
 */
const UNKNOWN_KID_PAUSE_MS = 10_000;

type JwkKeyResolver = GetKeyFunction<JWSHeaderParameters, FlattenedJWSInput>;

/**
 * JWKS-backed JWT verifier with key caching, automatic key rotation,
 * and full EdDSA / Ed25519 signature verification (spec §2).
 *
 * Uses `fetchKeys()` (global `fetch`) to retrieve JWKS, then builds a local
 * key set via `createLocalJWKSet`. This makes the JWKS fetch mockable in tests.
 * Keys are cached for `ttl` milliseconds; on a key miss the JWKS is re-fetched once,
 * at most once per 10 s for all unknown keys together. Concurrent callers share a fetch.
 */
export class JwksClient {
  private readonly jwksUri: string;
  readonly issuer: string | undefined;
  readonly audience: string | string[];
  readonly ttl: number | undefined;
  readonly httpTimeout: number;
  /** Cached local key set and when it was fetched. */
  private _cache: { keySet: JwkKeyResolver; fetchedAt: number } | null = null;
  private _inFlight: Promise<JwkKeyResolver> | null = null;
  /** When the last re-fetch for an unknown `kid` succeeded. */
  private _missFetchedAt = -Infinity;

  constructor(config: JwksClientConfig) {
    requireSecureUrl(config.jwksUri, "jwksUri");
    this.jwksUri = config.jwksUri;
    this.issuer = config.issuer;
    this.audience = config.audience ?? DEFAULT_AUDIENCE;
    this.ttl = config.ttl;
    this.httpTimeout = config.httpTimeout ?? 10_000;
  }

  private async getKeySet(forceRefresh = false): Promise<JwkKeyResolver> {
    const maxAge = this.ttl ?? 5 * 60 * 1000;
    if (!forceRefresh && this._cache && Date.now() - this._cache.fetchedAt < maxAge) {
      return this._cache.keySet;
    }
    this._inFlight ??= this.fetchKeySet().finally(() => {
      this._inFlight = null;
    });
    return this._inFlight;
  }

  /** The key set to try after `tried` did not hold the token's `kid`. */
  private async keySetForUnknownKid(tried: JwkKeyResolver): Promise<JwkKeyResolver> {
    // Another request has fetched since, or did so moments ago.
    if (this._cache && this._cache.keySet !== tried) return this._cache.keySet;
    if (Date.now() - this._missFetchedAt < UNKNOWN_KID_PAUSE_MS) return tried;
    const keySet = await this.getKeySet(true);
    this._missFetchedAt = Date.now();
    return keySet;
  }

  private async fetchKeySet(): Promise<JwkKeyResolver> {
    const now = Date.now();
    const keys = await this.fetchKeys();
    let keySet: ReturnType<typeof createLocalJWKSet>;
    try {
      keySet = createLocalJWKSet({
        keys: keys as Parameters<typeof createLocalJWKSet>[0]["keys"],
      });
    } catch (err) {
      throw new JWKSFetchError("JWKS response is not a valid key set", err);
    }
    this._cache = { keySet: keySet as JwkKeyResolver, fetchedAt: now };
    return keySet as JwkKeyResolver;
  }

  /**
   * Verify a JWT using Ed25519/EdDSA JWKS-based local signature verification (spec §2).
   *
   * Executes every validation step of the sdk-support-contract spec:
   * 1. Signature against cached JWKS — EdDSA only; RS256 and ES256 are refused.
   * 2. `exp` — rejects expired tokens.
   * 3. `iss` — always, against `options.issuer` or the client's configured
   *    `issuer`. Throws {@link ConfigurationError} when neither is set.
   * 4. `aud` — always, against `options.audience` or the client's configured
   *    `audience` (default `"hearth"`).
   * 5. `iat` — not in the future, within clock skew tolerance.
   * 6. `nbf` — when present, within clock skew tolerance.
   *
   * `jose` performs every check above except the `iat` one; this method
   * maps its errors.
   *
   * @throws {@link TokenExpiredError} when the token is expired.
   * @throws {@link TokenNotYetValidError} when `nbf` or `iat` is in the future.
   * @throws {@link TokenInvalidError} when the signature or structure is invalid.
   * @throws {@link TokenIssuerError} when the issuer does not match.
   * @throws {@link TokenAudienceError} when the audience does not match.
   * @throws {@link JWKSFetchError} when the JWKS endpoint cannot be reached, answers
   *   with an error status, or returns an invalid document (never for an unknown `kid`).
   * @throws {@link ConfigurationError} when no expected issuer is configured.
   */
  async verify(token: string, options?: VerifyOptions): Promise<Claims> {
    const clockTolerance = options?.clockSkewSeconds ?? 5;

    // Pin the issuer: fall back to the one this client was constructed with,
    // and refuse outright when neither is available. Verifying a signature
    // without checking `iss` accepts any token from any realm that shares this
    // JWKS, which is not a meaningful authorization decision.
    const issuer = options?.issuer ?? this.issuer;
    if (issuer === undefined || issuer === "") {
      throw new ConfigurationError(
        "JwksClient.verify requires an expected issuer — set `issuer` on the " +
          "JwksClient config or pass `options.issuer`. Verifying without pinning " +
          "`iss` would accept a token minted by any issuer sharing this JWKS.",
      );
    }
    const audience = options?.audience ?? this.audience;
    if (audience === "" || (Array.isArray(audience) && audience.length === 0)) {
      throw new ConfigurationError(
        "JwksClient.verify requires an expected audience — leave `audience` unset " +
          'for the default "hearth", or set the API\'s resource URI.',
      );
    }

    let keySet = await this.getKeySet();

    const doVerify = async (ks: JwkKeyResolver) => {
      const { payload, protectedHeader } = await jwtVerify(token, ks, {
        issuer,
        audience,
        // EdDSA only (§25.10). Hearth signs every access token with Ed25519;
        // the RS256 key a realm JWKS may carry signs ID tokens only, and an ID
        // token must never pass as an access token (task 26.55).
        algorithms: ["EdDSA"],
        // RFC 9068 §4: a refresh or ID token is signed with a key of the same realm.
        typ: "at+jwt",
        // Hearth always sets `exp`; a token without one would never expire.
        requiredClaims: ["exp"],
        clockTolerance,
      });
      // Without a kid, jose uses the only key of a JWKS that holds one.
      if (!protectedHeader.kid) {
        throw new TokenInvalidError("The header names no signing key (kid)");
      }
      // jose checks that `iat` is a number but not that it lies in the past.
      // A token issued "later than now" (beyond the skew) is not yet valid.
      if (
        typeof payload.iat === "number" &&
        payload.iat > Math.floor(Date.now() / 1000) + clockTolerance
      ) {
        throw new TokenNotYetValidError(new Date(payload.iat * 1000));
      }
      const claims = new Claims(payload as Record<string, unknown>);
      refuseSenderBound(claims);
      return claims;
    };

    try {
      return await doVerify(keySet);
    } catch (firstErr) {
      if (firstErr instanceof joseErrors.JWKSNoMatchingKey) {
        // Key miss — re-fetch once to handle key rotation, then retry.
        keySet = await this.keySetForUnknownKid(keySet);
        try {
          return await doVerify(keySet);
        } catch (retryErr) {
          return this.mapJoseError(token, retryErr, issuer, audience);
        }
      }
      return this.mapJoseError(token, firstErr, issuer, audience);
    }
  }

  /**
   * Map a `jose` error onto the SDK error taxonomy (openspec/specs/sdk-support-contract/spec.md).
   * `issuer` and `audience` are the values the check actually used.
   */
  private mapJoseError(
    token: string,
    err: unknown,
    issuer: string,
    audience: string | string[],
  ): never {
    if (err instanceof TokenVerificationError) throw err;
    if (err instanceof joseErrors.JWTExpired) {
      const exp = err.payload?.exp;
      throw new TokenExpiredError(exp ? new Date(exp * 1000) : new Date(0));
    }
    if (err instanceof joseErrors.JWTClaimValidationFailed) {
      const claim = err.claim;
      if (claim === "nbf" && err.reason === "check_failed") {
        const nbf = err.payload?.nbf;
        throw new TokenNotYetValidError(new Date((nbf ?? 0) * 1000));
      }
      if (claim === "iss") {
        const actual = ((err.payload as Record<string, unknown>)?.["iss"] as string) ?? "";
        throw new TokenIssuerError(issuer, actual);
      }
      if (claim === "aud") {
        const raw = (err.payload as Record<string, unknown>)?.["aud"];
        const actual = Array.isArray(raw) ? (raw as string[]) : [String(raw ?? "")];
        const expected = Array.isArray(audience) ? (audience[0] ?? "") : audience;
        throw new TokenAudienceError(expected, actual);
      }
      if (claim === "typ") {
        const typ = JSON.stringify(decodeProtectedHeader(token).typ);
        throw new TokenInvalidError(
          `not an access token: the header typ is ${typ}, not "at+jwt" ` +
            "(Hearth before v5.0.0 does not send it)",
        );
      }
      throw new TokenInvalidError(`JWT claim validation failed (${claim}): ${err.message}`);
    }
    if (
      err instanceof joseErrors.JWTInvalid ||
      err instanceof joseErrors.JWSInvalid ||
      err instanceof joseErrors.JWSSignatureVerificationFailed ||
      err instanceof joseErrors.JWKSNoMatchingKey
    ) {
      throw new TokenInvalidError(
        err instanceof Error ? err.message : "JWT signature verification failed",
        err,
      );
    }
    if (err instanceof Error) {
      throw new TokenInvalidError(err.message, err);
    }
    throw new TokenInvalidError("Unknown token verification error");
  }

  /**
   * Fetch the current JWKS keys from the endpoint.
   *
   * @throws {@link JWKSFetchError} when the endpoint is unreachable or times
   * out, answers with an error status, or returns a body that is not a JWKS
   * document. A network or parse failure is kept as the error's `cause`.
   */
  async fetchKeys(): Promise<JsonWebKey[]> {
    let resp: Response;
    try {
      resp = await fetch(this.jwksUri, {
        redirect: "error",
        signal: AbortSignal.timeout(this.httpTimeout),
      });
    } catch (err) {
      throw new JWKSFetchError(
        `JWKS endpoint unreachable: ${this.jwksUri}: ${failureReason(err)}`,
        err,
      );
    }
    if (!resp.ok) {
      throw new JWKSFetchError(`JWKS fetch failed with HTTP ${resp.status}`);
    }
    let doc: unknown;
    try {
      doc = await readJsonCapped(resp);
    } catch (err) {
      if (err instanceof ResponseTooLargeError) {
        throw new JWKSFetchError(`JWKS response too large: ${err.message}`, err);
      }
      throw new JWKSFetchError("JWKS response is not valid JSON", err);
    }
    const keys = (doc as { keys?: unknown } | null)?.keys;
    if (!Array.isArray(keys)) {
      throw new JWKSFetchError('JWKS response is missing the "keys" array');
    }
    return keys as JsonWebKey[];
  }
}
