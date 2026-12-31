import {
  AuthorizationModeMismatchError,
  ConfigurationError,
  DiscoveryError,
  failureReason,
  OAuthFlowError,
  requiredActionError,
  type RequiredActionError,
  TokenExpiredError,
} from "./errors.js";
import { DEFAULT_AUDIENCE, JwksClient } from "./jwks-client.js";
import {
  brokenLists,
  hasAccessToken,
  readJsonCapped,
  readTextCapped,
  ResponseTooLargeError,
} from "./read-capped.js";
import { IntrospectionClient, type IntrospectionResult } from "./introspection-client.js";
import type {
  AccessTokenAuthorizationMode,
  AuthorizePermissionOptions,
  DeviceAuthorizationResponse,
  ExchangeCodeOptions,
  LoginBeginResult,
  MePermissionsResponse,
  TokenResponse,
  UserInfoResponse,
} from "./types.js";
import { Claims } from "./claims.js";
import {
  buildAuthorizationUrl,
  generateCodeChallenge,
  generateCodeVerifier,
  type LoginOptions,
} from "./pkce.js";
import { isLoopbackHost, requireSecureUrl } from "./secure-url.js";

/** Configuration for {@link HearthClient}. */
export interface HearthClientConfig {
  /**
   * Root URL of the Hearth instance, e.g. `https://auth.example.com`.
   * Required. Must be a valid HTTPS URL.
   */
  issuerUrl: string;
  /**
   * OAuth 2.0 client ID.
   * Required for flows that need a client identity (e.g. introspection).
   */
  clientId?: string;
  /**
   * Expected `aud` of the access tokens {@link HearthClient.verifyToken}
   * accepts: the name of this API (RFC 9068 §4), not the client ID.
   * Default: `"hearth"`, the audience Hearth mints when a client names no
   * resource. An API registered as a protected resource sets its resource URI.
   * The check is always on.
   */
  audience?: string;
  /**
   * OAuth 2.0 client secret.
   * Required for confidential client flows (e.g. introspection).
   * For servers only: everybody can read what is in a web page.
   */
  clientSecret?: string;
  /**
   * Override JWKS cache TTL in milliseconds.
   * Default: 5 minutes. `Cache-Control` is not read.
   */
  jwksTtl?: number;
  /**
   * Override the introspection endpoint URL discovered via OIDC discovery.
   * When absent, the URL is taken from `introspection_endpoint` in the
   * OIDC discovery document.
   */
  introspectionEndpoint?: string;
  /**
   * Timeout for all outbound HTTP calls in milliseconds.
   * Default: 10 000 (10 seconds).
   */
  httpTimeout?: number;
  /**
   * The realm's name, when `issuerUrl` is the host root rather than the realm
   * issuer. Every realm call then goes under `{root}/realms/{realmId}`. Must be
   * a name, not a UUID; required for `authorize()`, `mePermissions()`,
   * `requestMagicLink()` and the `requirePermission()` middleware in `decision`
   * mode unless `issuerUrl` already carries the realm.
   */
  realmId?: string;
  /**
   * Expected access-token authorization mode for this resource server.
   *
   * When set, `introspect()` validates the `mode` field echoed in the
   * introspection response and throws {@link AuthorizationModeMismatchError}
   * if they differ.
   */
  expectedMode?: AccessTokenAuthorizationMode;
}

/** The OIDC discovery document fields the SDK reads. */
export interface OidcConfiguration {
  issuer: string;
  jwks_uri: string;
  introspection_endpoint?: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  device_authorization_endpoint?: string;
  userinfo_endpoint?: string;
  [key: string]: unknown;
}

/** Discovery fields that hold an endpoint URL. */
type EndpointField =
  | "authorization_endpoint"
  | "token_endpoint"
  | "device_authorization_endpoint"
  | "userinfo_endpoint";

// localhost and 127.0.0.1 reach the same loopback server; treat either form as
// the same origin on the same port so a doc served from one still validates.
function sameLoopback(a: URL, b: URL): boolean {
  return isLoopbackHost(a.hostname) && isLoopbackHost(b.hostname) && a.port === b.port;
}

export function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

// Derive (root, issuer, realm) from the configured address once at
// construction. The realm is given by its NAME: an address ending in
// /realms/{name} (a trailing slash allowed, any path before it kept as the root,
// {name} decoded once), or the root address plus the realm name. A realmId in
// the form of a UUID is refused — the server knows no UUID in the path — as is a
// realmId that disagrees with the address, or an address carrying a query or
// fragment. issuer is {root}/realms/{realm}; every realm call goes under it.
export function splitBase(
  base: string,
  realmId: string | undefined,
): { root: string; issuer: string; realm: string | undefined } {
  if (realmId !== undefined && isUuid(realmId)) {
    throw new ConfigurationError(
      `realmId "${realmId}" is a UUID; use the realm's name or its address`,
    );
  }
  const trimmed = base.replace(/\/$/, "");
  let root = trimmed;
  let urlRealm: string | undefined;
  try {
    const u = new URL(trimmed);
    if (u.search || u.hash) {
      throw new ConfigurationError(`issuerUrl "${base}" must not carry a query or fragment`);
    }
    const segs = u.pathname.split("/");
    if (segs.length >= 2 && segs[segs.length - 2] === "realms" && segs[segs.length - 1] !== "") {
      urlRealm = decodeURIComponent(segs[segs.length - 1]);
      u.pathname = segs.slice(0, segs.length - 2).join("/");
      root = u.toString().replace(/\/$/, "");
    }
  } catch (e) {
    if (e instanceof ConfigurationError) throw e;
    // The constructor's own URL parse reports a malformed address; leave root as given.
  }
  let realm: string | undefined;
  if (urlRealm !== undefined) {
    if (realmId && realmId !== urlRealm) {
      throw new ConfigurationError("the realm in issuerUrl does not match the configured realmId");
    }
    realm = urlRealm;
  } else {
    realm = realmId;
  }
  const issuer = realm ? `${root}/realms/${realm}` : root;
  return { root, issuer, realm };
}

let warnedOfSecret = false;

/**
 * Say once that a secret is in a web page. Only a page has `window.document`:
 * the Edge runtime, Workers, Deno and Bun have none. Node.js with jsdom has one
 * too, and is told apart by `process`.
 */
function warnOfSecretInPage(): void {
  const { window, process } = globalThis as {
    window?: { document?: unknown };
    process?: { versions?: { node?: string } };
  };
  if (warnedOfSecret || !window?.document || process?.versions?.node) return;
  warnedOfSecret = true;
  console.warn(
    "HearthClient: a clientSecret in a web page is no secret, everybody can read it. " +
      "Leave it out (a browser app is a public client and uses PKCE), and replace it in Hearth.",
  );
}

/**
 * Primary entry point for the Hearth SDK.
 *
 * Accepts a single configuration object, auto-discovers all endpoint URLs
 * from `{issuerUrl}/.well-known/openid-configuration` on first use, and
 * applies `httpTimeout` to every outbound fetch call.
 *
 * Lower-level access is available via {@link JwksClient} and
 * {@link IntrospectionClient}.
 */
export class HearthClient {
  /** Issuer URL, trailing slash removed. */
  readonly issuerUrl: string;
  readonly clientId: string | undefined;
  readonly clientSecret: string | undefined;
  /** Expected `aud` of verified access tokens. Default `"hearth"`. */
  readonly audience: string;
  readonly jwksTtl: number | undefined;
  readonly introspectionEndpointOverride: string | undefined;
  /** HTTP timeout in milliseconds applied to all outbound fetch calls. */
  readonly httpTimeout: number;
  /** Realm ID for realm-scoped endpoints (e.g. `/oauth/authorize`). */
  readonly realmId: string | undefined;
  /** Server root (host-root), derived from `issuerUrl`. */
  readonly root: string;
  /** Realm issuer used for discovery and the `iss` check. */
  readonly issuer: string;
  /** Realm name used in the magic-link path. */
  readonly realm: string | undefined;
  /** Expected authorization mode; validated on `introspect()` when present. */
  readonly expectedMode: AccessTokenAuthorizationMode | undefined;

  private _discovery: OidcConfiguration | null = null;
  private _discoveryInFlight: Promise<OidcConfiguration> | null = null;
  private _jwksClient: JwksClient | null = null;
  private _introspectionClient: IntrospectionClient | null = null;

  constructor(config: HearthClientConfig) {
    if (!config.issuerUrl) {
      throw new ConfigurationError("issuerUrl is required");
    }
    requireSecureUrl(config.issuerUrl, "issuerUrl");

    this.issuerUrl = config.issuerUrl.replace(/\/$/, "");
    const split = splitBase(this.issuerUrl, config.realmId);
    this.root = split.root;
    this.issuer = split.issuer;
    this.realm = split.realm;
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    if (config.clientSecret) warnOfSecretInPage();
    // Keep the secret out of JSON.stringify and console.log output; it stays
    // readable as a property for the token calls that need it.
    Object.defineProperty(this, "clientSecret", { enumerable: false });
    if (config.audience === "") {
      throw new ConfigurationError(
        'audience must not be empty — leave it unset for the default "hearth"',
      );
    }
    this.audience = config.audience ?? DEFAULT_AUDIENCE;
    this.jwksTtl = config.jwksTtl;
    this.introspectionEndpointOverride = config.introspectionEndpoint;
    this.httpTimeout = config.httpTimeout ?? 10_000;
    this.realmId = config.realmId;
    this.expectedMode = config.expectedMode;
  }

  /**
   * Fetches and caches the OIDC discovery document from
   * `{issuerUrl}/.well-known/openid-configuration`.
   *
   * Concurrent callers share one request. A failed fetch is not cached.
   *
   * Throws {@link DiscoveryError} when the endpoint is unreachable,
   * returns a non-2xx status, or returns invalid JSON.
   */
  async discover(): Promise<OidcConfiguration> {
    if (this._discovery) return this._discovery;
    if (!this._discoveryInFlight) {
      this._discoveryInFlight = this.fetchDiscovery().finally(() => {
        this._discoveryInFlight = null;
      });
    }
    return this._discoveryInFlight;
  }

  /**
   * Drop the cached discovery document, JWKS key set and introspection client.
   * The next call fetches them again. Call it after the issuer rotates keys or
   * changes endpoints, or after a resource server answers 401 for a token you
   * believe is valid.
   */
  invalidateCache(): void {
    this._discovery = null;
    this._discoveryInFlight = null;
    this._jwksClient = null;
    this._introspectionClient = null;
  }

  private async fetchDiscovery(): Promise<OidcConfiguration> {
    const url = `${this.issuer}/.well-known/openid-configuration`;
    let resp: Response;
    try {
      resp = await fetch(url, {
        redirect: "error",
        signal: AbortSignal.timeout(this.httpTimeout),
      });
    } catch (err) {
      throw new DiscoveryError(
        `OIDC discovery endpoint unreachable: ${url}: ${failureReason(err)}`,
        err,
      );
    }

    if (!resp.ok) {
      throw new DiscoveryError(`OIDC discovery returned HTTP ${resp.status}`);
    }

    let doc: OidcConfiguration;
    try {
      doc = (await readJsonCapped(resp)) as OidcConfiguration;
    } catch (err) {
      if (err instanceof ResponseTooLargeError) {
        throw new DiscoveryError(`OIDC discovery document too large: ${err.message}`, err);
      }
      throw new DiscoveryError(`OIDC discovery returned invalid JSON`, err);
    }

    if (!doc.jwks_uri) {
      throw new DiscoveryError("OIDC discovery document is missing required field: jwks_uri");
    }

    // RFC 8414 section 3.3: the document's `issuer` MUST be identical to the
    // address it was fetched for, or the data MUST NOT be used.
    const docIssuer = typeof doc.issuer === "string" ? doc.issuer.replace(/\/$/, "") : undefined;
    if (docIssuer !== this.issuer) {
      throw new DiscoveryError(
        `OIDC discovery issuer mismatch: expected "${this.issuer}", got ${
          doc.issuer === undefined ? "(absent)" : `"${doc.issuer}"`
        }; set the public issuer URL`,
      );
    }

    this.validateDiscoveryEndpoints(doc);

    this._discovery = doc;
    return doc;
  }

  private validateDiscoveryEndpoints(doc: OidcConfiguration): void {
    const issuerOrigin = new URL(this.issuer).origin;
    const keys = [
      "jwks_uri",
      "authorization_endpoint",
      "token_endpoint",
      "device_authorization_endpoint",
      "introspection_endpoint",
      "userinfo_endpoint",
    ] as const;
    for (const key of keys) {
      const raw = doc[key];
      if (typeof raw !== "string" || raw === "") continue;
      let u: URL;
      try {
        u = new URL(raw);
      } catch {
        throw new DiscoveryError(`OIDC discovery ${key} is not a valid URL: ${raw}`);
      }
      if (u.origin !== issuerOrigin && !sameLoopback(u, new URL(this.issuer))) {
        throw new DiscoveryError(
          `OIDC discovery ${key} origin ${u.origin} does not match the issuer origin ${issuerOrigin}`,
        );
      }
      if (u.protocol !== "https:" && !isLoopbackHost(u.hostname)) {
        throw new DiscoveryError(
          `OIDC discovery ${key} must use https (or http on a loopback address): ${raw}`,
        );
      }
    }
  }

  /**
   * Returns a {@link JwksClient} bound to the `jwks_uri` discovered from
   * the OIDC configuration. The client is created once and reused.
   */
  async jwksClient(): Promise<JwksClient> {
    if (this._jwksClient) return this._jwksClient;
    const doc = await this.discover();
    this._jwksClient = new JwksClient({
      jwksUri: doc.jwks_uri,
      // Pin iss/aud on the client itself, so a caller who reaches for the
      // exported JwksClient still gets them checked.
      issuer: this.issuer,
      audience: this.audience,
      ttl: this.jwksTtl,
      httpTimeout: this.httpTimeout,
    });
    return this._jwksClient;
  }

  /**
   * Returns an {@link IntrospectionClient} bound to the introspection
   * endpoint. The endpoint is taken from `introspectionEndpoint` config
   * (if provided) or from the OIDC discovery document.
   *
   * Throws {@link ConfigurationError} when:
   * - `clientId` or `clientSecret` are absent (required for introspection)
   * - No introspection endpoint is configured or discoverable
   */
  async introspectionClient(): Promise<IntrospectionClient> {
    if (this._introspectionClient) return this._introspectionClient;

    if (!this.clientId || !this.clientSecret) {
      throw new ConfigurationError(
        "clientId and clientSecret are required for token introspection",
      );
    }

    const endpoint =
      this.introspectionEndpointOverride ?? (await this.discover()).introspection_endpoint;

    if (!endpoint) {
      throw new ConfigurationError(
        "introspection_endpoint is not present in the OIDC discovery document " +
          "and no introspectionEndpoint override was provided in config",
      );
    }

    this._introspectionClient = new IntrospectionClient({
      introspectionEndpoint: endpoint,
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      httpTimeout: this.httpTimeout,
    });
    return this._introspectionClient;
  }

  /**
   * Calls `POST {issuerUrl}/oauth/authorize` to get a per-request permission
   * decision for the given bearer token (Decision mode, HEA-922).
   *
   * Requires `realmId` in config. Fail-closed: returns `false` on any network
   * or server error so authorization cannot be accidentally granted.
   *
   * @throws {@link ConfigurationError} when `realmId` is not configured.
   */
  async authorize(
    token: string,
    permission: string,
    opts?: AuthorizePermissionOptions,
  ): Promise<boolean> {
    const base = this.realmScopedBase("authorize");
    const body: Record<string, string> = { permission };
    if (opts?.organizationId !== undefined) body["organization_id"] = opts.organizationId;
    if (opts?.resource !== undefined) body["resource"] = opts.resource;
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    };

    let resp: Response;
    try {
      resp = await fetch(`${base}/oauth/authorize`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(this.httpTimeout),
      });
    } catch {
      return false; // fail-closed on network/timeout errors
    }
    // A 400 means the request itself is malformed (a misconfigured realm, say),
    // not a decision; surfacing it as "not allowed" would hide a setup error.
    if (resp.status === 400) {
      const answer = await readTextCapped(resp);
      throw new ConfigurationError(`the decision request was rejected (400): ${answer}`);
    }
    if (!resp.ok) return false; // an explicit refusal (401/403/…) is fail-closed
    try {
      const data = (await readJsonCapped(resp)) as { allowed?: boolean };
      return data.allowed === true;
    } catch {
      return false;
    }
  }

  /**
   * Introspects a token via RFC 7662 and optionally validates the echoed
   * `mode` field against `expectedMode` from config.
   *
   * Throws {@link AuthorizationModeMismatchError} when `expectedMode` is set
   * and the answer for an active token echoes a different mode, or none. Hearth echoes the mode that
   * this client is registered with, so a mismatch means that the registration
   * and `expectedMode` disagree.
   *
   * @param tokenTypeHint - Optional RFC 7662 `token_type_hint`.
   * @throws {@link ConfigurationError} when `clientId`/`clientSecret` are absent.
   * @throws {@link IntrospectionError} when the introspection request fails.
   * @throws {@link AuthorizationModeMismatchError} on mode echo mismatch.
   */
  async introspect(
    token: string,
    tokenTypeHint?: "access_token" | "refresh_token",
  ): Promise<IntrospectionResult> {
    const ic = await this.introspectionClient();
    const result = await ic.introspect(token, tokenTypeHint);
    if (
      this.expectedMode !== undefined &&
      result.active === true &&
      result.mode !== this.expectedMode
    ) {
      throw new AuthorizationModeMismatchError(this.expectedMode, String(result.mode));
    }
    return result;
  }

  // ── §2 — Token Verification (EdDSA/Ed25519) ─────────────────────────────

  /**
   * Verify a JWT using JWKS-backed EdDSA/Ed25519 local signature verification (spec §2).
   *
   * Performs all mandatory validation steps in order:
   * 1. Signature against the JWKS endpoint (EdDSA/OKP/Ed25519 only). This
   *    verifies access tokens, which Hearth signs with EdDSA alone. A realm
   *    JWKS may also publish an RS256 key, but only for ID tokens of clients
   *    that registered `id_token_signed_response_alg: RS256`; RS256 (and ES256)
   *    tokens are refused here even when their key is published.
   * 2. `exp` claim (rejects expired tokens).
   * 3. `nbf` claim (rejects post-dated tokens).
   * 4. `iss` claim (must match configured `issuerUrl`).
   * 5. `aud` claim (must contain the configured `audience`, default `"hearth"`).
   * 6. `iat` claim (rejects a token issued in the future).
   *
   * `exp`, `nbf` and `iat` allow a 5-second clock skew.
   *
   * @throws {@link TokenExpiredError} — token is expired.
   * @throws {@link TokenNotYetValidError} — `nbf` or `iat` is in the future.
   * @throws {@link TokenInvalidError} — signature invalid or JWT malformed.
   * @throws {@link TokenIssuerError} — issuer does not match `issuerUrl`.
   * @throws {@link TokenAudienceError} — audience does not include `audience`.
   * @throws {@link JWKSFetchError} — JWKS endpoint unreachable.
   */
  async verifyToken(token: string): Promise<Claims> {
    const jc = await this.jwksClient();
    return jc.verify(token, {
      issuer: this.issuer,
      audience: this.audience,
    });
  }

  // ── §4.5 — OAuth Flows ───────────────────────────────────────────────────

  /**
   * Begin an authorization-code login with PKCE.
   *
   * Generates a code verifier and a `state` value and builds the URL of the
   * discovered `authorization_endpoint`. Store `state` and `codeVerifier` in the
   * server-side session, redirect the browser to `authorizationUrl`, then call
   * {@link completeLogin} on the callback route.
   *
   * @param redirectUri - Callback URL registered for this client.
   * @param scope - Space-delimited scopes. Default: `"openid"`.
   * @param opts - Organization, prompt and resource of the login.
   * @throws {@link ConfigurationError} when `clientId` is absent or discovery has
   *   no `authorization_endpoint`.
   */
  async beginLogin(
    redirectUri: string,
    scope = "openid",
    opts?: LoginOptions,
  ): Promise<LoginBeginResult> {
    const clientId = this.requireClientId("beginLogin");
    const authorizationEndpoint = await this.endpoint("authorization_endpoint");
    const codeVerifier = generateCodeVerifier();
    const { url, state } = buildAuthorizationUrl({
      ...opts,
      authorizationEndpoint,
      clientId,
      redirectUri,
      codeChallenge: await generateCodeChallenge(codeVerifier),
      scope,
    });
    return { authorizationUrl: url, state, codeVerifier };
  }

  /**
   * Complete an authorization-code login: exchange the callback `code` for
   * tokens. Check the callback's `state` against the stored one first.
   *
   * @param code - The `code` query parameter from the callback URL.
   * @param codeVerifier - The verifier returned by {@link beginLogin}.
   * @param redirectUri - The same redirect URI passed to {@link beginLogin}.
   * @throws {@link ConfigurationError} when `codeVerifier` is empty.
   * @throws {@link OAuthFlowError} on a non-2xx response or a network failure.
   */
  async completeLogin(
    code: string,
    codeVerifier: string,
    redirectUri: string,
  ): Promise<TokenResponse> {
    if (!codeVerifier) {
      throw new ConfigurationError("codeVerifier is required for completeLogin()");
    }
    return this.exchangeCode(code, redirectUri, { codeVerifier });
  }

  /**
   * Exchange an authorization code for tokens (RFC 6749 §4.1.3).
   *
   * Posts to the discovered `token_endpoint` as
   * `application/x-www-form-urlencoded`. `client_secret` is sent only when
   * configured, so public clients use PKCE alone.
   *
   * @param code - Authorization code from the callback URL.
   * @param redirectUri - The redirect URI used in the authorization request.
   * @param opts - `codeVerifier` for PKCE-protected flows.
   * @throws {@link ConfigurationError} when `clientId` is absent.
   * @throws {@link OAuthFlowError} on a non-2xx response or a network failure.
   */
  async exchangeCode(
    code: string,
    redirectUri: string,
    opts?: ExchangeCodeOptions,
  ): Promise<TokenResponse> {
    const params: Record<string, string> = {
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      ...this.clientAuthParams("exchangeCode"),
    };
    if (opts?.codeVerifier) params.code_verifier = opts.codeVerifier;
    return this.grant(params);
  }

  /**
   * Exchange a refresh token for new tokens (RFC 6749 §6).
   *
   * The response may carry a rotated `refresh_token`; store it in place of the
   * old one when present.
   *
   * @param refreshToken - Refresh token previously issued to this client.
   * @param scope - Optional space-delimited scopes (must not widen the grant).
   * @throws {@link ConfigurationError} when `clientId` is absent.
   * @throws {@link OAuthFlowError} on a non-2xx response or a network failure.
   */
  async refreshTokens(refreshToken: string, scope?: string): Promise<TokenResponse> {
    const params: Record<string, string> = {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      ...this.clientAuthParams("refreshTokens"),
    };
    if (scope !== undefined) params.scope = scope;
    return this.grant(params);
  }

  /**
   * Obtain a token via the Client Credentials grant (RFC 6749 §4.4).
   *
   * Sends `client_id` and `client_secret` as `application/x-www-form-urlencoded`
   * body fields — NEVER as URL query parameters. The token endpoint is discovered
   * from the OIDC discovery document.
   *
   * @throws {@link ConfigurationError} when `clientId` or `clientSecret` is absent.
   * @throws {@link OAuthFlowError} on a non-2xx response or a network failure.
   */
  async clientCredentials(scope?: string): Promise<TokenResponse> {
    if (!this.clientSecret) {
      throw new ConfigurationError("clientSecret is required for clientCredentials");
    }
    const params: Record<string, string> = {
      grant_type: "client_credentials",
      ...this.clientAuthParams("clientCredentials"),
    };
    if (scope !== undefined) params.scope = scope;
    return this.grant(params);
  }

  /**
   * Begin a Device Authorization Flow (RFC 8628 §3.1).
   *
   * Returns the `device_code`, `user_code`, `verification_uri`, and polling `interval`.
   * Pass the returned `device_code` and `interval` to `pollDeviceToken()` to await approval.
   *
   * @throws {@link ConfigurationError} when `clientId` or `device_authorization_endpoint` is absent.
   * @throws {@link OAuthFlowError} on a non-2xx response or a network failure.
   */
  async startDeviceFlow(scope?: string): Promise<DeviceAuthorizationResponse> {
    const params = this.clientAuthParams("startDeviceFlow");
    if (scope !== undefined) params.scope = scope;
    return this.postForm<DeviceAuthorizationResponse>(
      await this.endpoint("device_authorization_endpoint"),
      params,
    );
  }

  /**
   * Poll the token endpoint until the device flow completes (RFC 8628 §3.5).
   *
   * Handles `authorization_pending` by continuing to poll transparently.
   * Handles `slow_down` by increasing the interval by 5 s per occurrence.
   * Throws `TokenExpiredError` when the device code expires (`expired_token`).
   *
   * @param deviceCode - The `device_code` from `startDeviceFlow()`.
   * @param intervalSeconds - Initial polling interval (from `startDeviceFlow().interval`).
   *   A non-finite value falls back to RFC 8628's 5 s default.
   * @param expiresInSeconds - Optional lifetime (from `startDeviceFlow().expires_in`); once it
   *   elapses, polling stops with `TokenExpiredError` instead of continuing indefinitely.
   * @throws {@link TokenExpiredError} — device code has expired.
   * @throws {@link OAuthFlowError} — non-recoverable error from the server, or a network failure.
   */
  async pollDeviceToken(
    deviceCode: string,
    intervalSeconds: number,
    expiresInSeconds?: number,
  ): Promise<TokenResponse> {
    const auth = this.clientAuthParams("pollDeviceToken");
    const tokenEndpoint = await this.endpoint("token_endpoint");
    // RFC 8628 §3.5 floor of 5 s, with a ceiling so a non-positive interval does
    // not busy-loop and a huge one does not overflow setTimeout's 32-bit delay
    // (which would fire at once).
    const MIN_INTERVAL_MS = 5000;
    const MAX_INTERVAL_MS = 300_000;
    const clampInterval = (ms: number) =>
      Number.isFinite(ms)
        ? Math.min(MAX_INTERVAL_MS, Math.max(MIN_INTERVAL_MS, ms))
        : MIN_INTERVAL_MS;
    let currentIntervalMs = clampInterval(intervalSeconds * 1000);
    const deadline = Number.isFinite(expiresInSeconds)
      ? Date.now() + (expiresInSeconds as number) * 1000
      : Infinity;

    // Use while(true) + await-setTimeout so Vitest fake timers can control polling in tests.
    while (true) {
      await new Promise<void>((res) => setTimeout(res, currentIntervalMs));
      if (Date.now() >= deadline) throw new TokenExpiredError(new Date());

      try {
        const params = {
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: deviceCode,
          ...auth,
        };
        return await this.postForm<TokenResponse>(tokenEndpoint, params, tokenFault);
      } catch (err) {
        if (!(err instanceof OAuthFlowError)) throw err;
        if (err.errorCode === "authorization_pending") continue;
        if (err.errorCode === "slow_down") {
          currentIntervalMs = clampInterval(currentIntervalMs + 5000);
          continue;
        }
        if (err.errorCode === "expired_token") throw new TokenExpiredError(new Date());
        throw err;
      }
    }
  }

  /**
   * Request a magic-link / passwordless authentication email (spec §4.5.3).
   *
   * Always resolves silently on HTTP 202 — per enumeration-resistance requirements,
   * the server always returns 202 whether or not the email is registered.
   * HTTP 429 (rate limit) and other non-2xx responses throw `OAuthFlowError`.
   *
   * Requires a realm (a `realmId` or a `/realms/{name}` issuer URL).
   *
   * @param options.returnTo - An authorization URL, such as `authorize()`
   *   builds. After the link is opened, the browser continues there and the
   *   sign-in ends in your application. Without it, it ends on the account page.
   * @throws {@link ConfigurationError} when no realm is configured.
   * @throws {@link OAuthFlowError} on a non-2xx response or a network failure.
   */
  async requestMagicLink(email: string, options: { returnTo?: string } = {}): Promise<void> {
    if (!this.realm) {
      throw new ConfigurationError("a realm is required for requestMagicLink()");
    }
    const resp = await this.send(`${this.root}/v1/${this.realm}/auth/magic-link`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, return_to: options.returnTo }),
    });
    if (!resp.ok) throw await oauthFlowError(resp);
  }

  /**
   * Exchange a magic-link token for tokens (spec §4.5.3 / §7.2 C-12).
   *
   * Completes the passwordless flow started by {@link requestMagicLink}: posts
   * `grant_type=urn:hearth:grant-type:magic-link` with the opaque `token` from
   * the magic-link URL to the discovered token endpoint. The `token` is sent in
   * the body, never the URL.
   *
   * @param token - The opaque magic-link token from the email/redirect URL.
   * @throws {@link OAuthFlowError} on any non-2xx response (e.g. expired/used token).
   */
  async exchangeMagicLink(token: string): Promise<TokenResponse> {
    const params: Record<string, string> = {
      grant_type: "urn:hearth:grant-type:magic-link",
      token,
    };
    if (this.clientId) params.client_id = this.clientId;
    if (this.clientSecret) params.client_secret = this.clientSecret;
    return this.grant(params);
  }

  // ── UserInfo and live permissions ───────────────────────────────────────

  /**
   * Fetch the OIDC userinfo claims for an access token from the discovered
   * `userinfo_endpoint`, which already names the realm in its path.
   *
   * @throws {@link ConfigurationError} when discovery has no `userinfo_endpoint`.
   * @throws {@link OAuthFlowError} on a non-2xx response or a network failure.
   */
  async userinfo(accessToken: string): Promise<UserInfoResponse> {
    const endpoint = await this.endpoint("userinfo_endpoint");
    return this.getRequired<UserInfoResponse>(endpoint, accessToken);
  }

  /**
   * Fetch the user's current roles, groups and permissions from
   * `GET /v1/me/permissions`. Unlike the claims in the JWT, which are fixed
   * when the token is issued, this reflects assignments made since.
   *
   * @throws {@link ConfigurationError} when `realmId` is absent.
   * @throws {@link OAuthFlowError} on a non-2xx response or a network failure.
   */
  async mePermissions(accessToken: string): Promise<MePermissionsResponse> {
    const url = `${this.realmScopedBase("mePermissions")}/v1/me/permissions`;
    return this.getRequired<MePermissionsResponse>(url, accessToken, permissionsFault);
  }

  // ── Private helpers ──────────────────────────────────────────────────────

  private requireClientId(method: string): string {
    if (!this.clientId) throw new ConfigurationError(`clientId is required for ${method}()`);
    return this.clientId;
  }

  /** `client_id`, plus `client_secret` when this is a confidential client. */
  private clientAuthParams(method: string): Record<string, string> {
    const params: Record<string, string> = { client_id: this.requireClientId(method) };
    if (this.clientSecret) params.client_secret = this.clientSecret;
    return params;
  }

  /** Read an endpoint URL from the discovery document. */
  private async endpoint(field: EndpointField): Promise<string> {
    const value = (await this.discover())[field];
    if (typeof value !== "string" || value === "") {
      throw new ConfigurationError(`${field} not found in OIDC discovery document`);
    }
    return value;
  }

  /** `fetch` with the configured timeout; a network failure becomes `OAuthFlowError(0)`. */
  private async send(url: string, init: RequestInit): Promise<Response> {
    try {
      return await fetch(url, {
        ...init,
        redirect: "error",
        signal: AbortSignal.timeout(this.httpTimeout),
      });
    } catch (err) {
      throw requestFailed(url, err);
    }
  }

  /** The body of a 2xx answer, refused when `fault` names something wrong with it. */
  private async answer<T>(
    url: string,
    resp: Response,
    fault?: (body: unknown) => string | undefined,
  ): Promise<T> {
    let body: unknown;
    let problem: string | undefined;
    let cause: unknown;
    try {
      body = await readJsonCapped(resp);
      problem = fault?.(body);
    } catch (err) {
      cause = err;
      // A parse error quotes the body, which can hold a token.
      if (err instanceof SyntaxError) problem = "it is not JSON";
      else if (err instanceof ResponseTooLargeError) problem = err.message;
      else throw requestFailed(url, err);
    }
    if (problem === undefined) return body as T;
    const message = `The answer of ${url} cannot be used: ${problem}`;
    throw new OAuthFlowError(resp.status, "invalid_response", message, cause);
  }

  /** POST to the token endpoint. */
  private async grant(params: Record<string, string>): Promise<TokenResponse> {
    return this.postForm(await this.endpoint("token_endpoint"), params, tokenFault);
  }

  private async postForm<T>(
    endpoint: string,
    params: Record<string, string>,
    fault?: (body: unknown) => string | undefined,
  ): Promise<T> {
    const resp = await this.send(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(params).toString(),
    });
    if (!resp.ok) throw await oauthFlowError(resp);
    return this.answer(endpoint, resp, fault);
  }

  // Every realm call goes under the issuer, which names the realm in its path;
  // the client sends no X-Realm-ID.
  private realmScopedBase(method: string): string {
    if (!this.realm) {
      throw new ConfigurationError(
        `a realm is required for ${method}() — set realmId or a /realms/{name} issuerUrl`,
      );
    }
    return this.issuer;
  }

  /** GET with a bearer token, for endpoints that must return a body. */
  private async getRequired<T>(
    url: string,
    token: string,
    fault?: (body: unknown) => string | undefined,
  ): Promise<T> {
    const headers: Record<string, string> = { Authorization: `Bearer ${token}` };
    const resp = await this.send(url, { headers });
    if (resp.status === 204) {
      throw new OAuthFlowError(204, "no_content", `${url} answered 204 No Content`);
    }
    if (!resp.ok) throw await oauthFlowError(resp);
    return this.answer(url, resp, fault);
  }
}

/** A failure of the network, which has no HTTP status. */
function requestFailed(url: string, err: unknown): OAuthFlowError {
  const message = `Request to ${url} failed: ${failureReason(err)}`;
  return new OAuthFlowError(0, "request_failed", message, err);
}

function tokenFault(body: unknown): string | undefined {
  return hasAccessToken(body) ? undefined : "it has no access_token";
}

function permissionsFault(body: unknown): string | undefined {
  const broken = brokenLists(body);
  return broken.length > 0 ? `it has no list of ${broken.join(", ")}` : undefined;
}

/**
 * Build an {@link OAuthFlowError} from a non-2xx response, taking `error` and
 * `error_description` from an RFC 6749 §5.2 JSON body when there is one, or a
 * {@link RequiredActionError} when the user has actions to complete.
 */
async function oauthFlowError(resp: Response): Promise<OAuthFlowError | RequiredActionError> {
  let errorCode = `HTTP ${resp.status}`;
  let description: string | undefined;
  try {
    const parsed = (await readJsonCapped(resp)) as Record<string, unknown>;
    const pending = requiredActionError(parsed);
    if (pending) return pending;
    if (typeof parsed["error"] === "string") errorCode = parsed["error"];
    if (typeof parsed["error_description"] === "string") {
      description = parsed["error_description"];
    }
  } catch {
    /* body is not JSON */
  }
  const message = `OAuth flow error ${resp.status}: ${errorCode}${description ? ` (${description})` : ""}`;
  return new OAuthFlowError(resp.status, errorCode, message);
}
