import type {
  AuthorizeParams,
  AuthorizeResponse,
  BootstrapResponse,
  JwksDocument,
  MePermissionsResponse,
  RegisterClientParams,
  OAuthClient,
  StepUpProof,
  TokenExchangeParams,
  TokenResponse,
  UserInfoResponse,
  WebAuthnRegistrationBeginResponse,
  WebAuthnRegistrationCompleteRequest,
  WebAuthnRegistrationCompleteResponse,
  WebAuthnAuthenticationBeginResponse,
  WebAuthnAuthenticationCompleteRequest,
  WebAuthnAuthenticationCompleteResponse,
} from "./types.js";
import {
  failureReason,
  HearthSdkError,
  redactTokens,
  requiredActionError,
  type RequiredActionError,
} from "./errors.js";
import { brokenLists, hasAccessToken, readJsonCapped } from "./read-capped.js";
import { requireSecureUrl } from "./secure-url.js";
import { splitBase } from "./hearth-client.js";

/** Parameters for the PKCE authorization-code callback handler (spec §7). */
export interface HandleCallbackParams {
  /** Full callback URL including query parameters (`code`, `state`, etc.). */
  callbackUrl: string;
  /** OAuth 2.0 client ID. */
  clientId: string;
  /** Redirect URI registered for this client. */
  redirectUri: string;
  /** PKCE code verifier generated during `login()` (RFC 7636). */
  codeVerifier?: string;
}

/**
 * Error thrown when the Hearth API returns an error. JWT-shaped strings in the
 * message are replaced with `[redacted]`; `body` is the answer as it came.
 */
export class HearthError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: unknown,
  ) {
    super(redactTokens(`Hearth API error ${status}: ${JSON.stringify(body)}`));
    this.name = "HearthError";
  }
}

/** Configuration for HearthApiClient. */
export interface HearthApiClientConfig {
  /**
   * The Hearth server address. Give the realm in it, as `/realms/{name}` (or
   * pass the root here and the name in `realmId`). A realm UUID is refused.
   */
  baseUrl: string;
  /** The realm's name, when `baseUrl` is the root rather than a realm address. */
  realmId?: string;
  /** Time limit of each HTTP request in milliseconds. Default 10 000. */
  httpTimeout?: number;
}

/** Time limit of each HTTP request when the caller sets none. */
export const DEFAULT_HTTP_TIMEOUT_MS = 10_000;

/**
 * `fetch` with a time limit. A failure stays a `TypeError`, as callers of the
 * lower-level clients know it; its message also gives the reason that Node.js
 * keeps in `cause`, and `cause` stays that error.
 *
 * @internal
 */
export async function fetchOrExplain(
  url: string,
  init: RequestInit | undefined,
  httpTimeout: number,
): Promise<Response> {
  try {
    return await globalThis.fetch(url, {
      ...init,
      redirect: "error",
      signal: AbortSignal.timeout(httpTimeout),
    });
  } catch (err) {
    const reason = failureReason(err);
    if (!(err instanceof TypeError) || reason === err.message) throw err;
    throw Object.assign(new TypeError(reason), { cause: (err as { cause?: unknown }).cause });
  }
}

/** The body of a token answer; without an access token, nobody is signed in. */
async function tokens(answer: Promise<unknown>): Promise<TokenResponse> {
  const body = await answer;
  if (!hasAccessToken(body)) throw new HearthSdkError("the token answer has no access_token");
  return body;
}

/** The error of a non-2xx response; a proxy's answer may not be JSON. */
async function hearthError(resp: Response): Promise<HearthError | RequiredActionError> {
  const body = await readJsonCapped(resp).catch(() => null);
  return requiredActionError(body) ?? new HearthError(resp.status, body);
}

/**
 * Low-level Hearth HTTP API client for auth code flows, token management,
 * JWKS retrieval, and live RBAC claim resolution.
 *
 * @deprecated Use {@link HearthClient} from `hearth-client.js` as the
 * recommended entry point. This class is kept as a lower-level primitive.
 */
export class HearthApiClient {
  private readonly baseUrl: string;
  private readonly issuer: string;
  private readonly httpTimeout: number;

  constructor(config: HearthApiClientConfig) {
    requireSecureUrl(config.baseUrl, "baseUrl");
    const split = splitBase(config.baseUrl, config.realmId);
    this.baseUrl = split.root;
    // Every realm call goes under {root}/realms/{name}, which names the realm;
    // the client sends no X-Realm-ID.
    this.issuer = split.issuer;
    this.httpTimeout = config.httpTimeout ?? DEFAULT_HTTP_TIMEOUT_MS;
  }

  /** POST /admin/bootstrap — create realm, admin user, tokens (dev mode only). */
  static async bootstrap(baseUrl: string): Promise<BootstrapResponse> {
    requireSecureUrl(baseUrl, "baseUrl");
    const url = `${baseUrl.replace(/\/$/, "")}/admin/bootstrap`;
    const resp = await fetchOrExplain(url, { method: "POST" }, DEFAULT_HTTP_TIMEOUT_MS);
    if (!resp.ok) {
      throw await hearthError(resp);
    }
    return readJsonCapped(resp) as Promise<BootstrapResponse>;
  }

  /**
   * POST /clients — register an OAuth 2.0 client.
   *
   * `accessToken` is required by the server: client registration is an admin
   * operation and answers `401 missing authorization header` without one. It is
   * optional here only so that adding it does not break existing callers.
   */
  async registerClient(params: RegisterClientParams, accessToken?: string): Promise<OAuthClient> {
    return this.post(
      "/clients",
      {
        client_name: params.clientName,
        redirect_uris: params.redirectUris,
        // The server reads trust_level as the proto enum name.
        ...(params.trustLevel && {
          trust_level:
            params.trustLevel === "first_party"
              ? "CLIENT_TRUST_LEVEL_FIRST_PARTY"
              : "CLIENT_TRUST_LEVEL_THIRD_PARTY",
        }),
        ...(params.tokenEndpointAuthMethod && {
          token_endpoint_auth_method: params.tokenEndpointAuthMethod,
        }),
      },
      accessToken,
    );
  }

  /**
   * POST /authorize — initiate an authorization code flow.
   *
   * `accessToken` is required whenever `userId` selects the subject directly
   * instead of the caller having a session: that is an administrative act and
   * the server answers `401 invalid_token` without one. Optional here so that
   * adding it does not break existing callers.
   */
  async authorize(params: AuthorizeParams, accessToken?: string): Promise<AuthorizeResponse> {
    return this.post(
      "/authorize",
      {
        client_id: params.clientId,
        redirect_uri: params.redirectUri,
        scope: params.scope,
        state: params.state,
        response_type: params.responseType ?? "code",
        user_id: params.userId,
        code_challenge: params.codeChallenge,
        code_challenge_method: params.codeChallengeMethod,
        nonce: params.nonce,
      },
      accessToken,
    );
  }

  /** POST /token — exchange an authorization code for tokens. */
  async exchangeCode(params: TokenExchangeParams): Promise<TokenResponse> {
    return tokens(
      this.post("/token", {
        client_id: params.clientId,
        code: params.code,
        redirect_uri: params.redirectUri,
        code_verifier: params.codeVerifier,
      }),
    );
  }

  /**
   * Handle a PKCE authorization-code callback (spec §7).
   *
   * Extracts the `code` from `callbackUrl` and exchanges it for tokens.
   * There is no required-action detection here: Hearth runs any pending
   * required actions itself, at `/required-action/{ACTION}` during
   * `/authorize`, before it issues a code.
   */
  async handleCallback(params: HandleCallbackParams): Promise<TokenResponse> {
    const url = new URL(params.callbackUrl);
    const code = url.searchParams.get("code");

    if (!code) {
      throw new Error("handleCallback: no authorization code found in callback URL");
    }

    return this.exchangeCode({
      clientId: params.clientId,
      code,
      redirectUri: params.redirectUri,
      codeVerifier: params.codeVerifier,
    });
  }

  /** POST /token — refresh tokens using a refresh token. */
  async refreshTokens(clientId: string, refreshToken: string): Promise<TokenResponse> {
    return tokens(
      this.post("/token", {
        client_id: clientId,
        grant_type: "refresh_token",
        refresh_token: refreshToken,
      }),
    );
  }

  /**
   * GET /v1/me/permissions — fetch the freshly-resolved RBAC claim set
   * for the bearer-token user.
   *
   * Unlike `hasPermission()` on a `createHearth()` client (which reads
   * the cached set from the JWT), this call queries the server and
   * reflects any role/group assignments made since the token was issued.
   */
  async permissions(accessToken: string): Promise<MePermissionsResponse> {
    const resp = await this.send(`${this.issuer}/v1/me/permissions`, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    });
    if (!resp.ok) {
      throw await hearthError(resp);
    }
    const answer = await readJsonCapped(resp);
    const broken = brokenLists(answer);
    if (broken.length > 0) {
      throw new HearthSdkError(`the permissions answer has no list of ${broken.join(", ")}`);
    }
    return answer as MePermissionsResponse;
  }

  /** GET /userinfo — retrieve user claims using an access token. */
  async userinfo(accessToken: string): Promise<UserInfoResponse> {
    const resp = await this.send(`${this.issuer}/userinfo`, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    });
    if (!resp.ok) {
      throw await hearthError(resp);
    }
    return readJsonCapped(resp) as Promise<UserInfoResponse>;
  }

  /** GET /jwks — retrieve the JWKS document. */
  async jwks(): Promise<JwksDocument> {
    const resp = await this.send(`${this.issuer}/.well-known/jwks.json`);
    if (!resp.ok) {
      throw await hearthError(resp);
    }
    return readJsonCapped(resp) as Promise<JwksDocument>;
  }

  /** GET /.well-known/openid-configuration — OIDC discovery document. */
  async discovery(): Promise<Record<string, unknown>> {
    const resp = await this.send(`${this.issuer}/.well-known/openid-configuration`);
    if (!resp.ok) {
      throw await hearthError(resp);
    }
    return readJsonCapped(resp) as Promise<Record<string, unknown>>;
  }

  /**
   * Creates an AdminClient for the realm named by its UUID.
   *
   * The admin API addresses a realm by its UUID in the `X-Realm-ID` header,
   * not by the name the main client uses; pass the UUID (from
   * `GET /admin/realms`, or the realm page of the console). A name is refused.
   */
  admin(accessToken: string, realmId: string): AdminClient {
    return new AdminClient(this.baseUrl, realmId, accessToken, this.httpTimeout);
  }

  // ── WebAuthn / passkeys (C-21) ──────────────────────────────────────────
  // The begin/complete round-trips below are the portable primitive; the
  // browser glue (`navigator.credentials.create()/get()`) wraps them. The
  // browser SDK is the natural home for these ceremonies.

  /**
   * Begin a WebAuthn passkey registration ceremony.
   * Returns `PublicKeyCredentialCreationOptions` for
   * `navigator.credentials.create()`. `accessToken` is the authenticated
   * user's bearer token so the server knows who is registering the credential.
   *
   * `stepUp` proves possession of a credential the account already holds — the
   * password, a current authenticator code, or an assertion from an enrolled
   * passkey. The server answers `403 step_up_required` without it.
   */
  async startWebAuthnRegistration(
    accessToken: string,
    stepUp: StepUpProof,
  ): Promise<WebAuthnRegistrationBeginResponse> {
    return this.post("/webauthn/register/begin", stepUp, accessToken);
  }

  /**
   * Complete a WebAuthn passkey registration ceremony. Send the attestation
   * produced by `navigator.credentials.create()`. `accessToken` must be the
   * same token used to begin the ceremony.
   */
  async finishWebAuthnRegistration(
    accessToken: string,
    request: WebAuthnRegistrationCompleteRequest,
  ): Promise<WebAuthnRegistrationCompleteResponse> {
    return this.post("/webauthn/register/complete", request, accessToken);
  }

  /**
   * Begin a WebAuthn passkey authentication ceremony. Returns
   * `PublicKeyCredentialRequestOptions` for `navigator.credentials.get()`.
   * Omit `userId` for a discoverable-credential (resident-key) flow; when
   * provided, the server constrains `allow_credentials` to that user's passkeys.
   */
  async startWebAuthnAuthentication(userId?: string): Promise<WebAuthnAuthenticationBeginResponse> {
    const body = userId ? { user_id: userId } : {};
    return this.post("/webauthn/auth/begin", body);
  }

  /**
   * Complete a WebAuthn passkey authentication ceremony. Send the assertion
   * produced by `navigator.credentials.get()`. The answer names
   * the user; it carries no token and starts no session.
   */
  async finishWebAuthnAuthentication(
    request: WebAuthnAuthenticationCompleteRequest,
  ): Promise<WebAuthnAuthenticationCompleteResponse> {
    return this.post("/webauthn/auth/complete", request);
  }

  private send(url: string, init?: RequestInit): Promise<Response> {
    return fetchOrExplain(url, init, this.httpTimeout);
  }

  private async post<T>(path: string, body: unknown, accessToken?: string): Promise<T> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
    const resp = await this.send(`${this.issuer}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      throw await hearthError(resp);
    }
    return readJsonCapped(resp) as Promise<T>;
  }
}

// AdminClient is imported here to avoid circular deps — it's re-exported from index.
import { AdminClient } from "./admin.js";
