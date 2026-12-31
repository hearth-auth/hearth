import { failureReason, IntrospectionError } from "./errors.js";
import { brokenLists, readJsonCapped, ResponseTooLargeError } from "./read-capped.js";
import { requireSecureUrl } from "./secure-url.js";

/** RFC 7662 §2.2 — result of a token introspection request. */
export interface IntrospectionResult {
  /** Whether the token is currently active. */
  active: boolean;
  /** Subject identifier (when active). */
  sub?: string;
  /** Expiration time as Unix seconds (when active). */
  exp?: number;
  /** Issued-at time as Unix seconds (when active). */
  iat?: number;
  /** Issuer identifier (when active). */
  iss?: string;
  /** Intended audience (when active). */
  aud?: string | string[];
  /** Space-separated scope string (when active and present). */
  scope?: string;
  /** OAuth client that requested the token (when active and present). */
  client_id?: string;
  /**
   * Access-token authorization mode of the client that asks (this one), from
   * its registration.
   * Values: `"embedded"` | `"introspection"` | `"decision"`.
   */
  mode?: string;
  /** Live permission strings (present in introspection/decision mode). */
  permissions?: string[];
  /** Live role names (present in introspection/decision mode). */
  roles?: string[];
  /** Live group slugs (present in introspection/decision mode). */
  groups?: string[];
  /** All non-standard claims. */
  [key: string]: unknown;
}

/** Configuration for {@link IntrospectionClient}. */
export interface IntrospectionClientConfig {
  /** RFC 7662 introspection endpoint URL. */
  introspectionEndpoint: string;
  /** Client ID used for HTTP Basic authentication. */
  clientId: string;
  /** Client secret used for HTTP Basic authentication. */
  clientSecret: string;
  /** Timeout for outbound HTTP calls in milliseconds. Default: 10 000. */
  httpTimeout?: number;
}

/**
 * Low-level RFC 7662 token introspection client.
 *
 * Results are never cached — per RFC 7662 §2.1, token state can change
 * at any time.
 */
export class IntrospectionClient {
  private readonly endpoint: string;
  private readonly clientId: string;
  private readonly clientSecret: string;
  readonly httpTimeout: number;

  constructor(config: IntrospectionClientConfig) {
    requireSecureUrl(config.introspectionEndpoint, "introspectionEndpoint");
    this.endpoint = config.introspectionEndpoint;
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    // Keep the secret out of JSON.stringify and console.log output.
    Object.defineProperty(this, "clientSecret", { enumerable: false });
    this.httpTimeout = config.httpTimeout ?? 10_000;
  }

  /**
   * Introspect a token. Never cached per RFC 7662 §2.1.
   *
   * @param tokenTypeHint - Optional RFC 7662 `token_type_hint`.
   * @throws {@link IntrospectionError} when the request fails, the endpoint
   *   answers non-2xx, or the response is not JSON.
   */
  async introspect(
    token: string,
    tokenTypeHint?: "access_token" | "refresh_token",
  ): Promise<IntrospectionResult> {
    // RFC 6749 §2.3.1: both parts are form-encoded before Base64.
    const credentials = btoa(
      `${encodeURIComponent(this.clientId)}:${encodeURIComponent(this.clientSecret)}`,
    );
    const body = new URLSearchParams({ token });
    if (tokenTypeHint) body.set("token_type_hint", tokenTypeHint);

    let resp: Response;
    try {
      resp = await fetch(this.endpoint, {
        method: "POST",
        headers: {
          Authorization: `Basic ${credentials}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body,
        redirect: "error",
        signal: AbortSignal.timeout(this.httpTimeout),
      });
    } catch (err) {
      throw new IntrospectionError(`Introspection request failed: ${failureReason(err)}`, err);
    }
    if (!resp.ok) {
      throw new IntrospectionError(`Introspection endpoint returned HTTP ${resp.status}`);
    }
    try {
      const result = { ...((await readJsonCapped(resp)) as IntrospectionResult) };
      for (const name of brokenLists(result)) delete result[name];
      // Only the JSON boolean counts: the string "false" is truthy too.
      return { ...result, active: result.active === true };
    } catch (err) {
      if (err instanceof ResponseTooLargeError) {
        throw new IntrospectionError(`Introspection response too large: ${err.message}`, err);
      }
      throw new IntrospectionError("Introspection response is not valid JSON", err);
    }
  }
}
