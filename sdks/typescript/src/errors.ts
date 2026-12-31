/**
 * Spec §5 — Hearth SDK error hierarchy.
 *
 * All SDK-specific errors extend HearthSdkError so callers can catch
 * the entire category with a single `instanceof HearthSdkError` check.
 */

const REDACTED = "[redacted]";

/** True for the base64url alphabet: `A-Z a-z 0-9 _ -`. */
function isB64UrlCode(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 95 ||
    code === 45
  );
}

/**
 * Replace JWT-shaped substrings (`eyJ<seg>.<seg>.<seg>`) with `[redacted]`, so a
 * token that ends up in an error message is not written to logs.
 *
 * A single linear scan: a backtracking regex would be open to ReDoS on input
 * such as `"eyJeyJeyJ…"`.
 */
export function redactTokens(value: string): string {
  let out = "";
  let i = 0;
  while (i < value.length) {
    if (value.startsWith("eyJ", i)) {
      const start = i;
      i += 3;
      while (i < value.length && isB64UrlCode(value.charCodeAt(i))) i++;
      if (value[i] === ".") {
        const dot1 = i++;
        const seg2Start = i;
        while (i < value.length && isB64UrlCode(value.charCodeAt(i))) i++;
        if (i > seg2Start && value[i] === ".") {
          i++;
          while (i < value.length && isB64UrlCode(value.charCodeAt(i))) i++;
          out += REDACTED;
          continue;
        }
        // Two segments only: not a JWT. Emit through the first dot and rescan.
        out += value.slice(start, dot1 + 1);
        i = dot1 + 1;
        continue;
      }
      out += value.slice(start, i);
      continue;
    }
    out += value[i++];
  }
  return out;
}

/** Without quoted text: Node.js quotes a refused header value or a JSON body, which can hold a token. */
function maskQuotes(message: string): string {
  return message.replace(/"[^"]*"/g, '"…"');
}

/** `err`, or a copy without the text that its message quotes. */
function maskedCause(err: unknown): unknown {
  if (!(err instanceof Error)) return err;
  const message = maskQuotes(err.message);
  if (message === err.message) return err;
  const Kind = [SyntaxError, TypeError].find((kind) => err instanceof kind) ?? Error;
  return new Kind(message);
}

/**
 * Why a `fetch` failed, for an error message. Node.js says only "fetch failed"
 * and keeps the reason (a refused connection, a bad certificate) in `cause`; a
 * host with several addresses gives a cause with a `code` and no message.
 */
export function failureReason(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  const message = maskQuotes(err.message);
  const cause = (err as { cause?: { message?: unknown; code?: unknown } | null }).cause;
  const detail = cause?.message ? String(cause.message) : "";
  const code = cause?.code && !detail.includes(String(cause.code)) ? String(cause.code) : "";
  const reason = detail && code ? `${detail} (${code})` : detail || code;
  return reason ? `${message}: ${reason}` : message;
}

/**
 * Base class for all Hearth SDK errors.
 *
 * JWT-shaped substrings in the message are replaced with `[redacted]`.
 */
export class HearthSdkError extends Error {
  /** The network or parse error behind it, when there is one. Text that its message quotes is left out. */
  public readonly cause?: unknown;

  constructor(message: string, cause?: unknown) {
    super(redactTokens(message));
    this.name = this.constructor.name;
    if (cause !== undefined) this.cause = maskedCause(cause);
  }
}

/**
 * Base class for every token verification failure: expired, not yet valid,
 * bad signature or structure, wrong issuer, wrong audience. Catch this to
 * handle all of them at once.
 */
export class TokenVerificationError extends HearthSdkError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
  }
}

/** Thrown when the client is misconfigured (missing baseUrl, realmId, etc.). */
export class ConfigurationError extends HearthSdkError {
  constructor(message: string) {
    super(message);
  }
}

/**
 * Thrown when the OIDC discovery document cannot be fetched or parsed. This
 * SDK is discovery-driven, so a misconfigured issuer — whose discovery
 * document advertises a different `issuer` than the one configured (OIDC
 * Discovery 4.3) — surfaces here, before the token's own `iss` is read.
 */
export class DiscoveryError extends HearthSdkError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
  }
}

/** Thrown when fetching or parsing the JWKS document fails. */
export class JWKSFetchError extends HearthSdkError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
  }
}

/** Thrown when a token's `exp` claim is in the past. */
export class TokenExpiredError extends TokenVerificationError {
  constructor(
    public readonly expiredAt: Date,
    message = `Token expired at ${expiredAt.toISOString()}`,
  ) {
    super(message);
  }
}

/** Thrown when a token's `nbf` claim is in the future. */
export class TokenNotYetValidError extends TokenVerificationError {
  constructor(
    public readonly notBefore: Date,
    message = `Token not yet valid until ${notBefore.toISOString()}`,
  ) {
    super(message);
  }
}

/** Thrown when a token fails signature or structural validation. */
export class TokenInvalidError extends TokenVerificationError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
  }
}

/**
 * Thrown when the token's `iss` claim does not match the expected issuer.
 * Because this SDK is discovery-driven, a misconfigured issuer is reported as
 * {@link DiscoveryError} first; this is reached when discovery succeeds but the
 * token's own `iss` still differs.
 */
export class TokenIssuerError extends TokenVerificationError {
  constructor(
    public readonly expected: string,
    public readonly actual: string,
    message = `Token issuer mismatch: expected "${expected}", got "${actual}"`,
  ) {
    super(message);
  }
}

/** Thrown when the token's `aud` claim does not include the expected audience. */
export class TokenAudienceError extends TokenVerificationError {
  constructor(
    public readonly expected: string,
    public readonly actual: string[],
    message = `Token audience mismatch: expected "${expected}", got [${actual.join(", ")}]`,
  ) {
    super(message);
  }
}

/**
 * Thrown when Hearth issues no tokens because the user must first complete
 * actions, such as verifying the email address; today that is a magic-link
 * exchange. A login leads the user through them: Hearth shows their pages
 * during `/authorize`. A refresh fails with `invalid_grant` instead.
 */
export class RequiredActionError extends HearthSdkError {
  constructor(
    /** Pending action names (e.g. `["VERIFY_EMAIL"]`). */
    public readonly requiredActions: string[],
    message = `Required actions pending: ${requiredActions.join(", ")}`,
  ) {
    super(message);
  }
}

/** The error for a refusal with pending actions; `undefined` for any other error body. */
export function requiredActionError(body: unknown): RequiredActionError | undefined {
  const { error, actions } = (body ?? {}) as { error?: unknown; actions?: unknown };
  if (error !== "required_actions_pending") return undefined;
  return new RequiredActionError(Array.isArray(actions) ? actions.map(String) : []);
}

/** Thrown when a token introspection request fails or returns inactive. */
export class IntrospectionError extends HearthSdkError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
  }
}

/**
 * Thrown when an OAuth 2.0 token-endpoint request (code exchange, client credentials,
 * device flow, magic-link, etc.) returns a non-2xx HTTP response, an answer that
 * the SDK cannot use (`errorCode` `"invalid_response"`), or none.
 */
export class OAuthFlowError extends HearthSdkError {
  constructor(
    /** HTTP status code returned by the server; 0 for network-level failures. */
    public readonly statusCode: number,
    /** OAuth error code from the response body, or a summary message. */
    public readonly errorCode: string,
    message = `OAuth flow error ${statusCode}: ${errorCode}`,
    cause?: unknown,
  ) {
    super(message, cause);
  }
}

/**
 * Thrown when the `mode` field echoed in an introspection response does not
 * match the SDK's configured `expectedMode`.
 *
 * Per HEA-923 design constraint: mode must be validated explicitly; the SDK
 * MUST NOT silently tolerate a server returning a different mode than the one
 * configured for the resource server.
 */
export class AuthorizationModeMismatchError extends HearthSdkError {
  constructor(
    public readonly expected: string,
    public readonly actual: string,
    message = `Authorization mode mismatch: expected "${expected}", got "${actual}"`,
  ) {
    super(message);
  }
}
