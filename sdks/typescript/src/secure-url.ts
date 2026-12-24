import { ConfigurationError } from "./errors.js";

/** `localhost`, `127.0.0.0/8` and `::1` all reach the local loopback. */
export function isLoopbackHost(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname === "::1" ||
    hostname === "[::1]" ||
    /^127(?:\.\d{1,3}){3}$/.test(hostname)
  );
}

/**
 * Refuse a URL the SDK would send credentials or tokens to unless it is safe:
 * `https` to any host, or plaintext `http` only to a loopback host. Any other
 * scheme (e.g. `ftp:`) or a URL with no host is rejected. This runs at
 * construction so a misconfigured endpoint fails before the first request.
 */
export function requireSecureUrl(raw: string, label: string): void {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new ConfigurationError(`${label} "${raw}" is not a valid URL`);
  }
  if (!u.hostname) {
    throw new ConfigurationError(`${label} "${raw}" has no host`);
  }
  if (u.protocol === "https:") return;
  if (u.protocol === "http:" && isLoopbackHost(u.hostname)) return;
  throw new ConfigurationError(
    `${label} "${raw}" must use https; plaintext http is allowed only for a loopback host`,
  );
}
