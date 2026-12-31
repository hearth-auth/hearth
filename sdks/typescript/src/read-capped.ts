/**
 * Read an HTTP response body into memory with a hard size cap.
 *
 * A `Content-Length` header can lie or be absent, so the body is read as a
 * stream and the running total is checked after every chunk; the stream is
 * cancelled as soon as the cap is passed. Used for every answer the SDK reads,
 * so a malfunctioning or hostile endpoint cannot exhaust the client's memory.
 */

import type { TokenResponse } from "./types.js";

/** Hard cap (1 MiB) on a response body. */
export const MAX_ANSWER_BYTES = 1 << 20;

export class ResponseTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`response body exceeds ${maxBytes} bytes`);
    this.name = "ResponseTooLargeError";
  }
}

export async function readJsonCapped(
  resp: Response,
  maxBytes: number = MAX_ANSWER_BYTES,
): Promise<unknown> {
  return JSON.parse(await readTextCapped(resp, maxBytes)) as unknown;
}

/** Whether a token answer holds an access token: without one, nobody is signed in. */
export function hasAccessToken(answer: unknown): answer is TokenResponse {
  const token = (answer as Partial<TokenResponse> | null)?.access_token;
  return typeof token === "string" && token !== "";
}

const RBAC_LISTS = ["roles", "groups", "permissions"] as const;

/**
 * The RBAC fields of `answer` that are not lists. `includes()` on a string
 * matches a part of it, so such a field could read as a grant.
 */
export function brokenLists(answer: unknown): string[] {
  const fields = (answer ?? {}) as Record<string, unknown>;
  return RBAC_LISTS.filter((name) => !Array.isArray(fields[name]));
}

export async function readTextCapped(
  resp: Response,
  maxBytes: number = MAX_ANSWER_BYTES,
): Promise<string> {
  const stream = resp.body;
  if (!stream) {
    // No readable stream on this runtime: the whole body is buffered before the
    // cap can be applied, so this path only guards against using an oversized body.
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (buf.byteLength > maxBytes) throw new ResponseTooLargeError(maxBytes);
    return new TextDecoder().decode(buf);
  }

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        // Not awaited: on a cloned response it settles only when both copies end.
        reader.cancel().catch(() => {});
        throw new ResponseTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}
