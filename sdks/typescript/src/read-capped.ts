/**
 * Read an HTTP response body into memory with a hard size cap.
 *
 * A `Content-Length` header can lie or be absent, so the body is read as a
 * stream and the running total is checked after every chunk; the stream is
 * cancelled as soon as the cap is passed. Used for the OIDC discovery document
 * and the JWKS, so a malfunctioning or hostile metadata endpoint cannot
 * exhaust the client's memory.
 */

/** Hard cap (1 MiB) on a discovery or JWKS response body. */
export const MAX_METADATA_BYTES = 1 << 20;

export class ResponseTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`response body exceeds ${maxBytes} bytes`);
    this.name = "ResponseTooLargeError";
  }
}

export async function readJsonCapped(
  resp: Response,
  maxBytes: number = MAX_METADATA_BYTES,
): Promise<unknown> {
  return JSON.parse(await readTextCapped(resp, maxBytes)) as unknown;
}

async function readTextCapped(resp: Response, maxBytes: number): Promise<string> {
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
        await reader.cancel();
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
