/**
 * An error says why a request failed, and keeps the original error as its
 * `cause` (openspec/specs/sdk-support-contract/spec.md, "Error messages and
 * causes"). An answer that the SDK cannot use is an error too.
 */
import { inspect } from "node:util";
import { createServer, type AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AdminClient } from "../src/admin.js";
import { Claims } from "../src/claims.js";
import { HearthApiClient, HearthError } from "../src/client.js";
import {
  DiscoveryError,
  IntrospectionError,
  JWKSFetchError,
  OAuthFlowError,
  TokenInvalidError,
} from "../src/errors.js";
import { HearthClient } from "../src/hearth-client.js";
import { IntrospectionClient } from "../src/introspection-client.js";
import { JwksClient } from "../src/jwks-client.js";

const REALM = "11111111-1111-1111-1111-111111111111";
const JWT = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1c2VyMSJ9.c2lnbmF0dXJl";

async function rejection(promise: Promise<unknown>): Promise<Error & { cause?: unknown }> {
  try {
    await promise;
  } catch (err) {
    return err as Error;
  }
  throw new Error("expected the promise to reject");
}

/** The address of a server that is down. */
async function deadServer(): Promise<string> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return `http://127.0.0.1:${port}`;
}

/** `fetch` answers discovery, and fails every other request with `failure`. */
function failWith(failure: Error) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const [issuer, doc] = String(url).split("/.well-known/openid-configuration");
      if (doc === undefined) throw failure;
      return Response.json({
        issuer,
        jwks_uri: `${issuer}/jwks`,
        token_endpoint: `${issuer}/token`,
      });
    }),
  );
}

function introspectionClient(url: string) {
  return new IntrospectionClient({
    introspectionEndpoint: url,
    clientId: "c",
    clientSecret: "s",
  });
}

afterEach(() => vi.unstubAllGlobals());

describe("a server that refuses the connection", () => {
  it.each([
    [DiscoveryError, (url: string) => new HearthClient({ issuerUrl: url }).discover()],
    [JWKSFetchError, (url: string) => new JwksClient({ jwksUri: url }).fetchKeys()],
    [IntrospectionError, (url: string) => introspectionClient(url).introspect("t")],
  ])("%o names the reason, and its cause is the error of fetch", async (type, call) => {
    const err = await rejection(call(await deadServer()));
    expect(err).toBeInstanceOf(type);
    expect(err.message).toContain("ECONNREFUSED");
    expect(err.cause).toBeInstanceOf(TypeError);
  });

  it.each([
    ["HearthApiClient", (url: string) => new HearthApiClient({ baseUrl: url }).jwks()],
    ["HearthApiClient.bootstrap", (url: string) => HearthApiClient.bootstrap(url)],
    ["AdminClient", (url: string) => new AdminClient(url, REALM, "at").listUsers()],
  ])("%s still throws a TypeError, with the reason", async (_name, call) => {
    const err = await rejection(call(await deadServer()));
    expect(err).toBeInstanceOf(TypeError);
    expect(err.message).toMatch(/^fetch failed: .*ECONNREFUSED/);
    expect(err.cause).toMatchObject({ code: "ECONNREFUSED" });
  });
});

describe("the reason in the message", () => {
  const client = new HearthClient({ issuerUrl: "https://auth.example.com", clientId: "c" });
  const fail = (cause?: unknown) =>
    Object.assign(new TypeError("fetch failed"), cause === undefined ? {} : { cause });

  it.each([
    [
      "an untrusted certificate",
      fail(Object.assign(new Error("self-signed certificate"), { code: "DEPTH_ZERO" })),
      "fetch failed: self-signed certificate (DEPTH_ZERO)",
    ],
    [
      "a host with two addresses",
      fail(Object.assign(new AggregateError([]), { code: "ECONNREFUSED" })),
      "fetch failed: ECONNREFUSED",
    ],
    ["a browser, which gives none", fail(), "failed: fetch failed"],
  ])("%s", async (_name, failure, text) => {
    failWith(failure);
    const err = await rejection(client.refreshTokens("rt"));
    expect(err).toBeInstanceOf(OAuthFlowError);
    expect(err.message.endsWith(text)).toBe(true);
    expect(err.cause).toBe(failure);
  });

  it("does not repeat a header value that fetch refused", async () => {
    // Node quotes the whole value: `Headers.append: "Bearer …" is an invalid header value.`
    const token = "eyJhbGci\nOiJFZERTQSJ9.eyJzdWIi.c2ln";
    const server = await deadServer();
    failWith(await rejection(fetch(server, { headers: { Authorization: `Bearer ${token}` } })));
    const err = await rejection(client.refreshTokens(token));
    expect(err.message).toContain("invalid header value");
    expect(inspect(err)).not.toContain("OiJFZERTQSJ9");
    vi.unstubAllGlobals();
    const lower = await rejection(new HearthApiClient({ baseUrl: server }).userinfo(token));
    expect(lower.message).toContain("invalid header value");
    expect(inspect(lower)).not.toContain("OiJFZERTQSJ9");
  });

  it.each(["eyJhbGci.secret.x", '{"a":"secret","b":x}'])("does not repeat %s", async (body) => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(body)),
    );
    const err = await rejection(introspectionClient("https://auth.example.com/i").introspect("t"));
    expect(err.cause).toBeInstanceOf(SyntaxError);
    expect(inspect(err)).not.toContain("secret");
  });

  it("DiscoveryError keeps the parse error itself", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("<html>")),
    );
    const url = "https://auth.example.com";
    const err = await rejection(new HearthClient({ issuerUrl: url }).discover());
    expect(err.cause).toBeInstanceOf(SyntaxError);
  });

  it("Claims.decode keeps the parse error", () => {
    let err: unknown;
    try {
      Claims.decode("nonsense");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(TokenInvalidError);
    expect((err as TokenInvalidError).cause).toBeInstanceOf(Error);
  });
});

describe("HearthError", () => {
  it("redacts a token that the server repeats", () => {
    const err = new HearthError(400, { error: `bad token ${JWT}` });
    expect(err.message).toBe('Hearth API error 400: {"error":"bad token [redacted]"}');
    expect(err.body).toEqual({ error: `bad token ${JWT}` });
  });
});

describe("the lower-level clients refuse a 2xx answer they cannot use", () => {
  const answer = (body: string) =>
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(body, { headers: { "Content-Type": "application/json" } })),
    );
  const api = new HearthApiClient({ baseUrl: "https://auth.example.com/realms/r" });
  const admin = new AdminClient("https://auth.example.com", REALM, "at");
  const introspection = introspectionClient("https://auth.example.com/introspect");

  it("a token answer without an access token", async () => {
    answer("{}");
    const code = { clientId: "c", code: "x", redirectUri: "y" };
    await expect(api.refreshTokens("c", "rt")).rejects.toThrow(/access_token/);
    await expect(api.exchangeCode(code)).rejects.toThrow(/access_token/);
  });

  it("permissions that are not lists", async () => {
    answer('{"roles":[],"groups":[],"permissions":"no-write-access"}');
    await expect(api.permissions("at")).rejects.toThrow(/permissions/);
  });

  it("introspected permissions that are not lists count as absent", async () => {
    answer('{"active":true,"roles":"admin","permissions":"no-write-access","groups":["g"]}');
    expect(await introspection.introspect("t")).toEqual({ active: true, groups: ["g"] });
  });

  it("an answer over 1 MiB", async () => {
    answer(JSON.stringify({ active: true, items: ["a".repeat(1 << 20)] }));
    await expect(api.discovery()).rejects.toThrow(/exceeds/);
    await expect(introspection.introspect("t")).rejects.toBeInstanceOf(IntrospectionError);
  });

  it("an admin page over 16 MiB, but not one over 1 MiB", async () => {
    answer(JSON.stringify({ items: ["a".repeat(1 << 20)] }));
    expect((await admin.listUsers()).items).toHaveLength(1);
    answer(JSON.stringify({ items: ["a".repeat(16 << 20)] }));
    await expect(admin.listUsers()).rejects.toThrow(/exceeds/);
  });
});
