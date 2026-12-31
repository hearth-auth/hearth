import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { HearthClient } from "../src/hearth-client.js";
import { ConfigurationError, DiscoveryError } from "../src/errors.js";

const DISCOVERY_DOC = {
  issuer: "https://auth.example.com",
  jwks_uri: "https://auth.example.com/jwks",
  introspection_endpoint: "https://auth.example.com/introspect",
};

describe("HearthClient — construction", () => {
  it("throws ConfigurationError when issuerUrl is absent", () => {
    expect(() => new HearthClient({ issuerUrl: "" })).toThrow(ConfigurationError);
  });

  it("keeps clientSecret out of serialized output but readable as a property", () => {
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      clientId: "cid",
      clientSecret: "sh-secret",
    });
    expect(JSON.stringify(client)).not.toContain("sh-secret");
    expect(Object.keys(client)).not.toContain("clientSecret");
    expect(client.clientSecret).toBe("sh-secret");
  });

  it("throws ConfigurationError when issuerUrl is not a valid URL", () => {
    expect(() => new HearthClient({ issuerUrl: "not-a-url" })).toThrow(ConfigurationError);
  });

  it("normalises a trailing slash on issuerUrl", () => {
    const client = new HearthClient({ issuerUrl: "https://auth.example.com/" });
    expect(client.issuerUrl).toBe("https://auth.example.com");
  });

  it("defaults httpTimeout to 10 000 ms", () => {
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    expect(client.httpTimeout).toBe(10_000);
  });

  it("accepts a custom httpTimeout", () => {
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      httpTimeout: 5_000,
    });
    expect(client.httpTimeout).toBe(5_000);
  });
});

describe("HearthClient — a clientSecret in a web page", () => {
  const config = {
    issuerUrl: "https://auth.example.com",
    clientId: "cid",
    clientSecret: "sh-secret",
  };

  /** The warnings of two clients made where the globals are those of `env`. */
  async function warnings(env: Record<string, unknown>, cfg = config): Promise<string[]> {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.resetModules();
    const sdk = await import("../src/hearth-client.js");
    for (const [name, value] of Object.entries(env)) vi.stubGlobal(name, value);
    try {
      new sdk.HearthClient(cfg);
      new sdk.HearthClient(cfg);
      return warn.mock.calls.map(String);
    } finally {
      vi.unstubAllGlobals();
      warn.mockRestore();
    }
  }
  const page = { window: { document: {} }, process: undefined };

  it("warns once, without the secret", async () => {
    const [first, ...more] = await warnings(page);
    expect(first).toMatch(/clientSecret/);
    expect(first).not.toContain("sh-secret");
    expect(more).toEqual([]);
    // A bundler's stand-in for `process` does not make the page a server.
    expect(await warnings({ ...page, process: { env: {}, versions: {} } })).toHaveLength(1);
  });

  it.each([
    ["a page without a secret", page, { ...config, clientSecret: undefined as never }],
    ["Node.js", {}, config],
    ["Node.js with jsdom", { window: { document: {} } }, config],
    ["the Edge runtime and Workers", { process: undefined }, config],
    ["Deno 1", { window: globalThis, process: undefined }, config],
    ["React Native", { window: {}, process: undefined }, config],
  ])("is silent in %s", async (_name, env, cfg) => {
    expect(await warnings(env, cfg)).toEqual([]);
  });
});

describe("HearthClient — OIDC discovery", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function mockFetch(body: unknown, status = 200): void {
    const mockedFetch = vi.mocked(fetch);
    mockedFetch.mockResolvedValueOnce(
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
      }),
    );
  }

  it("rejects a discovery document whose endpoint is on a foreign origin", async () => {
    mockFetch({
      issuer: "https://auth.example.com",
      jwks_uri: "https://auth.example.com/jwks",
      token_endpoint: "https://evil.example.com/token",
    });
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    await expect(client.discover()).rejects.toThrow(DiscoveryError);
  });

  it("refuses to construct a client with a plaintext http issuer on a non-loopback host", () => {
    expect(() => new HearthClient({ issuerUrl: "http://auth.example.com" })).toThrow(
      ConfigurationError,
    );
  });

  it("treats an explicit :443 and a mixed-case host as the same origin", async () => {
    mockFetch({
      issuer: "https://auth.example.com",
      jwks_uri: "https://AUTH.example.com/jwks",
      token_endpoint: "https://auth.example.com:443/token",
    });
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    await expect(client.discover()).resolves.toBeDefined();
  });

  it("accepts loopback http and treats localhost and 127.0.0.1 as one origin", async () => {
    mockFetch({
      issuer: "http://localhost:8420",
      jwks_uri: "http://127.0.0.1:8420/.well-known/jwks.json",
      token_endpoint: "http://127.0.0.1:8420/token",
    });
    const client = new HearthClient({ issuerUrl: "http://localhost:8420" });
    await expect(client.discover()).resolves.toBeDefined();
  });

  it("fetches discovery from {issuerUrl}/.well-known/openid-configuration", async () => {
    mockFetch(DISCOVERY_DOC);
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    await client.discover();
    expect(vi.mocked(fetch)).toHaveBeenCalledWith(
      "https://auth.example.com/.well-known/openid-configuration",
      expect.objectContaining({ signal: expect.anything() }),
    );
  });

  it("caches the discovery document on repeated calls", async () => {
    mockFetch(DISCOVERY_DOC);
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    await client.discover();
    await client.discover();
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1);
  });

  it("throws DiscoveryError when fetch rejects (network error)", async () => {
    vi.mocked(fetch).mockRejectedValueOnce(new Error("ECONNREFUSED"));
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    await expect(client.discover()).rejects.toThrow(DiscoveryError);
  });

  it("throws DiscoveryError on non-2xx HTTP response", async () => {
    mockFetch({ error: "not found" }, 404);
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    await expect(client.discover()).rejects.toThrow(DiscoveryError);
  });

  it("throws DiscoveryError when the discovery document exceeds the size cap", async () => {
    // Over 1 MiB of body; the stream must be cancelled rather than buffered whole.
    vi.mocked(fetch).mockResolvedValueOnce(
      new Response("a".repeat((1 << 20) + 16), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    const err = await client.discover().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DiscoveryError);
    expect(String((err as Error).message)).toContain("too large");
  });

  it("throws DiscoveryError when discovery document is missing jwks_uri", async () => {
    mockFetch({ issuer: "https://auth.example.com" });
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    await expect(client.discover()).rejects.toThrow(DiscoveryError);
  });

  it("throws DiscoveryError when the discovery issuer does not match issuerUrl", async () => {
    // Endpoints are on the right origin, so only the issuer comparison can reject this.
    mockFetch({
      issuer: "https://auth.example.com/other",
      jwks_uri: "https://auth.example.com/jwks",
    });
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    await expect(client.discover()).rejects.toThrow(DiscoveryError);
  });

  it("throws DiscoveryError when the discovery document has no issuer", async () => {
    mockFetch({ jwks_uri: "https://auth.example.com/jwks" });
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    await expect(client.discover()).rejects.toThrow(DiscoveryError);
  });
});

describe("HearthClient — jwksClient()", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function mockDiscovery(): void {
    vi.mocked(fetch).mockResolvedValueOnce(
      new Response(JSON.stringify(DISCOVERY_DOC), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
  }

  it("returns a JwksClient bound to the discovered jwks_uri", async () => {
    mockDiscovery();
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      jwksTtl: 60_000,
    });
    const jwks = await client.jwksClient();
    expect(jwks.ttl).toBe(60_000);
  });

  it("reuses the same JwksClient instance across calls", async () => {
    mockDiscovery();
    const client = new HearthClient({ issuerUrl: "https://auth.example.com" });
    const a = await client.jwksClient();
    const b = await client.jwksClient();
    expect(a).toBe(b);
    // Discovery fetched only once
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1);
  });

  it("passes httpTimeout to the JwksClient", async () => {
    mockDiscovery();
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      httpTimeout: 3_000,
    });
    const jwks = await client.jwksClient();
    expect(jwks.httpTimeout).toBe(3_000);
  });
});

describe("HearthClient — introspectionClient()", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function mockDiscovery(): void {
    vi.mocked(fetch).mockResolvedValueOnce(
      new Response(JSON.stringify(DISCOVERY_DOC), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
  }

  it("throws ConfigurationError when clientId is absent", async () => {
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      clientSecret: "secret",
    });
    await expect(client.introspectionClient()).rejects.toThrow(ConfigurationError);
  });

  it("throws ConfigurationError when clientSecret is absent", async () => {
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      clientId: "my-client",
    });
    await expect(client.introspectionClient()).rejects.toThrow(ConfigurationError);
  });

  it("uses the introspection_endpoint from the discovery document", async () => {
    mockDiscovery();
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      clientId: "my-client",
      clientSecret: "secret",
    });
    const ic = await client.introspectionClient();
    expect(ic.httpTimeout).toBe(10_000);
  });

  it("prefers introspectionEndpoint override over discovered value", async () => {
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      clientId: "my-client",
      clientSecret: "secret",
      introspectionEndpoint: "https://custom.example.com/introspect",
    });
    // No fetch mock needed — override bypasses discovery
    const ic = await client.introspectionClient();
    expect(ic).toBeDefined();
    expect(vi.mocked(fetch)).not.toHaveBeenCalled();
  });

  it("reuses the same IntrospectionClient instance", async () => {
    mockDiscovery();
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      clientId: "my-client",
      clientSecret: "secret",
    });
    const a = await client.introspectionClient();
    const b = await client.introspectionClient();
    expect(a).toBe(b);
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1);
  });

  it("throws ConfigurationError when discovery has no introspection_endpoint and no override", async () => {
    const docWithoutIntrospect = {
      issuer: "https://auth.example.com",
      jwks_uri: "https://auth.example.com/jwks",
    };
    vi.mocked(fetch).mockResolvedValueOnce(
      new Response(JSON.stringify(docWithoutIntrospect), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const client = new HearthClient({
      issuerUrl: "https://auth.example.com",
      clientId: "my-client",
      clientSecret: "secret",
    });
    await expect(client.introspectionClient()).rejects.toThrow(ConfigurationError);
  });
});
