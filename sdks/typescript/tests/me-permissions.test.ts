/**
 * HearthApiClient.permissions() addresses the realm by name under the issuer.
 * The realm is in the path and no X-Realm-ID header is sent. If the call were
 * moved back to the host root (this.baseUrl), the asserted URL loses
 * /realms/realm_test and this test goes red.
 */

import { describe, it, expect, vi, afterEach } from "vitest";
import { HearthApiClient } from "../src/client.js";

function makeClient(): HearthApiClient {
  return new HearthApiClient({
    baseUrl: "https://auth.example.com",
    realmId: "realm_test",
  });
}

describe("HearthApiClient.permissions()", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("GETs {issuer}/v1/me/permissions with the bearer token and no X-Realm-ID", async () => {
    const body = { roles: ["admin"], groups: ["eng"], permissions: ["docs.write"], scope: "x" };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(body)));
    const client = makeClient();

    const res = await client.permissions("bearer-token");

    const [url, init] = vi.mocked(fetch).mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://auth.example.com/realms/realm_test/v1/me/permissions");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer bearer-token");
    expect((init.headers as Record<string, string>)["X-Realm-ID"]).toBeUndefined();
    expect(res.permissions).toEqual(["docs.write"]);
  });
});
