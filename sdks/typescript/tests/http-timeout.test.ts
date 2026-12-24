/** Every HTTP call has a time limit. Spec: sdk-support-contract, "SDK client configuration". */
import { afterEach, expect, it, vi } from "vitest";
import { AdminClient } from "../src/admin.js";
import { HearthApiClient } from "../src/client.js";

/** A server that accepts each request and never answers. */
const silentFetch = (_url: unknown, init?: RequestInit) =>
  new Promise<Response>((_resolve, reject) => {
    init?.signal?.addEventListener("abort", () => reject(init.signal?.reason as Error));
  });

const BASE = "https://auth.example.com";
const api = new HearthApiClient({ baseUrl: BASE, realmId: "r1", httpTimeout: 20 });
const calls: Record<string, () => Promise<unknown>> = {
  refreshTokens: () => api.refreshTokens("spa", "rt"),
  userinfo: () => api.userinfo("at"),
  permissions: () => api.permissions("at"),
  jwks: () => api.jwks(),
  discovery: () => api.discovery(),
  "admin() of the client": () =>
    api.admin("at", "11111111-1111-1111-1111-111111111111").getUser("u1"),
  AdminClient: () =>
    new AdminClient(BASE, "11111111-1111-1111-1111-111111111111", "at", 20).listUsers(),
};

afterEach(() => vi.unstubAllGlobals());

it.each(Object.keys(calls))(
  "%s ends when the server does not answer",
  async (name) => {
    vi.stubGlobal("fetch", vi.fn(silentFetch));
    await expect(calls[name]()).rejects.toMatchObject({ name: "TimeoutError" });
  },
  1_000,
);

it("the default limit is 10 s", async () => {
  const limit = vi.spyOn(AbortSignal, "timeout").mockReturnValue(AbortSignal.abort());
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => Response.json({ items: [] })),
  );
  await new HearthApiClient({ baseUrl: BASE, realmId: "r1" }).jwks();
  await new AdminClient(BASE, "11111111-1111-1111-1111-111111111111", "at").listUsers();
  await HearthApiClient.bootstrap(BASE);
  expect(limit.mock.calls).toEqual([[10_000], [10_000], [10_000]]);
  limit.mockRestore();
});

it("an error page that is not JSON is still a HearthError", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>", { status: 502 })));
  await expect(api.refreshTokens("spa", "rt")).rejects.toMatchObject({
    name: "HearthError",
    status: 502,
  });
});
