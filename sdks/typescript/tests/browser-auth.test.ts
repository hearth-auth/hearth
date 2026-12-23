// @vitest-environment jsdom
/**
 * createHearthAuth token storage. Spec: sdk-support-contract, "Browser login
 * flow" — scenarios "Custom storage" and "The refresh token is not kept in
 * `localStorage`".
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { HearthApiClient } from "../src/client.js";
import { HearthError } from "../src/client.js";
import { createHearthAuth, type AuthConfig, type TokenStorage } from "../src/browser-auth.js";
import type { TokenResponse } from "../src/types.js";

const TOKENS: TokenResponse = {
  access_token: "access-1",
  token_type: "Bearer",
  expires_in: 3600,
  refresh_token: "refresh-1",
  id_token: "id-1",
} as TokenResponse;

/** The HearthApiClient surface createHearthAuth uses, answered from memory. */
function stubClient(): HearthApiClient {
  return {
    // The document at the server root: its endpoints need an X-Realm-ID header,
    // which a browser navigation cannot send.
    discovery: vi.fn(async () => ({
      authorization_endpoint: "https://hearth.example.com/authorize",
      end_session_endpoint: "https://hearth.example.com/end_session",
    })),
    handleCallback: vi.fn(async () => TOKENS),
    refreshTokens: vi.fn(async () => ({ ...TOKENS, access_token: "access-2" })),
  } as unknown as HearthApiClient;
}

const CONFIG: AuthConfig = {
  clientId: "spa",
  redirectUri: "https://app.example.com/callback",
  hearthUrl: "https://hearth.example.com",
  realmSlug: "demo",
};

const REALM_URL = "https://hearth.example.com/realms/demo";

async function serveRealmDiscovery(url: unknown): Promise<Response> {
  if (url !== `${REALM_URL}/.well-known/openid-configuration`) throw new Error(`fetched ${url}`);
  return Response.json({
    authorization_endpoint: `${REALM_URL}/authorize`,
    end_session_endpoint: `${REALM_URL}/end_session`,
  });
}

/** A Map-backed custom store that records every key written. */
function memoryStore(): TokenStorage & { data: Map<string, string>; written: string[] } {
  const data = new Map<string, string>();
  const written: string[] = [];
  return {
    data,
    written,
    getItem: (k) => data.get(k) ?? null,
    setItem: (k, v) => {
      written.push(k);
      data.set(k, v);
    },
    removeItem: (k) => {
      data.delete(k);
    },
  };
}

/** Run startLogin then handleCallback with the state startLogin stored. */
async function signIn(auth: ReturnType<typeof createHearthAuth>, readState: () => string | null) {
  await auth.startLogin();
  await auth.handleCallback("code-1", readState() ?? "");
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  vi.stubGlobal("fetch", vi.fn(serveRealmDiscovery));
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("createHearthAuth — default storage", () => {
  it("keeps no token in localStorage; its state lives in sessionStorage", async () => {
    const auth = createHearthAuth(stubClient(), CONFIG);
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));

    expect(localStorage.length).toBe(0);
    expect(sessionStorage.getItem("hearth_refresh_token")).toBe("refresh-1");
    expect(sessionStorage.getItem("hearth_id_token")).toBe("id-1");
    expect(auth.getAccessToken()).toBe("access-1");
    expect(auth.getRefreshToken()).toBe("refresh-1");
    expect(auth.getIdToken()).toBe("id-1");
    expect(auth.isAuthenticated()).toBe(true);
  });

  it("removes the tokens an older SDK left in localStorage", () => {
    localStorage.setItem("hearth_refresh_token", "old-refresh");
    localStorage.setItem("hearth_id_token", "old-id");
    localStorage.setItem("unrelated", "keep");

    createHearthAuth(stubClient(), CONFIG);

    expect(localStorage.getItem("hearth_refresh_token")).toBeNull();
    expect(localStorage.getItem("hearth_id_token")).toBeNull();
    expect(localStorage.getItem("unrelated")).toBe("keep");
  });

  it("clearTokens empties the store", async () => {
    const auth = createHearthAuth(stubClient(), CONFIG);
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    auth.clearTokens();
    expect(auth.getAccessToken()).toBeNull();
    expect(auth.getRefreshToken()).toBeNull();
    expect(sessionStorage.getItem("hearth_refresh_token")).toBeNull();
    expect(auth.isAuthenticated()).toBe(false);
  });
});

describe("createHearthAuth — storage option", () => {
  it("keeps its state in a custom store under the configured prefix", async () => {
    const store = memoryStore();
    const auth = createHearthAuth(stubClient(), {
      ...CONFIG,
      storage: store,
      storageKeyPrefix: "myapp_",
    });
    await signIn(auth, () => store.getItem("myapp_oauth_state"));

    expect(store.written.length).toBeGreaterThan(0);
    expect(store.written.every((k) => k.startsWith("myapp_"))).toBe(true);
    expect(store.getItem("myapp_refresh_token")).toBe("refresh-1");
    expect(sessionStorage.length).toBe(0);
    expect(localStorage.length).toBe(0);
    expect(auth.getRefreshToken()).toBe("refresh-1");
  });

  it('"memory" writes nothing to web storage', async () => {
    const auth = createHearthAuth(stubClient(), { ...CONFIG, storage: "memory" });
    await auth.startLogin();
    // The state lives in the instance; read it back the way the app would see
    // it on the callback: through the same auth object.
    expect(sessionStorage.length).toBe(0);
    expect(localStorage.length).toBe(0);
  });

  it('"localStorage" is an explicit opt-in and keeps its own keys at init', async () => {
    const auth = createHearthAuth(stubClient(), { ...CONFIG, storage: "localStorage" });
    await signIn(auth, () => localStorage.getItem("hearth_oauth_state"));
    expect(localStorage.getItem("hearth_refresh_token")).toBe("refresh-1");
    expect(sessionStorage.length).toBe(0);

    const again = createHearthAuth(stubClient(), { ...CONFIG, storage: "localStorage" });
    expect(again.getRefreshToken()).toBe("refresh-1");
  });

  it("refuses a state mismatch", async () => {
    const auth = createHearthAuth(stubClient(), CONFIG);
    await auth.startLogin();
    await expect(auth.handleCallback("code-1", "forged-state")).rejects.toThrow(/state/i);
  });
});

describe("createHearthAuth — token getters live on the auth object", () => {
  it("keeps separate instances apart", async () => {
    const a = memoryStore();
    const b = memoryStore();
    const authA = createHearthAuth(stubClient(), { ...CONFIG, storage: a });
    const authB = createHearthAuth(stubClient(), { ...CONFIG, storage: b });
    await signIn(authA, () => a.getItem("hearth_oauth_state"));

    expect(authA.getAccessToken()).toBe("access-1");
    expect(authB.getAccessToken()).toBeNull();
    expect(authB.getRefreshToken()).toBeNull();
  });

  it("refreshAccessToken uses the stored refresh token", async () => {
    const client = stubClient();
    const auth = createHearthAuth(client, CONFIG);
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    await auth.refreshAccessToken();
    expect(client.refreshTokens).toHaveBeenCalledWith("spa", "refresh-1");
    expect(auth.getAccessToken()).toBe("access-2");
  });
});

/**
 * Spec: sdk-support-contract, "Browser login flow" — scenario "Two refresh
 * calls at the same time". Hearth rotates the refresh token on each use and
 * revokes the token family when a rotated token comes back, so two parallel
 * requests with one token sign the user out. React's StrictMode runs a
 * session-restore effect twice, which made exactly that happen on each load.
 */
describe("createHearthAuth — one refresh at a time", () => {
  /** A client whose refresh requests wait until the test resolves them. */
  function gatedClient() {
    const pending: Array<(t: TokenResponse) => void> = [];
    const failures: Array<(e: Error) => void> = [];
    let n = 0;
    const client = {
      ...stubClient(),
      refreshTokens: vi.fn(
        () =>
          new Promise<TokenResponse>((resolve, reject) => {
            pending.push(resolve);
            failures.push(reject);
          }),
      ),
    } as unknown as HearthApiClient;
    const answer = () => {
      n += 1;
      pending.shift()?.({
        ...TOKENS,
        access_token: `access-r${n}`,
        refresh_token: `refresh-r${n}`,
      });
      failures.shift();
    };
    const fail = (e: Error) => {
      pending.shift();
      failures.shift()?.(e);
    };
    return { client, answer, fail };
  }

  it("shares one request between calls that overlap", async () => {
    const { client, answer } = gatedClient();
    const auth = createHearthAuth(client, CONFIG);
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));

    const first = auth.refreshAccessToken();
    const second = auth.refreshAccessToken();
    expect(client.refreshTokens).toHaveBeenCalledTimes(1);
    answer();
    await Promise.all([first, second]);

    expect(client.refreshTokens).toHaveBeenCalledWith("spa", "refresh-1");
    expect(auth.getAccessToken()).toBe("access-r1");
    expect(auth.getRefreshToken()).toBe("refresh-r1");

    // A call after the request completed sends a new one, with the rotated token.
    const third = auth.refreshAccessToken();
    expect(client.refreshTokens).toHaveBeenCalledTimes(2);
    expect(client.refreshTokens).toHaveBeenLastCalledWith("spa", "refresh-r1");
    answer();
    await third;
    expect(auth.getAccessToken()).toBe("access-r2");
  });

  it("rejects every caller of a failed request, and the next call tries again", async () => {
    const { client, answer, fail } = gatedClient();
    const auth = createHearthAuth(client, CONFIG);
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));

    const first = auth.refreshAccessToken();
    const second = auth.refreshAccessToken();
    fail(new Error("invalid_grant"));
    await expect(first).rejects.toThrow("invalid_grant");
    await expect(second).rejects.toThrow("invalid_grant");
    expect(client.refreshTokens).toHaveBeenCalledTimes(1);

    const retry = auth.refreshAccessToken();
    expect(client.refreshTokens).toHaveBeenCalledTimes(2);
    answer();
    await retry;
    expect(auth.getAccessToken()).toBe("access-r1");
  });
});

describe("createHearthAuth — the realm's own endpoints", () => {
  /** Where the page is sent; jsdom cannot navigate. */
  function navigations() {
    const urls: string[] = [];
    vi.stubGlobal("window", {
      location: {
        origin: "https://app.example.com",
        set href(url: string) {
          urls.push(url);
        },
        get href() {
          return "https://app.example.com/callback";
        },
      },
    });
    return urls;
  }

  it.each([
    ["the server root", "https://hearth.example.com"],
    ["the server root with a slash", "https://hearth.example.com/"],
    ["the realm address", REALM_URL],
  ])("login and logout go to the realm when hearthUrl is %s", async (_name, hearthUrl) => {
    const urls = navigations();
    const auth = createHearthAuth(stubClient(), { ...CONFIG, hearthUrl });
    await auth.startLogin();
    await auth.logout();
    expect(urls[0]).toMatch(`${REALM_URL}/authorize?`);
    expect(urls[1]).toMatch(`${REALM_URL}/end_session?`);
  });

  it("logout reaches the realm when discovery fails", async () => {
    const urls = navigations();
    vi.mocked(fetch).mockRejectedValue(new TypeError("offline"));
    await createHearthAuth(stubClient(), CONFIG).logout();
    expect(urls[0]).toMatch(`${REALM_URL}/end_session?`);
  });
});

describe("createHearthAuth — a refresh that fails", () => {
  const refused = new HearthError(400, { error: "invalid_grant" });

  async function signedIn(refreshTokens: HearthApiClient["refreshTokens"]) {
    const client = { ...stubClient(), refreshTokens } as unknown as HearthApiClient;
    const auth = createHearthAuth(client, { ...CONFIG, storage: memoryStore() });
    await auth.handleCallback("code", null as unknown as string);
    return auth;
  }

  it("is tried again, with a growing pause, until it works", async () => {
    const refresh = vi
      .fn()
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockRejectedValueOnce(new HearthError(502, null))
      .mockResolvedValue({ ...TOKENS, access_token: "access-2" });
    const auth = await signedIn(refresh);
    await vi.advanceTimersByTimeAsync(3540_000);
    expect(refresh).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(refresh).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(refresh).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(refresh).toHaveBeenCalledTimes(3);
    expect(auth.getAccessToken()).toBe("access-2");
  });

  it("signs the app out when Hearth refuses the refresh token", async () => {
    const refresh = vi.fn().mockRejectedValue(refused);
    const auth = await signedIn(refresh);
    await expect(auth.refreshAccessToken()).rejects.toBe(refused);
    expect(auth.isAuthenticated()).toBe(false);
    expect([auth.getAccessToken(), auth.getRefreshToken(), auth.getIdToken()]).toEqual([
      null,
      null,
      null,
    ]);
    await vi.advanceTimersByTimeAsync(7200_000);
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("does not bring a session back that ended while the request ran", async () => {
    let answer: (tokens: TokenResponse) => void = () => {};
    const auth = await signedIn(vi.fn(() => new Promise((resolve) => (answer = resolve))));
    const refresh = auth.refreshAccessToken();
    auth.clearTokens();
    answer({ ...TOKENS, access_token: "late" });
    await refresh;
    expect(auth.getAccessToken()).toBeNull();
    expect(auth.getRefreshToken()).toBeNull();
  });
});

describe("createHearthAuth — two tabs with one session", () => {
  /** Two facades with a store each, as after the browser copied `sessionStorage`. */
  async function copiedTab(refreshTokens: HearthApiClient["refreshTokens"]) {
    const client = { ...stubClient(), refreshTokens } as unknown as HearthApiClient;
    const tabs = [];
    for (let i = 0; i < 2; i += 1) {
      const store = memoryStore();
      vi.stubGlobal("sessionStorage", store);
      const auth = createHearthAuth(client, CONFIG);
      if (i === 0) await auth.handleCallback("code", null as unknown as string);
      else store.setItem("hearth_refresh_token", "refresh-1");
      tabs.push(auth);
    }
    return tabs;
  }
  const settled = (check: () => void) => {
    vi.useRealTimers();
    return vi.waitFor(check);
  };

  it("the first tab takes over the tokens that the copy fetched", async () => {
    const refresh = vi
      .fn()
      .mockResolvedValue({ ...TOKENS, access_token: "access-2", refresh_token: "refresh-2" });
    const [first, copy] = await copiedTab(refresh);
    await copy.refreshAccessToken();
    await settled(() => expect(first.getRefreshToken()).toBe("refresh-2"));
    expect(first.getAccessToken()).toBe("access-2");
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("logout in one tab signs the other out", async () => {
    const [first, copy] = await copiedTab(vi.fn());
    vi.stubGlobal("window", { location: { origin: "https://app.example.com", href: "" } });
    await copy.logout();
    await settled(() => expect(first.getAccessToken()).toBeNull());
    expect(first.getRefreshToken()).toBeNull();
    expect(first.isAuthenticated()).toBe(false);
  });

  it("a memory store shares nothing", async () => {
    const posted = vi.spyOn(BroadcastChannel.prototype, "postMessage");
    const auth = createHearthAuth(stubClient(), { ...CONFIG, storage: "memory" });
    await auth.handleCallback("code", null as unknown as string);
    await auth.refreshAccessToken();
    expect(posted).not.toHaveBeenCalled();
  });
});
