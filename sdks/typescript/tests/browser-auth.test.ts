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

  it("a browser that blocks storage can use a memory store", () => {
    const blocked = vi.spyOn(globalThis, "localStorage", "get").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    try {
      createHearthAuth(stubClient(), { ...CONFIG, storage: "memory" });
      createHearthAuth(stubClient(), { ...CONFIG, storage: memoryStore() });
    } finally {
      blocked.mockRestore();
    }
  });

  it("signs in and refreshes without crypto.randomUUID", async () => {
    vi.stubGlobal("crypto", {
      subtle: crypto.subtle,
      getRandomValues: crypto.getRandomValues.bind(crypto),
    });
    const auth = createHearthAuth(stubClient(), { ...CONFIG, clientId: "old-browser" });
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    await auth.refreshAccessToken();
    expect(auth.getAccessToken()).toBe("access-2");
    expect(localStorage.length).toBe(1);
  });

  it('"localStorage" is an explicit opt-in and keeps its own keys at init', async () => {
    const auth = createHearthAuth(stubClient(), { ...CONFIG, storage: "localStorage" });
    await signIn(auth, () => localStorage.getItem("hearth_oauth_state"));
    expect(localStorage.getItem("hearth_refresh_token")).toBe("refresh-1");
    expect(sessionStorage.length).toBe(0);

    const again = createHearthAuth(stubClient(), { ...CONFIG, storage: "localStorage" });
    expect(again.getRefreshToken()).toBe("refresh-1");
  });

  it("refuses a callback when no login is running", async () => {
    const client = stubClient();
    const auth = createHearthAuth(client, CONFIG);
    for (const state of [null as unknown as string, ""]) {
      await expect(auth.handleCallback("code", state)).rejects.toThrow(/State mismatch/);
    }
    expect(client.handleCallback).not.toHaveBeenCalled();
  });

  it("refuses a state mismatch", async () => {
    const auth = createHearthAuth(stubClient(), CONFIG);
    await auth.startLogin();
    await expect(auth.handleCallback("code-1", "forged-state")).rejects.toThrow(/state/i);
  });

  it("reports an OAuth error callback and strips the callback query from the URL", async () => {
    const replaceState = vi.fn();
    vi.stubGlobal("window", {
      location: {
        origin: "https://app.example.com",
        href: "https://app.example.com/callback?error=access_denied&error_description=denied&code=c&state=s",
      },
      history: { state: null, replaceState },
    });
    const client = stubClient();
    const auth = createHearthAuth(client, { ...CONFIG, storage: memoryStore() });
    await expect(auth.handleCallback("c", "s")).rejects.toThrow(/access_denied/);
    expect(client.handleCallback).not.toHaveBeenCalled();
    expect(replaceState).toHaveBeenCalledOnce();
    const cleaned = String(replaceState.mock.calls[0][2]);
    expect(cleaned).not.toMatch(/error|code|state/);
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
    await vi.waitFor(() => expect(client.refreshTokens).toHaveBeenCalledTimes(2));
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
  it.each([
    ["the server root", "https://hearth.example.com"],
    ["the server root with a slash", "https://hearth.example.com/"],
    ["the realm address", REALM_URL],
  ])("login and logout go to the realm when hearthUrl is %s", async (_name, hearthUrl) => {
    const urls = navigations();
    const auth = createHearthAuth(stubClient(), { ...CONFIG, hearthUrl });
    await auth.startLogin();
    sessionStorage.setItem("hearth_id_token", "id-1");
    await auth.logout();
    expect(urls[0]).toMatch(`${REALM_URL}/authorize?`);
    expect(urls[1]).toMatch(`${REALM_URL}/end_session?`);
  });

  it("logout without an ID token returns to the app", async () => {
    const location = { origin: "https://app.example.com", href: "" };
    vi.stubGlobal("window", { location });
    await createHearthAuth(stubClient(), CONFIG).logout();
    expect(location.href).toBe("https://app.example.com");
  });

  it("logout reaches the realm when discovery fails", async () => {
    const urls = navigations();
    vi.mocked(fetch).mockRejectedValue(new TypeError("offline"));
    sessionStorage.setItem("hearth_id_token", "id-1");
    await createHearthAuth(stubClient(), CONFIG).logout();
    expect(urls[0]).toMatch(`${REALM_URL}/end_session?`);
  });
});

describe("createHearthAuth — a refresh that fails", () => {
  const refused = new HearthError(400, { error: "invalid_grant" });

  async function signedIn(refreshTokens: HearthApiClient["refreshTokens"]) {
    const client = { ...stubClient(), refreshTokens } as unknown as HearthApiClient;
    const store = memoryStore();
    const auth = createHearthAuth(client, { ...CONFIG, storage: store });
    await signIn(auth, () => store.getItem("hearth_oauth_state"));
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
      if (i === 0) await signIn(auth, () => store.getItem("hearth_oauth_state"));
      else store.setItem("hearth_refresh_token", "refresh-1");
      tabs.push(auth);
    }
    return tabs;
  }
  /** A tab whose store is a copy of `from`, opened now: it missed every message so far. */
  function openCopy(client: HearthApiClient, from: Map<string, string>) {
    const store = memoryStore();
    from.forEach((value, name) => store.data.set(name, value));
    vi.stubGlobal("sessionStorage", store);
    return { store, auth: createHearthAuth(client, CONFIG) };
  }
  function rotatingClient() {
    let n = 1;
    const refreshTokens = vi.fn(async () => {
      n += 1;
      return { ...TOKENS, access_token: `access-${n}`, refresh_token: `refresh-${n}` };
    });
    return { client: { ...stubClient(), refreshTokens } as HearthApiClient, refreshTokens };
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

  it("a copy that missed a refresh never sends the old token", async () => {
    vi.stubGlobal("window", { location: { origin: "https://app.example.com", href: "" } });
    const { client, refreshTokens } = rotatingClient();
    const first = openCopy(client, new Map());
    await signIn(first.auth, () => first.store.getItem("hearth_oauth_state"));
    const copied = new Map(first.store.data);
    await first.auth.refreshAccessToken();

    const copy = openCopy(client, copied);
    await expect(copy.auth.refreshAccessToken()).rejects.toThrow(/sign in again/);
    expect(refreshTokens).toHaveBeenCalledTimes(1);
    expect(copy.auth.getRefreshToken()).toBeNull();
    expect(first.auth.getRefreshToken()).toBe("refresh-2");

    // The copy's new sign-in is a session of its own.
    await signIn(copy.auth, () => copy.store.getItem("hearth_oauth_state"));
    await copy.auth.refreshAccessToken();
    await first.auth.refreshAccessToken();
    expect(refreshTokens).toHaveBeenCalledTimes(3);
    expect(JSON.stringify(localStorage)).not.toContain("refresh-");
  });

  it("a reload right after a refresh keeps the session", async () => {
    vi.stubGlobal("window", { location: { origin: "https://app.example.com", href: "" } });
    const { client } = rotatingClient();
    const tab = openCopy(client, new Map());
    await signIn(tab.auth, () => tab.store.getItem("hearth_oauth_state"));
    await tab.auth.refreshAccessToken();

    // What a page load finds that comes as soon as the new token is stored.
    let page = new Map<string, string>();
    let local: [string, string][] = [];
    const { setItem } = tab.store;
    tab.store.setItem = (name, value) => {
      setItem(name, value);
      if (value !== "refresh-3") return;
      queueMicrotask(() => {
        page = new Map(tab.store.data);
        local = Object.entries(localStorage);
      });
    };
    await tab.auth.refreshAccessToken();
    expect(page.get("hearth_refresh_token")).toBe("refresh-3");

    localStorage.clear();
    local.forEach(([name, value]) => localStorage.setItem(name, value));
    await openCopy(client, page).auth.refreshAccessToken();
  });

  it("a full localStorage does not sign the tab out", async () => {
    vi.stubGlobal("window", { location: { origin: "https://app.example.com", href: "" } });
    const { client } = rotatingClient();
    const { store, auth } = openCopy(client, new Map());
    await signIn(auth, () => store.getItem("hearth_oauth_state"));
    await auth.refreshAccessToken();
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("full", "QuotaExceededError");
    });
    try {
      await auth.refreshAccessToken();
      await auth.refreshAccessToken();
    } finally {
      vi.restoreAllMocks();
    }
    expect(auth.getRefreshToken()).toBe("refresh-4");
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
    const login = navigations();
    await signIn(auth, () => new URL(login[0]).searchParams.get("state"));
    await auth.refreshAccessToken();
    expect(posted).not.toHaveBeenCalled();
  });
});

describe("createHearthAuth — login options", () => {
  /** The query of the page that `login` goes to. */
  async function query(
    config: Partial<AuthConfig>,
    login: (auth: ReturnType<typeof createHearthAuth>) => Promise<void>,
  ) {
    const urls = navigations();
    await login(createHearthAuth(stubClient(), { ...CONFIG, ...config }));
    return Object.fromEntries(new URL(urls[0]).searchParams);
  }

  it("asks for an organization, a prompt, a resource and a scope", async () => {
    const options = { organization: "acme", prompt: "login", resource: "https://api.example.com" };
    expect(
      await query({}, (auth) => auth.startLogin({ ...options, scope: "openid docs:read" })),
    ).toMatchObject({ ...options, scope: "openid docs:read" });
  });

  it("takes the scope from the call, then the config, then the default", async () => {
    const login = (auth: ReturnType<typeof createHearthAuth>) => auth.startLogin();
    expect((await query({}, login)).scope).toBe("openid profile email");
    expect((await query({ scope: "openid a" }, login)).scope).toBe("openid a");
    const perCall = await query({ scope: "openid a" }, (auth) => auth.startLogin({ scope: "b" }));
    expect(perCall.scope).toBe("b");
  });

  it("ignores the event of a click handler", async () => {
    const plain = await query({}, (auth) => auth.startLogin());
    const clicked = await query({}, async (auth) => {
      const onClick: (event: MouseEvent) => unknown = auth.startLogin;
      await onClick(Object.assign(new MouseEvent("click"), { prompt: () => {} }));
    });
    expect(Object.keys(clicked)).toEqual(Object.keys(plain));
    expect(clicked.scope).toBe("openid profile email");
  });
});

describe("createHearthAuth — restoreSession", () => {
  const refused = new HearthError(400, { error: "invalid_grant" });

  // Earlier facades still listen, and share `sessionStorage` here. An app of
  // its own for each page load keeps their late messages out.
  let config = CONFIG;
  let loads = 0;

  /** A page load that finds the refresh token of an earlier page. */
  function reloaded(refreshTokens = stubClient().refreshTokens) {
    sessionStorage.setItem("hearth_refresh_token", "refresh-1");
    config = { ...CONFIG, clientId: `reloaded-${(loads += 1)}` };
    const client = { ...stubClient(), refreshTokens } as unknown as HearthApiClient;
    return createHearthAuth(client, config);
  }

  it("gets an access token with the stored refresh token, once for two calls", async () => {
    const refresh = vi.fn(stubClient().refreshTokens);
    const auth = reloaded(refresh);
    // React's StrictMode runs the effect twice.
    expect(await Promise.all([auth.restoreSession(), auth.restoreSession()])).toEqual([true, true]);
    expect(auth.getAccessToken()).toBe("access-2");
    expect(await auth.restoreSession()).toBe(true);
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("is false when there is no stored session", async () => {
    const client = stubClient();
    expect(await createHearthAuth(client, config).restoreSession()).toBe(false);
    expect(client.refreshTokens).not.toHaveBeenCalled();
  });

  it("is false when Hearth refuses the token, and the session is gone", async () => {
    const auth = reloaded(vi.fn().mockRejectedValue(refused));
    expect(await auth.restoreSession()).toBe(false);
    expect(auth.getRefreshToken()).toBeNull();
  });

  it.each([
    { clientId: "other-app", realmSlug: CONFIG.realmSlug },
    { clientId: CONFIG.clientId, realmSlug: "other-realm" },
  ])("leaves the session of another app alone: %o", async (other) => {
    const auth = createHearthAuth(stubClient(), CONFIG);
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    const client = stubClient();
    const stranger = createHearthAuth(client, { ...CONFIG, ...other });
    expect(await stranger.restoreSession()).toBe(false);
    expect(stranger.getIdToken()).toBeNull();
    stranger.clearTokens();
    expect(client.refreshTokens).not.toHaveBeenCalled();
    expect(auth.getRefreshToken()).toBe("refresh-1");
  });

  it("is false when another tab continued the session", async () => {
    await reloaded().refreshAccessToken();
    // A copied tab: the same session, with a token older than its newest one.
    sessionStorage.setItem("hearth_refresh_token", "refresh-0");
    const refresh = vi.fn();
    const copy = createHearthAuth({ ...stubClient(), refreshTokens: refresh } as never, config);
    expect(await copy.restoreSession()).toBe(false);
    expect(refresh).not.toHaveBeenCalled();
  });

  it("rejects when Hearth cannot be reached, and can be tried again", async () => {
    const offline = new TypeError("Failed to fetch");
    const refresh = vi
      .fn()
      .mockRejectedValueOnce(offline)
      .mockRejectedValueOnce(new HearthError(503, null))
      .mockResolvedValue(TOKENS);
    const auth = reloaded(refresh);
    await expect(auth.restoreSession()).rejects.toBe(offline);
    await expect(auth.restoreSession()).rejects.toMatchObject({ status: 503 });
    expect(auth.getRefreshToken()).toBe("refresh-1");
    expect(await auth.restoreSession()).toBe(true);
  });

  it("a refused old token does not end a login that finished meanwhile", async () => {
    let refuse: (err: Error) => void = () => {};
    const refresh = vi.fn(() => new Promise<never>((_resolve, reject) => (refuse = reject)));
    const auth = reloaded(refresh);
    navigations();
    sessionStorage.setItem("hearth_oauth_state", "s");
    const restored = auth.restoreSession();
    await vi.waitFor(() => expect(refresh).toHaveBeenCalled());
    TOKENS.refresh_token = "refresh-new";
    await auth.handleCallback("code", "s").finally(() => (TOKENS.refresh_token = "refresh-1"));
    refuse(refused);
    expect(await restored).toBe(true);
    expect(auth.getRefreshToken()).toBe("refresh-new");
  });
});

describe("createHearthAuth — a new login replaces the old session", () => {
  it("also when its answer has no refresh token and no ID token", async () => {
    const answer = vi.fn(async () => TOKENS);
    const client = { ...stubClient(), handleCallback: answer } as unknown as HearthApiClient;
    const auth = createHearthAuth(client, CONFIG);
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    answer.mockResolvedValue({ access_token: "bob", token_type: "Bearer", expires_in: 900 });
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    expect(auth.getAccessToken()).toBe("bob");
    expect(auth.getRefreshToken()).toBeNull();
    expect(auth.getIdToken()).toBeNull();
  });
});

describe("createHearthAuth — onTokenChange", () => {
  it("tells of a login, a refresh, a dropped session, and of nothing after that", async () => {
    const auth = createHearthAuth(stubClient(), CONFIG);
    const seen: (string | null)[] = [];
    const stop = auth.onTokenChange(() => seen.push(auth.getAccessToken()));
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    await auth.refreshAccessToken();
    auth.clearTokens();
    await Promise.resolve();
    expect(seen).toEqual(["access-1", "access-2", null]);

    auth.clearTokens(); // nothing left to drop
    stop();
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    expect(seen).toHaveLength(3);
  });

  it("one function subscribed twice stays subscribed until both stop", async () => {
    const auth = createHearthAuth(stubClient(), CONFIG);
    const listener = vi.fn();
    const stop = auth.onTokenChange(listener);
    auth.onTokenChange(listener);
    stop();
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("a listener may end the session, and does not loop", async () => {
    const auth = createHearthAuth(stubClient(), CONFIG);
    auth.onTokenChange(() => auth.clearTokens());
    await signIn(auth, () => sessionStorage.getItem("hearth_oauth_state"));
    expect(auth.getAccessToken()).toBeNull();
  });

  it("the end of an old session in another tab leaves a newer login in the store", async () => {
    const config = { ...CONFIG, clientId: "newer-login", storage: "localStorage" as const };
    const tab = createHearthAuth(stubClient(), config);
    await signIn(tab, () => localStorage.getItem("hearth_oauth_state"));
    localStorage.setItem("hearth_refresh_token", "refresh-of-the-new-login");
    vi.useRealTimers();
    const name = `hearth:${CONFIG.hearthUrl}/realms/${CONFIG.realmSlug}:newer-login:hearth_`;
    const other = new BroadcastChannel(name);
    other.postMessage({ previous: "refresh-1", tokens: null });
    await vi.waitFor(() => expect(tab.getAccessToken()).toBeNull());
    other.close();
    expect(tab.getRefreshToken()).toBe("refresh-of-the-new-login");
  });

  it("tells of a refresh and a logout in another tab", async () => {
    const config = { ...CONFIG, clientId: "two-tabs", storage: "localStorage" as const };
    const first = createHearthAuth(stubClient(), config);
    const second = createHearthAuth(stubClient(), config);
    await signIn(first, () => localStorage.getItem("hearth_oauth_state"));
    const seen: (string | null)[] = [];
    first.onTokenChange(() => seen.push(first.getAccessToken()));
    vi.useRealTimers();

    expect(await second.restoreSession()).toBe(true);
    await vi.waitFor(() => expect(seen).toEqual(["access-2"]));
    vi.stubGlobal("window", { location: { origin: "https://app.example.com", href: "" } });
    await second.logout();
    await vi.waitFor(() => expect(seen).toEqual(["access-2", null]));
  });
});

describe("createHearthAuth — the clean-up of old localStorage keys spares live sessions", () => {
  it("of a wrapper over localStorage", async () => {
    const wrapper: TokenStorage = {
      getItem: (k) => localStorage.getItem(k),
      setItem: (k, v) => localStorage.setItem(k, v),
      removeItem: (k) => localStorage.removeItem(k),
    };
    const auth = createHearthAuth(stubClient(), { ...CONFIG, storage: wrapper });
    await signIn(auth, () => localStorage.getItem("hearth_oauth_state"));
    const reloaded = createHearthAuth(stubClient(), { ...CONFIG, storage: wrapper });
    expect(reloaded.getRefreshToken()).toBe("refresh-1");
    expect(reloaded.getIdToken()).toBe("id-1");
  });

  it("of another instance that uses localStorage", async () => {
    const kept = createHearthAuth(stubClient(), { ...CONFIG, storage: "localStorage" });
    await signIn(kept, () => localStorage.getItem("hearth_oauth_state"));
    createHearthAuth(stubClient(), CONFIG);
    createHearthAuth(stubClient(), { ...CONFIG, storage: "localStorage", storageKeyPrefix: "b_" });
    expect(kept.getRefreshToken()).toBe("refresh-1");
    expect(kept.getIdToken()).toBe("id-1");
  });
});
