import { HearthApiClient, HearthError } from "./client.js";
import {
  generateCodeChallenge as sha256,
  generateCodeVerifier as randomId,
  type LoginOptions,
  startLogin,
} from "./pkce.js";
import type { TokenResponse } from "./types.js";

// ── Token storage ───────────────────────────────────────────────────────────
// The access token lives in memory only. The refresh token, ID token and the
// in-flight PKCE verifier and `state` live in the configured store: by default
// `sessionStorage`, which is scoped to one tab and cleared when it closes.
// For stricter XSS isolation, keep tokens out of the page entirely with an
// HttpOnly-cookie backend-for-frontend.

/** A key/value store for the SDK's browser state. `Storage` satisfies it. */
export interface TokenStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

/**
 * Where {@link createHearthAuth} keeps its state: `"sessionStorage"`
 * (default), `"localStorage"` (survives the tab closing; readable by any
 * script on the origin), `"memory"` (lost on reload or redirect), or a custom
 * {@link TokenStorage}.
 */
export type AuthStorage = "sessionStorage" | "localStorage" | "memory" | TokenStorage;

/** Default prefix of every storage key the SDK writes. */
const DEFAULT_PREFIX = "hearth_";

/**
 * Keys earlier SDK releases wrote to `localStorage`, removed at init. A session
 * of this release uses the same names there, but also writes `LIVE_SESSION_KEY`.
 */
const LEGACY_LOCAL_STORAGE_KEYS = ["hearth_refresh_token", "hearth_id_token"];
const LIVE_SESSION_KEY = `${DEFAULT_PREFIX}session`;

const FIRST_RETRY_MS = 5_000;
const MAX_RETRY_MS = 60_000;
/** How long a tab keeps its turn after it told the others the result. */
const HANDOVER_MS = 100;
/** shortcut: how many sessions `localStorage` remembers; raise it if one browser holds more. */
const MAX_SESSIONS = 100;

/** Sent to the other tabs of this origin; `previous` names the session. */
interface TabMessage {
  previous: string;
  tokens: TokenResponse | null;
}

/** Whether Hearth refused the refresh token itself, so that no retry can help. */
function isInvalidGrant(err: unknown): boolean {
  return (
    err instanceof HearthError &&
    (err.body as { error?: unknown } | null)?.error === "invalid_grant"
  );
}

// Remove the OAuth callback parameters from the address bar so the code and
// state do not linger in history, bookmarks or the Referer of later requests.
function clearCallbackParamsFromUrl(): void {
  if (typeof window === "undefined" || !window.history?.replaceState) return;
  const url = new URL(window.location.href);
  let changed = false;
  for (const p of ["code", "state", "error", "error_description", "iss", "session_state"]) {
    if (url.searchParams.has(p)) {
      url.searchParams.delete(p);
      changed = true;
    }
  }
  if (changed) window.history.replaceState(window.history.state, "", url.toString());
}

function memoryStorage(): TokenStorage {
  const data = new Map<string, string>();
  return {
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value);
    },
    removeItem: (key) => {
      data.delete(key);
    },
  };
}

function resolveStorage(option: AuthStorage | undefined): TokenStorage {
  if (option === undefined || option === "sessionStorage") return sessionStorage;
  if (option === "localStorage") return localStorage;
  if (option === "memory") return memoryStorage();
  return option;
}

/** `localStorage`, or `null` outside a browser and where the user blocks storage. */
function sharedStorage(): Storage | null {
  try {
    return localStorage;
  } catch {
    return null;
  }
}

// ── Auth config ──────────────────────────────────────────────────────────────

/** Configuration for {@link createHearthAuth}. */
export interface AuthConfig {
  /** OAuth 2.0 client ID. */
  clientId: string;
  /** Redirect URI registered for this client. */
  redirectUri: string;
  /** Hearth server base URL, e.g. `http://localhost:8420`. The realm's own address works too. */
  hearthUrl: string;
  /** Realm name (slug), e.g. `"demo"`. */
  realmSlug: string;
  /**
   * Where to keep the refresh token, ID token and in-flight login state.
   * Default `"sessionStorage"`. `"memory"` does not survive the login
   * redirect, so use it only with a custom flow that stays on the page.
   */
  storage?: AuthStorage;
  /** Prefix of every storage key the SDK writes. Default `"hearth_"`. */
  storageKeyPrefix?: string;
  /** Scopes that `startLogin()` asks for. Default `"openid profile email"`. */
  scope?: string;
}

/** Auth facade returned by {@link createHearthAuth}. */
export interface HearthBrowserAuth {
  /** As below. A click handler may pass its event, which counts as no options. */
  startLogin(event: { preventDefault(): void }): Promise<void>;
  /**
   * Redirect to the authorization endpoint with a fresh PKCE challenge. `scope`
   * replaces the configured one for this login.
   */
  startLogin(opts?: LoginOptions & { scope?: string }): Promise<void>;
  /** Check `state`, then exchange the callback's code for tokens. */
  handleCallback(code: string, state: string): Promise<void>;
  /** Exchange the stored refresh token for a new access token. */
  refreshAccessToken(): Promise<void>;
  /**
   * Continue the session of an earlier page load. Call it when the app starts:
   * a reload loses the access token, which lives in memory only.
   *
   * Resolves `true` when there is a usable access token, or a new one was
   * fetched with the stored refresh token. Resolves `false` when the user must
   * sign in: no session is stored, Hearth refused its token, or another tab
   * continued it. Rejects when Hearth could not be asked; the session is kept,
   * so call it again.
   */
  restoreSession(): Promise<boolean>;
  /**
   * Call `listener` after each change of the tokens: login, refresh (also by
   * another tab), logout and `clearTokens()`. An access token that expires is no
   * change. Returns a function that stops it.
   */
  onTokenChange(listener: () => void): () => void;
  /** Clear the local session and redirect to the realm's end-session endpoint. */
  logout(): Promise<void>;
  /** The current access token (held in memory), or `null`. */
  getAccessToken(): string | null;
  /** The stored refresh token, or `null`. */
  getRefreshToken(): string | null;
  /** The stored ID token, or `null`. */
  getIdToken(): string | null;
  /** True iff an access token is present and not yet expired. */
  isAuthenticated(): boolean;
  /** Drop every token, and cancel the scheduled refresh. */
  clearTokens(): void;
}

/**
 * Create a browser-side Hearth auth facade backed entirely by the SDK.
 *
 * Handles the full PKCE login flow, token storage, silent refresh, and
 * RP-initiated logout. No custom crypto or OIDC endpoint logic required.
 *
 * A scheduled refresh that fails is tried again until it works. When Hearth
 * refuses the refresh token, the facade drops every token, and
 * `isAuthenticated()` turns `false`. With `sessionStorage` and `localStorage`,
 * tabs that share a session share each refresh and the logout.
 *
 * At creation it removes the refresh and ID tokens earlier SDK releases kept
 * in `localStorage`, unless they belong to its own store or to a session that
 * another instance keeps there.
 */
export function createHearthAuth(client: HearthApiClient, config: AuthConfig): HearthBrowserAuth {
  const store = resolveStorage(config.storage);
  const prefix = config.storageKeyPrefix ?? DEFAULT_PREFIX;
  const key = {
    refresh: `${prefix}refresh_token`,
    id: `${prefix}id_token`,
    verifier: `${prefix}pkce_verifier`,
    state: `${prefix}oauth_state`,
    session: `${prefix}session`,
    owner: `${prefix}owner`,
  };

  // Login and logout are browser navigations, so they need the realm's own
  // endpoints: those at the server root want an X-Realm-ID header.
  const hearthUrl = config.hearthUrl.replace(/\/$/, "");
  const realmPath = `/realms/${config.realmSlug}`;
  const realmUrl = hearthUrl.endsWith(realmPath) ? hearthUrl : `${hearthUrl}${realmPath}`;
  const realm = new HearthApiClient({ baseUrl: realmUrl, realmId: config.realmSlug });

  const shared = sharedStorage();
  if (shared && shared.getItem(LIVE_SESSION_KEY) === null) {
    for (const legacy of LEGACY_LOCAL_STORAGE_KEYS) {
      // The store can be `localStorage`, or an app's wrapper over it.
      const own =
        [key.refresh, key.id].includes(legacy) && store.getItem(legacy) === shared.getItem(legacy);
      if (!own) shared.removeItem(legacy);
    }
  }

  let accessToken: string | null = null;
  let expiresAt: number | null = null;
  let refreshTimer: ReturnType<typeof setTimeout> | null = null;

  // Two apps on one origin can use the same store and prefix. Each leaves the
  // other's session alone; a session of an older SDK has no owner.
  const owner = `${realmUrl} ${config.clientId}`;
  const isMine = () => [null, owner].includes(store.getItem(key.owner));

  function getRefreshToken(): string | null {
    return isMine() ? store.getItem(key.refresh) : null;
  }

  function getIdToken(): string | null {
    return isMine() ? store.getItem(key.id) : null;
  }

  const listeners = new Set<() => void>();

  function onTokenChange(listener: () => void): () => void {
    const entry = () => listener(); // the same function may listen twice
    listeners.add(entry);
    return () => {
      listeners.delete(entry);
    };
  }

  /**
   * Tell the listeners, in a microtask: what they do or throw must not come
   * between the writes that belong to one change.
   */
  function tokensChanged(): void {
    for (const listener of listeners) {
      queueMicrotask(() => {
        if (listeners.has(listener)) listener();
      });
    }
  }

  function clearTokens(): void {
    if (accessToken !== null || getRefreshToken() !== null) tokensChanged();
    clearMemory();
    if (isMine()) clearStore();
  }

  function clearStore(): void {
    for (const name of [key.refresh, key.id, key.session, key.owner]) store.removeItem(name);
  }

  function clearMemory(): void {
    accessToken = null;
    expiresAt = null;
    heldRefresh = null;
    if (refreshTimer !== null) {
      clearTimeout(refreshTimer);
      refreshTimer = null;
    }
  }

  function storeTokens(tokens: TokenResponse, fallbackRefresh?: string): void {
    accessToken = tokens.access_token;
    const expiresIn = tokens.expires_in ?? 3600;
    expiresAt = Date.now() / 1000 + expiresIn;
    const rt = tokens.refresh_token ?? fallbackRefresh;
    store.setItem(key.owner, owner);
    if (rt) store.setItem(key.refresh, rt);
    heldRefresh = rt ?? null;
    if (tokens.id_token) store.setItem(key.id, tokens.id_token);
    if (store.getItem(key.session) === null) store.setItem(key.session, randomId());
    refreshIn(Math.max(expiresIn * 0.8, expiresIn - 60) * 1000);
    tokensChanged();
  }

  /** Refresh after `delayMs`. A failure is tried again, with a growing pause. */
  function refreshIn(delayMs: number, retryMs = FIRST_RETRY_MS): void {
    if (refreshTimer !== null) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshAccessToken().catch(() => {
        // A refused token is gone from the store: there is nothing to retry.
        if (getRefreshToken()) refreshIn(retryMs, Math.min(retryMs * 2, MAX_RETRY_MS));
      });
    }, delayMs);
  }

  // Hearth rotates the refresh token on each use and revokes the whole token
  // family when a rotated token comes back. So one refresh runs at a time, in
  // this page (React's StrictMode runs a session-restore effect twice) and
  // across tabs: a duplicated tab gets a copy of `sessionStorage`, and
  // `localStorage` is shared. Tabs take turns through a Web Lock, and tell each
  // other the result, so that a tab never sends a token another tab has used.
  const sharing =
    config.storage === undefined ||
    config.storage === "sessionStorage" ||
    config.storage === "localStorage";
  const sessionName = `hearth:${realmUrl}:${config.clientId}:${prefix}`;
  const tabs =
    sharing && typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(sessionName) : null;
  // The refresh token this tab's session belongs to. With `localStorage`,
  // another tab may already have replaced it in the store.
  let heldRefresh: string | null = null;

  /** Tell tabs that hold `previous` what replaced it; `null` ends the session. */
  function tellTabs(previous: string | null, tokens: TokenResponse | null): void {
    if (previous) tabs?.postMessage({ previous, tokens } satisfies TabMessage);
  }

  if (tabs) {
    tabs.onmessage = ({ data }: MessageEvent<TabMessage>) => {
      if (data.previous !== heldRefresh && data.previous !== getRefreshToken()) return;
      if (!data.tokens) {
        if (data.previous === getRefreshToken()) return clearTokens();
        // With `localStorage`, a newer login of another tab can be in the store.
        clearMemory();
        return tokensChanged();
      }
      storeTokens(data.tokens, data.previous);
    };
  }

  /** Run `task` while no other tab runs one. */
  function takeTurn(task: () => Promise<void>): Promise<void> {
    if (!tabs || typeof navigator === "undefined" || !navigator.locks) return task();
    return new Promise((resolve, reject) => {
      navigator.locks
        .request(sessionName, async () => {
          await task().then(resolve, reject);
          // The next tab must have read the result before it takes its turn.
          await new Promise((done) => setTimeout(done, HANDOVER_MS));
        })
        .catch(reject);
    });
  }

  // A copied tab that did not run while the other tab refreshed got no message,
  // and holds a used token. So `localStorage` keeps, per session, the SHA-256 of
  // the newest refresh token: a tab whose token differs must not send it.
  const newestStore =
    config.storage === undefined || config.storage === "sessionStorage" ? shared : null;
  const newestKey = `${sessionName}:newest`;

  function newestTokens(): [session: string, digest: string][] {
    try {
      const list: unknown = JSON.parse(newestStore?.getItem(newestKey) ?? "[]");
      return Array.isArray(list) ? list : [];
    } catch {
      return [];
    }
  }

  function newestDigest(): string | undefined {
    const session = store.getItem(key.session);
    return newestTokens().find(([id]) => id === session)?.[1];
  }

  function rememberNewest(digest: string): void {
    const session = store.getItem(key.session) ?? randomId();
    const others = newestTokens().filter(([id]) => id !== session);
    const list = [...others, [session, digest]].slice(-MAX_SESSIONS);
    try {
      store.setItem(key.session, session);
      newestStore?.setItem(newestKey, JSON.stringify(list));
    } catch {
      // Storage is full. The old digest would sign this tab out, so go on without any.
      newestStore?.removeItem(newestKey);
    }
  }

  let refreshInFlight: Promise<void> | null = null;

  // Overlapping calls share one request; the promise is cleared when it
  // settles, so a failed refresh is not cached.
  function refreshAccessToken(): Promise<void> {
    const before = accessToken;
    refreshInFlight ??= takeTurn(async () => {
      if (accessToken !== before && accessToken !== null) return; // another tab did it
      const rt = getRefreshToken();
      if (!rt) throw new Error("No refresh token stored");
      const newest = newestDigest();
      if (newest !== undefined && newest !== (await sha256(rt))) {
        clearTokens();
        throw new Error("Another tab continued this session; sign in again");
      }
      try {
        const tokens = await client.refreshTokens(config.clientId, rt);
        const digest = newestStore && (await sha256(tokens.refresh_token ?? rt));
        // The session ended while the request ran, for example by logout.
        if (getRefreshToken() !== rt) return;
        // No `await` from here on: a reload must find the token and its digest together.
        storeTokens(tokens, rt);
        if (digest) rememberNewest(digest);
        tellTabs(rt, tokens);
      } catch (err) {
        if (isInvalidGrant(err)) {
          // A login that finished meanwhile has a token of its own.
          if (getRefreshToken() === rt) clearTokens();
          tellTabs(rt, null);
        }
        throw err;
      }
    }).finally(() => {
      refreshInFlight = null;
    });
    return refreshInFlight;
  }

  function isAuthenticated(): boolean {
    return accessToken !== null && expiresAt !== null && Date.now() / 1000 < expiresAt;
  }

  async function restoreSession(): Promise<boolean> {
    if (!isAuthenticated() && getRefreshToken()) {
      try {
        await refreshAccessToken();
      } catch (err) {
        // Only a session that is still stored can be tried again.
        if (!isAuthenticated() && getRefreshToken()) throw err;
      }
    }
    return isAuthenticated();
  }

  return {
    async startLogin(opts?: object): Promise<void> {
      // The named fields only: `opts` can be the event of a click.
      const login: LoginOptions & { scope?: string } = opts ?? {};
      const { url, state, codeVerifier } = await startLogin(realm, {
        clientId: config.clientId,
        redirectUri: config.redirectUri,
        scope: login.scope ?? config.scope,
        organization: login.organization,
        prompt: login.prompt,
        resource: login.resource,
      });
      store.setItem(key.verifier, codeVerifier);
      store.setItem(key.state, state);
      window.location.href = url;
    },

    async handleCallback(_code: string, state: string): Promise<void> {
      const storedState = store.getItem(key.state);
      const codeVerifier = store.getItem(key.verifier) ?? undefined;
      store.removeItem(key.state);
      store.removeItem(key.verifier);
      try {
        const params = new URL(window.location.href).searchParams;
        const oauthError = params.get("error");
        if (oauthError) {
          const desc = params.get("error_description");
          throw new Error(`Authorization failed: ${oauthError}${desc ? ` — ${desc}` : ""}`);
        }
        if (!storedState || storedState !== state) {
          throw new Error("State mismatch — possible CSRF");
        }
        const tokens = await client.handleCallback({
          callbackUrl: window.location.href,
          clientId: config.clientId,
          redirectUri: config.redirectUri,
          codeVerifier,
        });
        clearStore(); // it can hold another user's session, or another app's
        // A copied tab that signs in again starts a session of its own.
        store.setItem(key.session, randomId());
        storeTokens(tokens);
      } finally {
        clearCallbackParamsFromUrl();
      }
    },

    refreshAccessToken,
    restoreSession,
    onTokenChange,

    async logout(): Promise<void> {
      const idToken = getIdToken();
      tellTabs(getRefreshToken(), null);
      clearTokens();
      if (!idToken) {
        // Hearth ends a session only for its ID token, and answers 400 without one.
        window.location.href = window.location.origin;
        return;
      }
      const doc = await realm.discovery().catch(() => null);
      const end =
        (doc?.["end_session_endpoint"] as string | undefined) ?? `${realmUrl}/end_session`;
      const params = new URLSearchParams({
        post_logout_redirect_uri: window.location.origin,
        id_token_hint: idToken,
      });
      window.location.href = `${end}?${params}`;
    },

    getAccessToken: () => accessToken,
    getRefreshToken,
    getIdToken,
    isAuthenticated,
    clearTokens,
  };
}
