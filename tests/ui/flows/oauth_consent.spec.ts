/**
 * OAuth 2.0 authorization-code + consent flow (HEA-663).
 *
 * Drives the browser-facing consent UI end-to-end:
 *   GET /ui/realms/{realm}/oauth/authorize
 *     → redirect to /ui/oauth/consent
 *     → POST /ui/oauth/consent (approve or deny)
 *     → 302 to redirect_uri with ?code= or ?error=access_denied
 *
 * The seeded test-app client (redirect_uri = https://example.com/callback)
 * is intercepted via page.route() so the external redirect never fires but
 * its URL (including the authorization code) is still captured.
 */

import * as path from 'path';
import * as crypto from 'crypto';
import { test, expect } from '@playwright/test';
import { loadSeed } from '../fixtures/seed';
import { loadCredentials } from '../helpers/actions';
import { newInstrumentedPage, assertPageClean } from '../helpers/assertions';

const BASE_URL = process.env.HEARTH_URL ?? 'http://127.0.0.1:8420';
const AUTH_DIR = path.join(__dirname, '..', '.auth');
const CALLBACK_ORIGIN = 'https://example.com';
const REDIRECT_URI = `${CALLBACK_ORIGIN}/callback`;

/** Revoke stored consent for the realm-user so the next authorize always shows the consent page.
 *  Hearth does not implement prompt=consent, so we must clear the record via the admin API. */
async function revokeConsent(clientId: string): Promise<void> {
  const creds = loadCredentials();
  await fetch(`${BASE_URL}/admin/users/${creds.user_id}/consents/${clientId}`, {
    method: 'DELETE',
    headers: {
      Authorization: `Bearer ${creds.access_token}`,
      'X-Realm-ID': creds.realm_id,
    },
  });
}

/** Generate a PKCE code_verifier + S256 code_challenge pair. */
function pkce(): { verifier: string; challenge: string } {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function buildAuthorizeUrl(clientId: string, challenge: string, state: string): URL {
  const u = new URL(`${BASE_URL}/ui/realms/${loadSeed().realmName}/oauth/authorize`);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('client_id', clientId);
  u.searchParams.set('redirect_uri', REDIRECT_URI);
  u.searchParams.set('scope', 'openid profile');
  u.searchParams.set('state', state);
  u.searchParams.set('code_challenge', challenge);
  u.searchParams.set('code_challenge_method', 'S256');
  return u;
}

// ---------------------------------------------------------------------------
// Consent page renders
// ---------------------------------------------------------------------------

// Run consent tests serially to prevent parallel consent-state races.
test.describe.serial('OAuth consent — page renders', () => {
  test.beforeEach(async () => {
    const seed = loadSeed();
    await revokeConsent(seed.appClientId);
  });

  test('authorize redirects to consent page with client name visible', async ({ browser }) => {
    const seed = loadSeed();
    const { challenge } = pkce();
    const state = crypto.randomBytes(8).toString('hex');

    const ctx = await browser.newContext({ storageState: path.join(AUTH_DIR, 'realm-user.json') });
    const page = await newInstrumentedPage(ctx);

    // Intercept the callback so the external redirect never fires
    await page.route((url) => url.href.startsWith(CALLBACK_ORIGIN), async (route) => { await route.abort(); });

    await page.goto(buildAuthorizeUrl(seed.appClientId, challenge, state).toString(), {
      waitUntil: 'domcontentloaded',
    });

    await expect(page).toHaveURL(/\/oauth\/consent/);

    // Application name must be visible on the consent page
    await expect(page.locator('body')).toContainText('test-app');

    // The form must be present
    await expect(page.locator('[data-testid="consent-form"]')).toBeVisible();

    assertPageClean(page);
    await ctx.close();
  });

  test('consent page shows approve and deny buttons', async ({ browser }) => {
    const seed = loadSeed();
    const { challenge } = pkce();
    const state = crypto.randomBytes(8).toString('hex');

    // force re-prompt so we always see the consent page
    const u = buildAuthorizeUrl(seed.appClientId, challenge, state);
    u.searchParams.set('prompt', 'consent');

    const ctx = await browser.newContext({ storageState: path.join(AUTH_DIR, 'realm-user.json') });
    const page = await newInstrumentedPage(ctx);
    await page.route((url) => url.href.startsWith(CALLBACK_ORIGIN), async (route) => { await route.abort(); });

    await page.goto(u.toString(), { waitUntil: 'domcontentloaded' });
    await expect(page).toHaveURL(/\/oauth\/consent/);

    await expect(page.locator('[data-testid="approve-button"]')).toBeVisible();
    await expect(page.locator('[data-testid="deny-button"]')).toBeVisible();

    assertPageClean(page);
    await ctx.close();
  });
});

// ---------------------------------------------------------------------------
// Approve → authorization code returned
// ---------------------------------------------------------------------------

test.describe.serial('OAuth consent — approve', () => {
  test.beforeEach(async () => {
    const seed = loadSeed();
    await revokeConsent(seed.appClientId);
  });

  test('approve redirects to redirect_uri with authorization code and correct state', async ({
    browser,
  }) => {
    const seed = loadSeed();
    const { challenge } = pkce();
    const state = crypto.randomBytes(16).toString('hex');

    const u = buildAuthorizeUrl(seed.appClientId, challenge, state);
    u.searchParams.set('prompt', 'consent');

    const ctx = await browser.newContext({ storageState: path.join(AUTH_DIR, 'realm-user.json') });
    const page = await newInstrumentedPage(ctx);

    // Abort navigation to callback so the browser stays on a local page
    await page.route((url) => url.href.startsWith(CALLBACK_ORIGIN), async (route) => { await route.abort(); });

    // The consent POST answers a continue page (form-action-safe-sign-in),
    // and the browser then navigates to the callback on its own. Capture that
    // navigation request: it proves the browser leaves Hearth's origin, which
    // CSP `form-action 'self'` would block after a plain redirect.
    const callbackRequestPromise = page.waitForRequest(
      (req) => new URL(req.url()).origin === CALLBACK_ORIGIN,
      { timeout: 30000 },
    );

    await page.goto(u.toString(), { waitUntil: 'domcontentloaded' });
    await expect(page).toHaveURL(/\/oauth\/consent/);

    await page.click('[data-testid="approve-button"]');
    const capturedCallbackUrl = new URL((await callbackRequestPromise).url());

    expect(
      capturedCallbackUrl.searchParams.get('code'),
      'Expected authorization code in redirect',
    ).toBeTruthy();
    expect(capturedCallbackUrl.searchParams.get('state')).toBe(state);
    expect(capturedCallbackUrl.searchParams.get('error')).toBeNull();

    assertPageClean(page);
    await ctx.close();
  });
});

// ---------------------------------------------------------------------------
// Deny → access_denied error
// ---------------------------------------------------------------------------

test.describe.serial('OAuth consent — deny', () => {
  test.beforeEach(async () => {
    const seed = loadSeed();
    await revokeConsent(seed.appClientId);
  });

  test('deny redirects to redirect_uri with error=access_denied', async ({ browser }) => {
    const seed = loadSeed();
    const { challenge } = pkce();
    const state = crypto.randomBytes(16).toString('hex');

    const u = buildAuthorizeUrl(seed.appClientId, challenge, state);
    u.searchParams.set('prompt', 'consent');

    const ctx = await browser.newContext({ storageState: path.join(AUTH_DIR, 'realm-user.json') });
    const page = await newInstrumentedPage(ctx);

    await page.route((url) => url.href.startsWith(CALLBACK_ORIGIN), async (route) => { await route.abort(); });

    const callbackRequestPromise = page.waitForRequest(
      (req) => new URL(req.url()).origin === CALLBACK_ORIGIN,
      { timeout: 30000 },
    );

    await page.goto(u.toString(), { waitUntil: 'domcontentloaded' });
    await expect(page).toHaveURL(/\/oauth\/consent/);

    await page.click('[data-testid="deny-button"]');
    const capturedCallbackUrl = new URL((await callbackRequestPromise).url());

    expect(capturedCallbackUrl.searchParams.get('error')).toBe('access_denied');
    expect(capturedCallbackUrl.searchParams.get('state')).toBe(state);
    expect(capturedCallbackUrl.searchParams.get('code')).toBeNull();

    assertPageClean(page);
    await ctx.close();
  });
});

// ---------------------------------------------------------------------------
// Unauthenticated → redirected to login
// ---------------------------------------------------------------------------

test.describe('OAuth consent — unauthenticated', () => {
  test('unauthenticated authorize request redirects to login', async ({ browser }) => {
    const seed = loadSeed();
    const { challenge } = pkce();
    const state = crypto.randomBytes(8).toString('hex');

    // No storageState — anonymous browser context
    const ctx = await browser.newContext();
    const page = await newInstrumentedPage(ctx);

    await page.goto(buildAuthorizeUrl(seed.appClientId, challenge, state).toString(), {
      waitUntil: 'domcontentloaded',
    });

    // Should be redirected to a login page, not the consent page
    expect(new URL(page.url()).pathname).toBe(`/ui/realms/${seed.realmName}/login`);

    assertPageClean(page);
    await ctx.close();
  });
});

// ---------------------------------------------------------------------------
// A name of the longest accepted length
// ---------------------------------------------------------------------------

test('the longest application name pushes nothing off the approval pages', async ({ browser }) => {
  const creds = loadCredentials();
  const name = 'W'.repeat(256);
  const created = await fetch(`${BASE_URL}/admin/applications`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${creds.access_token}`,
      'X-Realm-ID': creds.realm_id,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      client_name: name,
      redirect_uris: [REDIRECT_URI],
      grant_types: ['authorization_code', 'urn:ietf:params:oauth:grant-type:device_code'],
    }),
  });
  expect(created.status, await created.clone().text()).toBe(201);
  const { client_id: clientId } = (await created.json()) as { client_id: string };

  const ctx = await browser.newContext({
    storageState: path.join(AUTH_DIR, 'realm-user.json'),
    viewport: { width: 390, height: 844 },
  });
  const page = await newInstrumentedPage(ctx);
  await page.route((url) => url.href.startsWith(CALLBACK_ORIGIN), (route) => route.abort());
  const expectAllInside = async (visible: string[]) => {
    await expect(page.locator('h1, h3').filter({ hasText: name })).toBeVisible();
    const outside = await page.locator('main *').evaluateAll(
      (all) => all.filter((e) => e.getBoundingClientRect().right > window.innerWidth).length,
    );
    expect(outside, `elements past the right edge of ${page.url()}`).toBe(0);
    for (const selector of visible) await expect(page.locator(selector).first()).toBeVisible();
  };

  const device = await fetch(`${BASE_URL}/realms/${loadSeed().realmName}/device_authorization`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: clientId, scope: 'openid profile' }),
  });
  const { user_code: userCode } = (await device.json()) as { user_code: string };
  await page.goto(`${BASE_URL}/ui/device`);
  await page.fill('input[name="user_code"]', userCode);
  await page.locator('form[action="/ui/device"] button[type="submit"]').click();
  await expectAllInside(['code:text-is("profile")', '[data-testid="approve-button"]']);

  await page.goto(buildAuthorizeUrl(clientId, pkce().challenge, 'longest-name').toString());
  await expect(page).toHaveURL(/\/oauth\/consent/);
  await expectAllInside(['code:text-is("profile")', '[data-testid="approve-button"]']);

  const left = page.waitForRequest((r) => new URL(r.url()).origin === CALLBACK_ORIGIN);
  await page.click('[data-testid="approve-button"]');
  await left;
  for (const list of ['applications', 'consents']) {
    await page.goto(`${BASE_URL}/ui/account/${list}`);
    const revoke = `form[action="/ui/account/applications/${clientId}/revoke"] button`;
    await expectAllInside(['code:text-is("profile")', revoke]);
  }

  assertPageClean(page);
  await ctx.close();
});
