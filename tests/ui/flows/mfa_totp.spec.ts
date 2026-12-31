/**
 * TOTP set-up at the first sign-in, and replacing the app.
 *
 * Every realm requires a second factor, so a user without one enters a mailed
 * code and sets up TOTP at sign-in, and turning it off sets up a new app in its place. The test makes a user of its own:
 * the shared dev accounts keep the factor that global setup enrolled.
 */

import * as crypto from 'crypto';
import { test, expect, type Page } from '@playwright/test';
import { loadSeed } from '../fixtures/seed';
import { computeTotp } from '../fixtures/totp';
import { loadCredentials } from '../helpers/actions';
import { assertPageClean, instrumentPage, newInstrumentedPage } from '../helpers/assertions';
import { enterMailedCode } from '../helpers/mailcatcher';

const BASE_URL = process.env.HEARTH_URL ?? 'http://127.0.0.1:8420';
const PASSWORD = `Totp-flow-${crypto.randomBytes(8).toString('hex')}`;

async function createUser(): Promise<string> {
  const creds = loadCredentials();
  const email = `totp-${crypto.randomBytes(6).toString('hex')}@example.com`;
  const headers = {
    Authorization: `Bearer ${creds.access_token}`,
    'X-Realm-ID': creds.realm_id,
    'Content-Type': 'application/json',
  };
  const created = await fetch(`${BASE_URL}/admin/users`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ email, display_name: 'TOTP Flow' }),
  });
  expect(created.status, await created.clone().text()).toBe(201);
  const { id } = (await created.json()) as { id: string };
  const password = await fetch(`${BASE_URL}/dev/seed-password`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ user_id: id, password: PASSWORD }),
  });
  expect(password.status).toBe(204);
  return email;
}

let usedStep = 0;

/** A code of a step this user has not used: a step counts once per user, whatever the secret. */
async function freshCode(secret: string): Promise<string> {
  const now = () => Math.floor(Date.now() / 30_000);
  usedStep = Math.max(usedStep + 1, now());
  await expect.poll(() => usedStep <= now() + 1, { timeout: 40_000 }).toBe(true);
  return computeTotp(secret, usedStep * 30);
}

/** Reads the shown secret, then tries a wrong code and the right one. */
async function setUp(page: Page, action: string): Promise<string> {
  const form = page.locator(`form[action="${action}"]`);
  const shownSecret = page.locator('p:has-text("Or enter the secret manually") + code');
  const submit = async (code: string) => {
    const password = form.locator('input[type="password"]');
    if (await password.count()) await password.fill(PASSWORD);
    await form.locator('input[name="code"]').fill(code);
    await form.locator('button[type="submit"]').click();
  };

  const secret = (await shownSecret.innerText()).trim();
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
  await expect(page.locator('body')).toContainText('Save these recovery codes');
  const cut = await page
    .locator('p:has-text("Each code can be used once") + div > code')
    .evaluateAll((codes) => codes.filter((c) => c.scrollWidth > c.clientWidth).length);
  expect(cut, 'recovery codes that run over their neighbour').toBe(0);

  const right = computeTotp(secret);
  assertPageClean(page);
  const refused = page.waitForResponse((r) => r.request().method() === 'POST');
  await submit(right === '000000' ? '000001' : '000000');
  expect((await refused).status()).toBe(422);
  await expect(page.locator('[role="alert"]')).toContainText(/invalid|code is wrong/i);
  instrumentPage(page); // The browser logs that 422 as an error: collect anew.

  await submit(await freshCode(secret));
  await page.waitForURL((url) => !/totp|enroll/.test(url.pathname));
  return secret;
}

test('TOTP is set up at the first sign-in; turning it off where it is required replaces the app', async ({ browser }) => {
  test.setTimeout(120_000);
  const email = await createUser();
  const ctx = await browser.newContext();
  const page = await newInstrumentedPage(ctx);
  const totpPage = `${BASE_URL}/ui/account/totp`;
  const turnOff = page.locator('form[action="/ui/account/totp/disable"]');

  await page.goto(`${BASE_URL}/ui/realms/${loadSeed().realmName}/login`);
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', PASSWORD);
  await page.click('button[type="submit"]');
  await page.waitForURL(/\/required-action\/enroll-mfa\/mailed-code/);
  await enterMailedCode(page, email);
  const first = await setUp(page, '/required-action/enroll-mfa');

  await page.goto(totpPage);
  await expect(page.locator('#main')).toContainText('MFA is enabled');
  await turnOff.locator('input[name="current_totp_code"]').fill(await freshCode(first));
  await turnOff.locator('button[type="submit"]').click();
  await page.waitForURL(/\/required-action\/enroll-mfa/);
  const second = await setUp(page, '/required-action/enroll-mfa');
  expect(second).not.toBe(first);

  await page.goto(totpPage);
  await expect(turnOff).toBeVisible();

  assertPageClean(page);
  await ctx.close();
});
