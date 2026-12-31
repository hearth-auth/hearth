/**
 * The page that offers a passkey after a sign-in without one. The realm and its
 * person are declared in tests/ui/hearth.yaml. The tests run in order: the last
 * one gives the person a passkey, and then the page no longer shows.
 */

import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { assertPageClean, instrumentPage } from '../helpers/assertions';
import { enterMailedCode } from '../helpers/mailcatcher';

const BASE_URL = process.env.HEARTH_URL ?? 'http://127.0.0.1:8420';
// A passkey belongs to a domain, never to an IP address.
const PASSKEY_URL = BASE_URL.replace('127.0.0.1', 'localhost');

async function signIn(page: Page, base: string): Promise<void> {
  await page.goto(`${base}/ui/realms/ui-passkey/login?return_to=/ui/account`);
  await page.getByLabel('Email').fill('prompted@ui-passkey.example');
  await page.locator('input[name="password"]').fill('Correct-Horse-Battery-9');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL(/\/ui\/passkey-prompt/);
}

async function confirmAddress(page: Page): Promise<void> {
  await expect(page.getByText('first sends a code to your email address')).toBeVisible();
  await page.getByRole('button', { name: 'Create a passkey' }).click();
  await page.waitForURL(/\/ui\/account\/mailed-code\?next=passkey/);
  await enterMailedCode(page, 'prompted@ui-passkey.example');
  await page.waitForURL(/\/ui\/passkey-prompt/);
}

test.describe.serial('passkey prompt', () => {
  test('"Not now" goes on with one click, and the page is accessible', async ({
    page,
    browserName,
  }) => {
    test.skip(browserName === 'webkit', 'WebKit on Linux cannot create a passkey');
    instrumentPage(page);
    await signIn(page, BASE_URL);
    await expect(page.getByRole('button', { name: 'Create a passkey' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Continue' })).toBeHidden();
    await expect(page.getByText('Signed in as prompted@ui-passkey.example')).toBeVisible();
    const { violations } = await new AxeBuilder({ page }).analyze();
    expect(violations.map(({ id, impact }) => ({ id, impact }))).toEqual([]);
    await page.getByRole('button', { name: 'Not now' }).click();
    await page.waitForURL(/\/ui\/account$/);
    assertPageClean(page);
  });

  test('a browser without passkeys offers "Continue" only', async ({ page }) => {
    await page.addInitScript(() => {
      Object.defineProperty(window, 'PublicKeyCredential', { value: undefined });
    });
    await signIn(page, BASE_URL);
    await expect(page.getByRole('button', { name: 'Create a passkey' })).toBeHidden();
    await expect(page.getByRole('button', { name: 'Not now' })).toBeHidden();
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.waitForURL(/\/ui\/account$/);
  });

  test('a try after the time is over says so and offers "Continue"', async ({ page, browserName }) => {
    test.skip(browserName === 'webkit', 'WebKit on Linux cannot create a passkey');
    await page.route('**/passkeys/register-begin', (route) =>
      route.fulfill({ status: 403, json: { error: 'step_up_required' } }),
    );
    await signIn(page, BASE_URL);
    await confirmAddress(page);
    await page.getByRole('button', { name: 'Create a passkey' }).click();
    await expect(page.getByRole('alert')).toContainText('The time to create a passkey');
    await expect(page.getByRole('button', { name: 'Create a passkey' })).toBeHidden();
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.waitForURL(/\/ui\/account$/);
  });

  test('a failed try shows the page again, and the next one creates the passkey', async ({
    page,
    browserName,
  }) => {
    test.skip(browserName !== 'chromium', 'only Chromium has a virtual authenticator');
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    await page.addInitScript(() => {
      if (!location.search.includes('failed=1')) {
        navigator.credentials.create = () =>
          Promise.reject(new DOMException('cancelled', 'NotAllowedError'));
      }
    });
    await signIn(page, PASSKEY_URL);
    await confirmAddress(page);
    await page.getByRole('button', { name: 'Create a passkey' }).click();
    await page.waitForURL(/failed=1/);
    await expect(page.getByRole('alert')).toContainText('No passkey was created');
    await expect(page.getByRole('button', { name: 'Not now' })).toBeVisible();

    await page.getByRole('button', { name: 'Create a passkey' }).click();
    await page.waitForURL(/\/ui\/account$/);
    const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
    expect(credentials).toHaveLength(1);
  });
});
