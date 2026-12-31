import { test, expect, type Page } from '@playwright/test';
import { instrumentPage, assertPageClean } from '../helpers/assertions';
import { playProvider } from '../fixtures/saml-idp';

const BASE_URL = process.env.HEARTH_URL ?? 'http://127.0.0.1:8420';
const EMAIL = 'linked@ui-federation.example';
const PASSWORD = 'Correct-Horse-Battery-9';

async function signInAtProvider(page: Page): Promise<void> {
  await page.goto(`${BASE_URL}/ui/realms/ui-federation/login`);
  await page.getByRole('link', { name: /Example Provider/ }).click();
  await page.getByRole('button', { name: 'Back to the application' }).click();
  await page.waitForURL(/\/federation\/confirm-link/);
}

/** The realm, its person and its provider are declared in tests/ui/hearth.yaml. */
test('an outside sign-in with the address of an account asks for its password', async ({ page }) => {
  await playProvider(page, EMAIL);
  instrumentPage(page);

  await signInAtProvider(page);
  await expect(page.getByRole('heading', { name: 'Link your Example Provider account' })).toBeVisible();
  await expect(page.getByText(EMAIL)).toBeVisible();
  await expect(page.getByLabel('Password')).toHaveAttribute('type', 'password');
  assertPageClean(page);

  await page.getByLabel('Password').fill('not the password');
  const refusal = page.waitForResponse((r) => r.request().method() === 'POST');
  await page.getByRole('button', { name: 'Link account' }).click();
  expect((await refusal).status()).toBe(403);
  await expect(page.getByText('The password is not correct.')).toBeVisible();
  instrumentPage(page);
  const names = (await page.context().cookies()).map((cookie) => cookie.name);
  expect(names).not.toContain('hearth_ui_session');

  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Link account' }).click();
  await page.waitForURL(/\/ui\/account/);
  await page.goto(`${BASE_URL}/ui/account/linked-accounts`);
  await expect(page.getByRole('heading', { name: 'Example Provider' })).toBeVisible();

  const unlink = page.getByTestId('unlink-form');
  await unlink.getByLabel('Current password').fill(PASSWORD);
  await unlink.getByRole('button', { name: 'Unlink' }).click();
  await page.waitForURL(/\/ui\/realms\/ui-federation\/login/);
  await expect(page.getByText('You are signed out on all devices.')).toBeVisible();
  assertPageClean(page);
});
