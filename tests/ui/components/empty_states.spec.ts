import { test, expect } from '@playwright/test';
import { AUTH_DIR } from '../helpers/actions';
import { instrumentPage, assertPageClean } from '../helpers/assertions';
import * as path from 'path';

const BASE_URL = process.env.HEARTH_URL ?? 'http://127.0.0.1:8420';

test.use({ storageState: path.join(AUTH_DIR, 'admin.json') });

/** Declared in tests/ui/hearth.yaml: a realm that no spec writes to. */
const emptyRealm = 'ui-empty';

test.describe('Empty state partials', () => {
  test.beforeAll(async ({ request }) => {
    const resp = await request.get(`${BASE_URL}/ui/admin/realms/${emptyRealm}/users`);
    expect(
      resp.status(),
      `realm '${emptyRealm}' is missing: start Hearth with --config tests/ui/hearth.yaml`,
    ).toBe(200);
  });

  test.beforeEach(async ({ page }) => {
    instrumentPage(page);
  });

  test.afterEach(async ({ page }) => {
    assertPageClean(page);
  });

  test('users list shows _empty.html partial when realm has no users', async ({ page }) => {
    await page.goto(`${BASE_URL}/ui/admin/realms/${emptyRealm}/users`);

    // _empty.html renders "No users yet"
    await expect(page.locator('#main')).toContainText('No users yet', { timeout: 10_000 });
    // And offers a create action — not a blank page
    await expect(page.locator('a[href*="/users/new"], a[href*="/users/invite"]').first()).toBeVisible();
  });

  test('applications list shows _empty.html partial when realm has no apps', async ({ page }) => {
    await page.goto(`${BASE_URL}/ui/admin/realms/${emptyRealm}/applications`);

    // _empty.html renders "No applications yet"
    await expect(page.locator('#main')).toContainText('No applications yet', { timeout: 10_000 });
    // And offers a "create first" CTA — not a blank page
    await expect(
      page.locator(`a[href="/ui/admin/realms/${emptyRealm}/applications/new"]`).first(),
    ).toBeVisible();
  });

  test('organizations list shows _empty.html partial when realm has no orgs', async ({ page }) => {
    await page.goto(`${BASE_URL}/ui/admin/realms/${emptyRealm}/organizations`);

    // _empty.html renders "No organizations yet"
    await expect(page.locator('#main')).toContainText('No organizations yet', { timeout: 10_000 });
    await expect(
      page.locator(`a[href="/ui/admin/realms/${emptyRealm}/organizations/new"]`).first(),
    ).toBeVisible();
  });

  test('groups list shows empty state when realm has no groups', async ({ page }) => {
    await page.goto(`${BASE_URL}/ui/admin/realms/${emptyRealm}/groups`);

    // list.html empty branch renders "No groups yet"
    await expect(page.locator('#main')).toContainText('No groups yet', { timeout: 10_000 });
    await expect(
      page.locator(`a[href="/ui/admin/realms/${emptyRealm}/groups/new"]`).first(),
    ).toBeVisible();
  });
});
