import * as fs from 'fs';
import * as path from 'path';

export const AUTH_DIR = path.join(__dirname, '..', '.auth');

/** Marks a read-only, side-effect-free test. Runs in the parallel project. */
export const SAFE = '@safe';

/** Marks a test that creates or destroys real data.
 *  The `destructive` Playwright project runs these sequentially (workers: 1)
 *  to prevent fixture races.
 */
export const DESTRUCTIVE = '@destructive';

/** Absolute path to the admin browser session storageState. */
export function adminStorageState(): string {
  return path.join(AUTH_DIR, 'admin.json');
}

export interface Credentials {
  realm_id: string;
  user_id: string;
  access_token: string;
  refresh_token: string;
}

/** Read API credentials written by globalSetup (bootstrap.ts). */
export function loadCredentials(): Credentials {
  const p = path.join(AUTH_DIR, 'credentials.json');
  if (!fs.existsSync(p)) {
    throw new Error(`credentials.json not found at ${p}. Did globalSetup run?`);
  }
  return JSON.parse(fs.readFileSync(p, 'utf-8')) as Credentials;
}

/** An application of the test's own: withdrawing a user's consent also ends its device codes. */
export async function createApp(name: string): Promise<string> {
  const creds = loadCredentials();
  const created = await fetch(`${process.env.HEARTH_URL ?? 'http://127.0.0.1:8420'}/admin/applications`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${creds.access_token}`,
      'X-Realm-ID': creds.realm_id,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      client_name: name,
      redirect_uris: ['https://example.com/callback'],
      grant_types: ['authorization_code', 'urn:ietf:params:oauth:grant-type:device_code'],
    }),
  });
  if (created.status !== 201) throw new Error(`create app: ${created.status} ${await created.text()}`);
  return ((await created.json()) as { client_id: string }).client_id;
}
