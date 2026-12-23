import { HearthClient } from "@hearth-auth/sdk";

export const REDIRECT_URI = process.env.HEARTH_REDIRECT_URI!;

let client: HearthClient | undefined;

/** The one Hearth client of this app: it caches the realm's signing keys. */
export function hearth(): HearthClient {
  // Built on first use, so that `npm run build` works without env vars.
  client ??= new HearthClient({
    issuerUrl: process.env.HEARTH_ISSUER!,
    clientId: process.env.HEARTH_CLIENT_ID!,
  });
  return client;
}

/** Where this app keeps the session. JavaScript cannot read these cookies. */
export const SESSION_COOKIES = ["access_token", "refresh_token", "id_token"];

export const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  path: "/",
} as const;
