import { NextResponse } from "next/server";
import { COOKIE_OPTIONS, REDIRECT_URI, hearth } from "@/lib/hearth";

export const dynamic = "force-dynamic";

export async function GET() {
  // The SDK creates the PKCE verifier (RFC 7636) and the `state`.
  const { authorizationUrl, state, codeVerifier } = await hearth().beginLogin(
    REDIRECT_URI,
    "openid profile email",
  );
  const response = NextResponse.redirect(authorizationUrl);
  // The callback route checks both, so they belong to this browser only.
  const fiveMinutes = { ...COOKIE_OPTIONS, maxAge: 300 };
  response.cookies.set("pkce_verifier", codeVerifier, fiveMinutes);
  response.cookies.set("oauth_state", state, fiveMinutes);
  return response;
}
