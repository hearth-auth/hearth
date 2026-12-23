import { NextRequest, NextResponse } from "next/server";
import { cookies } from "next/headers";
import { COOKIE_OPTIONS, REDIRECT_URI, hearth } from "@/lib/hearth";

export async function GET(req: NextRequest) {
  const { searchParams } = req.nextUrl;
  const code = searchParams.get("code");
  const returnedState = searchParams.get("state");
  const error = searchParams.get("error");

  if (error) {
    return NextResponse.redirect(new URL(`/?error=${error}`, req.url));
  }

  const cookieStore = await cookies();
  const savedState = cookieStore.get("oauth_state")?.value;
  const codeVerifier = cookieStore.get("pkce_verifier")?.value;

  // Constant-time state comparison would be ideal; NextResponse.redirect on
  // mismatch is safe because we don't expose any token material.
  if (!code || !returnedState || returnedState !== savedState || !codeVerifier) {
    return NextResponse.redirect(new URL("/?error=invalid_state", req.url));
  }

  // Exchange the authorization code for tokens.
  const tokens = await hearth().completeLogin(code, codeVerifier, REDIRECT_URI);

  const response = NextResponse.redirect(new URL("/dashboard", req.url));

  // Store tokens in HTTP-only cookies — never expose them to JavaScript.
  const week = 60 * 60 * 24 * 7;
  response.cookies.set("access_token", tokens.access_token, {
    ...COOKIE_OPTIONS,
    maxAge: tokens.expires_in,
  });
  // A refresh token is issued only when the client may use the refresh grant.
  if (tokens.refresh_token) {
    response.cookies.set("refresh_token", tokens.refresh_token, { ...COOKIE_OPTIONS, maxAge: week });
  }
  // The logout route sends the ID token to Hearth to name the session.
  if (tokens.id_token) {
    response.cookies.set("id_token", tokens.id_token, { ...COOKIE_OPTIONS, maxAge: week });
  }

  // Clean up PKCE cookies.
  response.cookies.delete("pkce_verifier");
  response.cookies.delete("oauth_state");

  return response;
}
