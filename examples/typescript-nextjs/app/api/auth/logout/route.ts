import { NextRequest, NextResponse } from "next/server";
import { REDIRECT_URI, SESSION_COOKIES, hearth } from "@/lib/hearth";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const home = new URL("/", REDIRECT_URI).href;
  let target = home;

  // Deleting the cookies alone leaves the Hearth session and its tokens alive,
  // so send the browser to Hearth to end the session. Hearth needs the ID token.
  const idToken = req.cookies.get("id_token")?.value;
  if (idToken) {
    try {
      const { end_session_endpoint } = await hearth().discover();
      const url = new URL(end_session_endpoint as string);
      url.searchParams.set("id_token_hint", idToken);
      url.searchParams.set("post_logout_redirect_uri", home);
      target = url.href;
    } catch (err) {
      console.error("Hearth is unreachable; signed out of this app only", err);
    }
  }

  const response = NextResponse.redirect(target);
  SESSION_COOKIES.forEach((name) => response.cookies.delete(name));
  return response;
}
