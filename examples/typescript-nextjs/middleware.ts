import { NextRequest, NextResponse } from "next/server";
import { TokenVerificationError } from "@hearth-auth/sdk";
import { hearth, SESSION_COOKIES } from "./lib/hearth";

// Protect every route under /dashboard.
export const config = { matcher: ["/dashboard/:path*"] };

export async function middleware(req: NextRequest) {
  const token = req.cookies.get("access_token")?.value;

  if (!token) {
    return NextResponse.redirect(new URL("/", req.url));
  }

  try {
    // Signature, issuer, audience and expiry.
    await hearth().verifyToken(token);
    return NextResponse.next();
  } catch (err) {
    // Hearth's signing keys cannot be fetched: the session may be good.
    if (!(err instanceof TokenVerificationError)) {
      return new NextResponse("Sign-in check unavailable", { status: 503 });
    }
    const response = NextResponse.redirect(new URL("/", req.url));
    SESSION_COOKIES.forEach((name) => response.cookies.delete(name));
    return response;
  }
}
