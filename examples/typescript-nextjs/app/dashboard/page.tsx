import { cookies } from "next/headers";
import { hearth } from "@/lib/hearth";

// A server component: it reads the HttpOnly cookie, so the token never reaches
// JavaScript in the browser. middleware.ts runs before it.
export default async function DashboardPage() {
  const token = (await cookies()).get("access_token")?.value ?? "";
  const claims = await hearth().verifyToken(token);

  return (
    <main>
      <h1>Dashboard</h1>
      <p style={{ margin: "1rem 0 0.5rem" }}>
        Signed in as <code>{claims.subject()}</code>.
      </p>

      {claims.hasRole("admin") && (
        <p style={{ color: "green" }}>
          ✓ You have the <strong>admin</strong> role.
        </p>
      )}

      {claims.hasPermission("docs.publish") ? (
        <p style={{ color: "green" }}>
          ✓ You can publish (<code>docs.publish</code> permission).
        </p>
      ) : (
        <p style={{ color: "#999" }}>
          ✗ No <code>docs.publish</code> permission.
        </p>
      )}

      <p style={{ marginTop: "1.5rem" }}>
        {/* A plain link: next/link would prefetch the logout route. */}
        <a href="/api/auth/logout">Sign out</a>
      </p>
    </main>
  );
}
