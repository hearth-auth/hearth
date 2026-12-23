import { cookies } from "next/headers";
import { redirect } from "next/navigation";

export default async function Home() {
  const cookieStore = await cookies();
  const accessToken = cookieStore.get("access_token")?.value;

  if (accessToken) {
    redirect("/dashboard");
  }

  return (
    <main>
      <h1>Hearth Next.js Example</h1>
      <p style={{ margin: "1rem 0" }}>
        This app demonstrates OIDC authentication + RBAC with Hearth.
      </p>
      {/* Not a <Link>: Next.js would prefetch it, and so start a login. */}
      <a href="/api/auth/login">
        <button>Sign in with Hearth</button>
      </a>
    </main>
  );
}
