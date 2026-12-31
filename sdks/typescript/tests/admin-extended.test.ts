/**
 * §5.2 — Admin CRUD extended: Clients, Roles, Groups, Organizations.
 * TDD tests written before implementation.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { AdminClient } from "../src/admin.js";
import { ConfigurationError } from "../src/errors.js";

const BASE = "https://auth.example.com";
const REALM = "11111111-1111-1111-1111-111111111111";
const TOKEN = "admin-token";

function makeAdmin() {
  return new AdminClient(BASE, REALM, TOKEN);
}

function mockOk(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function mockNoContent() {
  return new Response(null, { status: 204 });
}

beforeEach(() => vi.stubGlobal("fetch", vi.fn()));
afterEach(() => vi.unstubAllGlobals());

// ── Users ──────────────────────────────────────────────────────────────────

describe("AdminClient — Users", () => {
  it("sendPasswordEmail POSTs /admin/users/:id/password-email and returns the kind", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ kind: "PASSWORD_EMAIL_KIND_SETUP" }));
    const kind = await makeAdmin().sendPasswordEmail("u1");
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/admin/users/u1/password-email`);
    expect(init.method).toBe("POST");
    expect(kind).toBe("PASSWORD_EMAIL_KIND_SETUP");
  });
});

// ── OAuth Clients ──────────────────────────────────────────────────────────

describe("AdminClient — ids that change the route", () => {
  const calls: Record<string, (admin: AdminClient, id: string) => Promise<unknown>> = {
    getUser: (a, id) => a.getUser(id),
    updateUser: (a, id) => a.updateUser(id, {}),
    deleteUser: (a, id) => a.deleteUser(id),
    sendPasswordEmail: (a, id) => a.sendPasswordEmail(id),
    getRealm: (a, id) => a.getRealm(id),
    deleteRealm: (a, id) => a.deleteRealm(id),
    getClient: (a, id) => a.getClient(id),
    updateClient: (a, id) => a.updateClient(id, {}),
    regenerateClientSecret: (a, id) => a.regenerateClientSecret(id),
    deleteClient: (a, id) => a.deleteClient(id),
    getRole: (a, id) => a.getRole(id),
    updateRole: (a, id) => a.updateRole(id, {}),
    deleteRole: (a, id) => a.deleteRole(id),
    getGroup: (a, id) => a.getGroup(id),
    updateGroup: (a, id) => a.updateGroup(id, {}),
    deleteGroup: (a, id) => a.deleteGroup(id),
    getOrganization: (a, id) => a.getOrganization(id),
    updateOrganization: (a, id) => a.updateOrganization(id, {}),
    deleteOrganization: (a, id) => a.deleteOrganization(id),
    listUserRoles: (a, id) => a.listUserRoles(id),
    assignUserRole: (a, id) => a.assignUserRole(id, { role_id: "r1" }),
    unassignRole: (a, id) => a.unassignRole(id),
    listMembers: (a, id) => a.listMembers(id),
    addMember: (a, id) => a.addMember(id, { user_id: "u1", role: "member" }),
    "updateMember, organization": (a, id) => a.updateMember(id, "u1", { role: "admin" }),
    "updateMember, user": (a, id) => a.updateMember("o1", id, { role: "admin" }),
    "removeMember, organization": (a, id) => a.removeMember(id, "u1"),
    "removeMember, user": (a, id) => a.removeMember("o1", id),
    listInvitations: (a, id) => a.listInvitations(id),
    createInvitation: (a, id) => a.createInvitation(id, { email: "a@b.test", role: "member" }),
    "revokeInvitation, organization": (a, id) => a.revokeInvitation(id, "i1"),
    "revokeInvitation, invitation": (a, id) => a.revokeInvitation("o1", id),
    "listMemberRoles, organization": (a, id) => a.listMemberRoles(id, "u1"),
    "listMemberRoles, user": (a, id) => a.listMemberRoles("o1", id),
    "addMemberRole, organization": (a, id) => a.addMemberRole(id, "u1", "r"),
    "addMemberRole, user": (a, id) => a.addMemberRole("o1", id, "r"),
    "removeMemberRole, organization": (a, id) => a.removeMemberRole(id, "u1", "r"),
    "removeMemberRole, user": (a, id) => a.removeMemberRole("o1", id, "r"),
    "removeMemberRole, role": (a, id) => a.removeMemberRole("o1", "u1", id),
  };

  it.each(Object.keys(calls))("%s refuses them and sends nothing", async (name) => {
    for (const id of ["", ".", ".."]) {
      await expect(calls[name](makeAdmin(), id)).rejects.toThrow(ConfigurationError);
    }
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe("AdminClient — OAuth Clients CRUD", () => {
  it("updateClient sends the words that the route reads", async () => {
    // PATCH takes any other string for the default, so the proto names that
    // create and register use must not be sent here.
    const cases = [
      ["CLIENT_TRUST_LEVEL_FIRST_PARTY", "first_party", "INTROSPECTION", "introspection"],
      ["first_party", "first_party", "introspection", "introspection"],
      ["CLIENT_TRUST_LEVEL_THIRD_PARTY", "third_party", "DECISION", "decision"],
      ["third_party", "third_party", "EMBEDDED", "embedded"],
    ] as const;
    for (const [trust, trustWord, mode, modeWord] of cases) {
      vi.mocked(fetch).mockResolvedValue(mockOk({ client_id: "cli1" }));
      await makeAdmin().updateClient("cli1", {
        trust_level: trust,
        access_token_authorization: mode,
      });
      const [, init] = vi.mocked(fetch).mock.lastCall as [string, RequestInit];
      expect(JSON.parse(init.body as string)).toEqual({
        trust_level: trustWord,
        access_token_authorization: modeWord,
      });
    }
  });

  it("updateClient refuses an unknown trust level", async () => {
    const params = { trust_level: "CLIENT_TRUST_LEVEL_UNSPECIFIED" } as never;
    await expect(makeAdmin().updateClient("cli1", params)).rejects.toThrow(ConfigurationError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("createClient POSTs to /admin/applications", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ client_id: "cli1", client_name: "My App" }, 201));
    const admin = makeAdmin();
    const result = await admin.createClient({
      client_name: "My App",
      redirect_uris: ["https://app.example.com/cb"],
    });
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/admin/applications`);
    expect(init.method).toBe("POST");
    expect(result).toMatchObject({ client_id: "cli1" });
  });

  it("getClient GETs /admin/applications/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ client_id: "cli1" }));
    await makeAdmin().getClient("cli1");
    const [url] = vi.mocked(fetch).mock.calls[0] as [string];
    expect(url).toBe(`${BASE}/admin/applications/cli1`);
  });

  // The server mounts the whole client family at /admin/applications*: the
  // mutation route is PATCH /admin/applications/{id}. /admin/clients* is not a
  // route at all — every call to it 404s
  // (audit 2026-08-28 §25.4, §25.18).
  it("updateClient PATCHes /admin/applications/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ client_id: "cli1", client_name: "Updated" }));
    await makeAdmin().updateClient("cli1", { client_name: "Updated" });
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/admin/applications/cli1`);
    expect(init.method).toBe("PATCH");
  });

  it("regenerateClientSecret POSTs /admin/applications/:id/regenerate-secret and returns the new secret", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ client_id: "cli1", client_secret: "new-secret" }));
    const result = await makeAdmin().regenerateClientSecret("cli1");
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/admin/applications/cli1/regenerate-secret`);
    expect(init.method).toBe("POST");
    expect(result.client_secret).toBe("new-secret");
  });

  it("deleteClient DELETEs /admin/applications/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockNoContent());
    await makeAdmin().deleteClient("cli1");
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/admin/applications/cli1`);
    expect(init.method).toBe("DELETE");
  });

  it("listClients GETs /admin/applications", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ items: [], next_cursor: null }));
    const result = await makeAdmin().listClients();
    const [url] = vi.mocked(fetch).mock.calls[0] as [string];
    expect(url).toContain("/admin/applications");
    expect(result).toMatchObject({ items: [] });
  });
});

// ── Roles ──────────────────────────────────────────────────────────────────

describe("AdminClient — Roles CRUD", () => {
  it("createRole POSTs to /admin/roles", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ id: "role1", name: "editor" }, 201));
    const result = await makeAdmin().createRole({ name: "editor" });
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/admin/roles`);
    expect(init.method).toBe("POST");
    expect(result).toMatchObject({ id: "role1" });
  });

  it("getRole GETs /admin/roles/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ id: "role1" }));
    await makeAdmin().getRole("role1");
    const [url] = vi.mocked(fetch).mock.calls[0] as [string];
    expect(url).toBe(`${BASE}/admin/roles/role1`);
  });

  it("updateRole PATCHes /admin/roles/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ id: "role1" }));
    await makeAdmin().updateRole("role1", { name: "super-editor" });
    const [, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(init.method).toBe("PATCH");
  });

  it("deleteRole DELETEs /admin/roles/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockNoContent());
    await makeAdmin().deleteRole("role1");
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/admin/roles/role1`);
    expect(init.method).toBe("DELETE");
  });

  it("listRoles GETs /admin/roles", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ items: [], next_cursor: null }));
    await makeAdmin().listRoles();
    const [url] = vi.mocked(fetch).mock.calls[0] as [string];
    expect(url).toContain("/admin/roles");
  });
});

// ── Groups ─────────────────────────────────────────────────────────────────

describe("AdminClient — Groups CRUD", () => {
  it("createGroup POSTs to /admin/groups", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ id: "grp1", name: "engineers" }, 201));
    const result = await makeAdmin().createGroup({ name: "engineers", slug: "engineers" });
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/admin/groups`);
    expect(init.method).toBe("POST");
    expect(result).toMatchObject({ id: "grp1" });
  });

  it("getGroup GETs /admin/groups/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ id: "grp1" }));
    await makeAdmin().getGroup("grp1");
    const [url] = vi.mocked(fetch).mock.calls[0] as [string];
    expect(url).toBe(`${BASE}/admin/groups/grp1`);
  });

  it("updateGroup PATCHes /admin/groups/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ id: "grp1" }));
    await makeAdmin().updateGroup("grp1", { name: "senior-engineers" });
    const [, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(init.method).toBe("PATCH");
  });

  it("deleteGroup DELETEs /admin/groups/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockNoContent());
    await makeAdmin().deleteGroup("grp1");
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/admin/groups/grp1`);
    expect(init.method).toBe("DELETE");
  });

  it("listGroups GETs /admin/groups", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ items: [], next_cursor: null }));
    await makeAdmin().listGroups();
    const [url] = vi.mocked(fetch).mock.calls[0] as [string];
    expect(url).toContain("/admin/groups");
  });
});

// ── Organizations ──────────────────────────────────────────────────────────

const ORG = {
  id: "0b6c1f0e-0000-4000-8000-000000000001",
  slug: "acme",
  display_name: "Acme",
  status: "active",
  member_limit: null,
  mfa_required: false,
  attributes: { tier: "gold" },
  created_at: 1_700_000_000_000_000,
  updated_at: 1_700_000_000_000_000,
};

function lastCall(): [string, RequestInit] {
  const calls = vi.mocked(fetch).mock.calls;
  return calls[calls.length - 1] as [string, RequestInit];
}

describe("AdminClient — Organizations", () => {
  it("listOrganizations GETs /admin/organizations with page options and decodes the page", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ items: [ORG], next_cursor: "50" }));
    const page = await makeAdmin().listOrganizations({ limit: 50, cursor: "0" });
    const [url, init] = lastCall();
    const parsed = new URL(url);
    expect(parsed.pathname).toBe("/admin/organizations");
    expect(parsed.searchParams.get("limit")).toBe("50");
    expect(parsed.searchParams.get("cursor")).toBe("0");
    expect(init.method).toBe("GET");
    expect(page).toEqual({ items: [ORG], next_cursor: "50" });
  });

  it("listOrganizations maps an absent next_cursor to null", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ items: [] }));
    expect(await makeAdmin().listOrganizations()).toEqual({ items: [], next_cursor: null });
    expect(lastCall()[0]).toBe(`${BASE}/admin/organizations`);
  });

  it("createOrganization POSTs the snake_case body and decodes the 201", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk(ORG, 201));
    const org = await makeAdmin().createOrganization({
      slug: "acme",
      display_name: "Acme",
      mfa_required: true,
      attributes: { tier: "gold" },
    });
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/organizations`);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({
      slug: "acme",
      display_name: "Acme",
      mfa_required: true,
      attributes: { tier: "gold" },
    });
    expect(new Headers(init.headers).get("X-Realm-ID")).toBe(REALM);
    expect(org).toEqual(ORG);
  });

  it("getOrganization GETs /admin/organizations/:id", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk(ORG));
    const org = await makeAdmin().getOrganization(ORG.id);
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/organizations/${ORG.id}`);
    expect(init.method).toBe("GET");
    expect(org.slug).toBe("acme");
  });

  it("updateOrganization PATCHes only the given fields", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ ...ORG, status: "suspended" }));
    const org = await makeAdmin().updateOrganization(ORG.id, { status: "suspended" });
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/organizations/${ORG.id}`);
    expect(init.method).toBe("PATCH");
    expect(JSON.parse(String(init.body))).toEqual({ status: "suspended" });
    expect(org.status).toBe("suspended");
  });

  it("deleteOrganization DELETEs /admin/organizations/:id and accepts 204", async () => {
    vi.mocked(fetch).mockResolvedValue(mockNoContent());
    await expect(makeAdmin().deleteOrganization(ORG.id)).resolves.toBeUndefined();
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/organizations/${ORG.id}`);
    expect(init.method).toBe("DELETE");
  });

  it("listMemberRoles GETs the member's extra roles and returns the names", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ items: ["billing", "support"] }));
    const roles = await makeAdmin().listMemberRoles(ORG.id, "usr_1");
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/organizations/${ORG.id}/members/usr_1/roles`);
    expect(init.method).toBe("GET");
    expect(roles).toEqual(["billing", "support"]);
  });

  it("addMemberRole POSTs {role_name} and accepts 204", async () => {
    vi.mocked(fetch).mockResolvedValue(mockNoContent());
    await expect(makeAdmin().addMemberRole(ORG.id, "usr_1", "billing")).resolves.toBeUndefined();
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/organizations/${ORG.id}/members/usr_1/roles`);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ role_name: "billing" });
  });

  it("addMemberRole throws HearthError 409 when the user is not a member", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ error: "not a member" }, 409));
    await expect(makeAdmin().addMemberRole(ORG.id, "usr_2", "billing")).rejects.toMatchObject({
      status: 409,
      body: { error: "not a member" },
    });
  });

  it("removeMemberRole DELETEs the role path", async () => {
    vi.mocked(fetch).mockResolvedValue(mockNoContent());
    await makeAdmin().removeMemberRole(ORG.id, "usr_1", "billing");
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/organizations/${ORG.id}/members/usr_1/roles/billing`);
    expect(init.method).toBe("DELETE");
  });

  it("exposes no method for the never-served /admin/orgs routes", () => {
    const admin = makeAdmin() as unknown as Record<string, unknown>;
    const dead = ["addOrgMember", "listOrgMembers", "removeOrgMember"];
    expect(dead.filter((name) => typeof admin[name] === "function")).toEqual([]);
  });
});

describe("AdminClient — a user's roles", () => {
  const ASSIGNMENT = {
    id: "a0000000-0000-0000-0000-000000000001",
    realm_id: REALM,
    subject: { type: "user", id: "b0000000-0000-0000-0000-000000000001" },
    role_id: "c0000000-0000-0000-0000-000000000001",
    scope: { type: "realm" },
    assigned_at: 1_700_000_000_000_000,
    assigned_by: null,
  };
  const lastCall = () => vi.mocked(fetch).mock.calls[0] as [string, RequestInit];

  it("listUserRoles GETs the assignments", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ items: [ASSIGNMENT] }));
    expect(await makeAdmin().listUserRoles("u1")).toEqual([ASSIGNMENT]);
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/users/u1/roles`);
    expect(init.method).toBe("GET");
  });

  it.each([
    { role_id: ASSIGNMENT.role_id },
    { role_id: ASSIGNMENT.role_id, org_id: "d0000000-0000-0000-0000-000000000001" },
  ])("assignUserRole POSTs %o and returns the assignment", async (params) => {
    vi.mocked(fetch).mockResolvedValue(mockOk(ASSIGNMENT, 201));
    expect((await makeAdmin().assignUserRole("u1", params)).id).toBe(ASSIGNMENT.id);
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/users/u1/roles`);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual(params);
  });

  it("assignUserRole throws HearthError 403 when the caller may not grant the role", async () => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ error: "forbidden" }, 403));
    await expect(
      makeAdmin().assignUserRole("u1", { role_id: ASSIGNMENT.role_id }),
    ).rejects.toMatchObject({ status: 403 });
  });

  it("unassignRole DELETEs the assignment", async () => {
    vi.mocked(fetch).mockResolvedValue(mockNoContent());
    await expect(makeAdmin().unassignRole(ASSIGNMENT.id)).resolves.toBeUndefined();
    const [url, init] = lastCall();
    expect(url).toBe(`${BASE}/admin/assignments/${ASSIGNMENT.id}`);
    expect(init.method).toBe("DELETE");
  });
});

describe("AdminClient — members and invitations of an organization", () => {
  const MEMBER = { user_id: "u1", role: "member", joined_at: 1 };
  const INVITATION = {
    id: "i1",
    email: "bob@example.com",
    role: "admin",
    status: "pending",
    created_at: 1,
    expires_at: 2,
  };
  const at = `${BASE}/admin/organizations/o1`;

  it.each<[string, (a: AdminClient) => Promise<unknown>, string, string, unknown, unknown]>([
    [
      "addMember",
      (a) => a.addMember("o1", { user_id: "u1", role: "member" }),
      "POST",
      "/members",
      { user_id: "u1", role: "member" },
      MEMBER,
    ],
    [
      "updateMember",
      (a) => a.updateMember("o1", "u1", { role: "admin" }),
      "PATCH",
      "/members/u1",
      { role: "admin" },
      { ...MEMBER, role: "admin" },
    ],
    ["removeMember", (a) => a.removeMember("o1", "u1"), "DELETE", "/members/u1", null, undefined],
    [
      "createInvitation",
      (a) => a.createInvitation("o1", { email: "bob@example.com", role: "admin" }),
      "POST",
      "/invitations",
      { email: "bob@example.com", role: "admin" },
      { ...INVITATION, email_sent: true },
    ],
    [
      "revokeInvitation",
      (a) => a.revokeInvitation("o1", "i1"),
      "DELETE",
      "/invitations/i1",
      null,
      undefined,
    ],
  ])("%s", async (_name, call, method, path, body, answer) => {
    vi.mocked(fetch).mockResolvedValue(answer ? mockOk(answer) : mockNoContent());
    expect(await call(makeAdmin())).toEqual(answer);
    const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
    expect(url).toBe(at + path);
    expect(init.method).toBe(method);
    expect(init.body ? JSON.parse(String(init.body)) : null).toEqual(body);
  });

  it.each<[string, (a: AdminClient) => Promise<unknown>, unknown]>([
    ["members", (a) => a.listMembers("o1", { limit: 2, cursor: "c" }), MEMBER],
    ["invitations", (a) => a.listInvitations("o1", { limit: 2, cursor: "c" }), INVITATION],
  ])("lists the %s by page", async (path, call, item) => {
    vi.mocked(fetch).mockResolvedValue(mockOk({ items: [item] }));
    expect(await call(makeAdmin())).toEqual({ items: [item], next_cursor: null });
    const [url] = vi.mocked(fetch).mock.calls[0] as [string];
    expect(url).toMatch(`${at}/${path}?`);
    expect(Object.fromEntries(new URL(url).searchParams)).toEqual({ limit: "2", cursor: "c" });
  });
});
