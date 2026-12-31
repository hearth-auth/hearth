import createClient, { type Client } from "openapi-fetch";
import { DEFAULT_HTTP_TIMEOUT_MS, fetchOrExplain, HearthError } from "./client.js";
import { ConfigurationError } from "./errors.js";
import { isUuid } from "./hearth-client.js";
import { readTextCapped } from "./read-capped.js";
import { requireSecureUrl } from "./secure-url.js";
import type { components, paths } from "./generated/admin/schema.js";
import type {
  CreateUserParams,
  PageOptions,
  PageResponse,
  Realm,
  UpdateUserParams,
  User,
} from "./types.js";

type Schemas = components["schemas"];

/** 16 MiB: a page of a list can be large. */
const MAX_ADMIN_ANSWER_BYTES = 16 << 20;

/** An organization, as `GET /admin/organizations/{id}` returns it. */
export type Organization = Schemas["AdminOrganization"];
/** Body of `POST /admin/organizations`. `mfa_required` defaults to `false`. */
export type CreateOrganizationParams = Omit<
  Schemas["AdminCreateOrganizationRequest"],
  "mfa_required"
> & { mfa_required?: boolean };
/** Body of `PATCH /admin/organizations/{id}`; absent fields are unchanged. */
export type UpdateOrganizationParams = Schemas["AdminUpdateOrganizationRequest"];

/** An OAuth 2.0 client, as the `/admin/applications` routes return it. */
export type AdminApplication = Schemas["v1OAuthClient"];
/** Body of `POST /admin/applications`. */
export type CreateApplicationParams = Schemas["v1RegisterClientRequest"];
/**
 * Body of `PATCH /admin/applications/{client_id}`; absent fields are unchanged.
 * `trust_level` and `access_token_authorization` accept the names that
 * `createClient` uses and the words that the route reads.
 */
export type UpdateApplicationParams = Omit<
  Schemas["v1UpdateClientRequest"],
  "trust_level" | "access_token_authorization"
> & {
  trust_level?: keyof typeof TRUST_LEVEL_WORDS;
  access_token_authorization?: keyof typeof AUTHORIZATION_WORDS;
};

// The PATCH route takes a word it does not know for the default value, so the
// SDK sends only the words it does know.
const TRUST_LEVEL_WORDS = {
  CLIENT_TRUST_LEVEL_FIRST_PARTY: "first_party",
  CLIENT_TRUST_LEVEL_THIRD_PARTY: "third_party",
  first_party: "first_party",
  third_party: "third_party",
} as const;
const AUTHORIZATION_WORDS = {
  EMBEDDED: "embedded",
  INTROSPECTION: "introspection",
  DECISION: "decision",
  embedded: "embedded",
  introspection: "introspection",
  decision: "decision",
} as const;

function word<K extends string>(words: Record<K, string>, field: string, value?: K) {
  if (value === undefined) return undefined;
  if (!Object.keys(words).includes(value)) {
    throw new ConfigurationError(`AdminClient: unknown ${field} "${value}"`);
  }
  return words[value];
}

/** A role, as the `/admin/roles` routes return it. */
export type AdminRole = Schemas["AdminRole"];
/** Body of `POST /admin/roles`. */
export type CreateRoleParams = Schemas["AdminCreateRoleRequest"];
/** Body of `PATCH /admin/roles/{id}`; absent fields are unchanged. */
export type UpdateRoleParams = Schemas["AdminUpdateRoleRequest"];
/** One role that a user holds, for the whole realm or inside one organization. */
export type RoleAssignment = Schemas["AdminRoleAssignment"];
/** Body of `POST /admin/users/{id}/roles`; without `org_id` the role holds in the whole realm. */
export type AssignUserRoleParams = Schemas["AdminAssignRoleRequest"];

/** A group, as the `/admin/groups` routes return it. */
export type AdminGroup = Schemas["AdminGroup"];
/** Body of `POST /admin/groups`. */
export type CreateGroupParams = Schemas["AdminCreateGroupRequest"];
/** Body of `PATCH /admin/groups/{id}`; absent fields are unchanged. */
export type UpdateGroupParams = Schemas["AdminUpdateGroupRequest"];

/** A member of an organization; `role` is `owner`, `admin` or `member`. */
export type OrganizationMember = Schemas["AdminOrganizationMember"];
/** Body of `POST /admin/organizations/{id}/members`. */
export type AddMemberParams = Schemas["AdminAddOrganizationMemberRequest"];
/** Body of `PATCH /admin/organizations/{id}/members/{user_id}`. */
export type UpdateMemberParams = Schemas["AdminUpdateOrganizationMemberRequest"];
/** An invitation to an organization. */
export type OrganizationInvitation = Schemas["AdminOrganizationInvitation"];
/** Body of `POST /admin/organizations/{id}/invitations`. */
export type CreateInvitationParams = Schemas["AdminCreateOrganizationInvitationRequest"];

/**
 * Admin API client for Hearth.
 *
 * Requires a valid admin access token. All operations go through
 * the /admin/* endpoints which enforce RBAC admin role checks.
 *
 * Routes and path parameters are typed by the client generated from
 * `docs/api/openapi.json` (`src/generated/admin/`, `make sdk-admin-gen`); the
 * generated names stay internal.
 *
 * Every non-2xx response throws {@link HearthError} carrying the HTTP status
 * and the response body (parsed JSON, or the raw text when it is not JSON).
 */
export class AdminClient {
  private readonly api: Client<paths>;

  /**
   * @param baseUrl - Root URL of the Hearth instance.
   * @param realmId - Realm to administer; sent as `X-Realm-ID`.
   * @param accessToken - Token whose subject holds the admin role in that realm.
   * @param httpTimeout - Time limit of each HTTP request in milliseconds.
   * @throws {@link ConfigurationError} when any argument is empty.
   */
  constructor(
    baseUrl: string,
    realmId: string,
    accessToken: string,
    httpTimeout = DEFAULT_HTTP_TIMEOUT_MS,
  ) {
    if (!baseUrl) throw new ConfigurationError("AdminClient: baseUrl is required");
    if (!realmId) throw new ConfigurationError("AdminClient: realmId is required");
    if (!accessToken) throw new ConfigurationError("AdminClient: accessToken is required");
    if (!isUuid(realmId)) {
      throw new ConfigurationError(
        "AdminClient: realmId must be the realm's UUID (GET /admin/realms, or the " +
          "realm page of the console), not its name",
      );
    }
    requireSecureUrl(baseUrl, "AdminClient baseUrl");
    this.api = createClient<paths>({
      baseUrl: baseUrl.replace(/\/$/, ""),
      headers: { "X-Realm-ID": realmId, Authorization: `Bearer ${accessToken}` },
      fetch: (request) => forwardToGlobalFetch(request, httpTimeout),
    });
    // A URL parser resolves "." and "..", also percent-encoded, so such an id
    // would send the call to another route.
    this.api.use({
      onRequest({ params }) {
        for (const [name, id] of Object.entries(params.path ?? {})) {
          if (["", ".", ".."].includes(String(id))) {
            throw new ConfigurationError(
              `AdminClient: ${name} "${id}" cannot be used in a URL path`,
            );
          }
        }
      },
    });
  }

  // === Users ===

  /** POST /admin/users — create a user. */
  async createUser(params: CreateUserParams): Promise<User> {
    const user = await unwrap(
      this.api.POST("/admin/users", {
        body: { email: params.email, display_name: params.displayName },
      }),
    );
    return toUser(user);
  }

  /** GET /admin/users — list users with pagination. */
  async listUsers(options?: PageOptions): Promise<PageResponse<User>> {
    const result = await unwrap(this.api.GET("/admin/users", { params: { query: page(options) } }));
    return { items: (result.items ?? []).map(toUser), next_cursor: result.next_cursor ?? null };
  }

  /** GET /admin/users/:id — get a user by ID. */
  async getUser(userId: string): Promise<User> {
    return toUser(
      await unwrap(this.api.GET("/admin/users/{id}", { params: { path: { id: userId } } })),
    );
  }

  /** PATCH /admin/users/:id — update a user. */
  async updateUser(userId: string, params: UpdateUserParams): Promise<User> {
    const user = await unwrap(
      this.api.PATCH("/admin/users/{id}", {
        params: { path: { id: userId } },
        body: { email: params.email, display_name: params.displayName, status: params.status },
      }),
    );
    return toUser(user);
  }

  /** DELETE /admin/users/:id — delete a user. */
  async deleteUser(userId: string): Promise<void> {
    await unwrap(this.api.DELETE("/admin/users/{id}", { params: { path: { id: userId } } }));
  }

  /**
   * POST /admin/users/:id/password-email — email the user a single-use link
   * to choose a password: the welcome email for a user with no password, the
   * reset email for a user with one. Returns the kind the server sent,
   * `PASSWORD_EMAIL_KIND_SETUP` or `PASSWORD_EMAIL_KIND_RESET`.
   */
  async sendPasswordEmail(userId: string): Promise<string> {
    const res = await unwrap(
      this.api.POST("/admin/users/{id}/password-email", { params: { path: { id: userId } } }),
    );
    return res.kind ?? "PASSWORD_EMAIL_KIND_UNSPECIFIED";
  }

  // === Realms ===
  //
  // Realms are provisioned via hearth.yaml, not the admin API. There is no
  // `createRealm`/`updateRealm` client method: the server answers 405 with
  // "Realms are managed via hearth.yaml" to both POST /admin/realms and
  // PATCH /admin/realms/{id} (HEA-2171, audit 2026-08-28 §25.4). Only read
  // paths and deletion are exposed.

  /** GET /admin/realms — list realms with pagination. */
  async listRealms(options?: PageOptions): Promise<PageResponse<Realm>> {
    const result = await unwrap(
      this.api.GET("/admin/realms", { params: { query: page(options) } }),
    );
    return { items: (result.items ?? []).map(toRealm), next_cursor: result.next_cursor ?? null };
  }

  /** GET /admin/realms/:id — get a realm by ID. */
  async getRealm(realmId: string): Promise<Realm> {
    return toRealm(
      await unwrap(this.api.GET("/admin/realms/{id}", { params: { path: { id: realmId } } })),
    );
  }

  /** DELETE /admin/realms/:id — delete a realm. */
  async deleteRealm(realmId: string): Promise<void> {
    await unwrap(this.api.DELETE("/admin/realms/{id}", { params: { path: { id: realmId } } }));
  }

  // === OAuth Clients ===

  /** POST /admin/applications — register an OAuth 2.0 client. */
  async createClient(params: CreateApplicationParams): Promise<AdminApplication> {
    return unwrap(this.api.POST("/admin/applications", { body: params }));
  }

  /** GET /admin/applications/:id — get a client by ID. */
  async getClient(clientId: string): Promise<AdminApplication> {
    return unwrap(
      this.api.GET("/admin/applications/{client_id}", {
        params: { path: { client_id: clientId } },
      }),
    );
  }

  /** PATCH /admin/applications/:id — update a client. */
  async updateClient(clientId: string, params: UpdateApplicationParams): Promise<AdminApplication> {
    return unwrap(
      this.api.PATCH("/admin/applications/{client_id}", {
        params: { path: { client_id: clientId } },
        // The generated type knows only the proto names.
        body: {
          ...params,
          trust_level: word(TRUST_LEVEL_WORDS, "trust_level", params.trust_level),
          access_token_authorization: word(
            AUTHORIZATION_WORDS,
            "access_token_authorization",
            params.access_token_authorization,
          ),
        } as Schemas["v1UpdateClientRequest"],
      }),
    );
  }

  /**
   * POST /admin/applications/:id/regenerate-secret — replace a confidential
   * client's secret. The response carries the new `client_secret` once; the
   * old secret stops working immediately.
   */
  async regenerateClientSecret(clientId: string): Promise<AdminApplication> {
    return unwrap(
      this.api.POST("/admin/applications/{client_id}/regenerate-secret", {
        params: { path: { client_id: clientId } },
      }),
    );
  }

  /** DELETE /admin/applications/:id — delete a client. */
  async deleteClient(clientId: string): Promise<void> {
    await unwrap(
      this.api.DELETE("/admin/applications/{client_id}", {
        params: { path: { client_id: clientId } },
      }),
    );
  }

  /** GET /admin/applications — list clients with optional pagination. */
  async listClients(options?: PageOptions): Promise<PageResponse<AdminApplication>> {
    const result = await unwrap(
      this.api.GET("/admin/applications", { params: { query: page(options) } }),
    );
    return { items: result.items ?? [], next_cursor: result.next_cursor ?? null };
  }

  // === Roles ===

  /** POST /admin/roles — create a role. */
  async createRole(params: CreateRoleParams): Promise<AdminRole> {
    return unwrap(this.api.POST("/admin/roles", { body: params }));
  }

  /** GET /admin/roles/:id — get a role by ID. */
  async getRole(roleId: string): Promise<AdminRole> {
    return unwrap(this.api.GET("/admin/roles/{id}", { params: { path: { id: roleId } } }));
  }

  /** PATCH /admin/roles/:id — update a role. */
  async updateRole(roleId: string, params: UpdateRoleParams): Promise<AdminRole> {
    return unwrap(
      this.api.PATCH("/admin/roles/{id}", { params: { path: { id: roleId } }, body: params }),
    );
  }

  /** DELETE /admin/roles/:id — delete a role. */
  async deleteRole(roleId: string): Promise<void> {
    await unwrap(this.api.DELETE("/admin/roles/{id}", { params: { path: { id: roleId } } }));
  }

  /** GET /admin/roles — list roles with optional pagination. */
  async listRoles(options?: PageOptions): Promise<PageResponse<AdminRole>> {
    const result = await unwrap(this.api.GET("/admin/roles", { params: { query: page(options) } }));
    return { items: result.items, next_cursor: result.next_cursor ?? null };
  }

  /** GET /admin/users/:id/roles — the roles assigned to the user directly, not through a group. */
  async listUserRoles(userId: string): Promise<RoleAssignment[]> {
    const result = await unwrap(
      this.api.GET("/admin/users/{id}/roles", { params: { path: { id: userId } } }),
    );
    return result.items;
  }

  /**
   * POST /admin/users/:id/roles — give a user a role. The server refuses a
   * role with permissions that the caller does not hold (403).
   */
  async assignUserRole(userId: string, params: AssignUserRoleParams): Promise<RoleAssignment> {
    return unwrap(
      this.api.POST("/admin/users/{id}/roles", { params: { path: { id: userId } }, body: params }),
    );
  }

  /** DELETE /admin/assignments/:id — take a role away, by the `id` of its assignment. */
  async unassignRole(assignmentId: string): Promise<void> {
    await unwrap(
      this.api.DELETE("/admin/assignments/{id}", { params: { path: { id: assignmentId } } }),
    );
  }

  // === Groups ===

  /** POST /admin/groups — create a group. */
  async createGroup(params: CreateGroupParams): Promise<AdminGroup> {
    return unwrap(this.api.POST("/admin/groups", { body: params }));
  }

  /** GET /admin/groups/:id — get a group by ID. */
  async getGroup(groupId: string): Promise<AdminGroup> {
    return unwrap(this.api.GET("/admin/groups/{id}", { params: { path: { id: groupId } } }));
  }

  /** PATCH /admin/groups/:id — update a group. */
  async updateGroup(groupId: string, params: UpdateGroupParams): Promise<AdminGroup> {
    return unwrap(
      this.api.PATCH("/admin/groups/{id}", { params: { path: { id: groupId } }, body: params }),
    );
  }

  /** DELETE /admin/groups/:id — delete a group. */
  async deleteGroup(groupId: string): Promise<void> {
    await unwrap(this.api.DELETE("/admin/groups/{id}", { params: { path: { id: groupId } } }));
  }

  /** GET /admin/groups — list groups with optional pagination. */
  async listGroups(options?: PageOptions): Promise<PageResponse<AdminGroup>> {
    const result = await unwrap(
      this.api.GET("/admin/groups", { params: { query: page(options) } }),
    );
    return { items: result.items, next_cursor: result.next_cursor ?? null };
  }

  // === Organizations ===

  /** GET /admin/organizations — list organizations with pagination. */
  async listOrganizations(options?: PageOptions): Promise<PageResponse<Organization>> {
    const result = await unwrap(
      this.api.GET("/admin/organizations", { params: { query: page(options) } }),
    );
    return { items: result.items, next_cursor: result.next_cursor ?? null };
  }

  /** POST /admin/organizations — create an organization. */
  async createOrganization(params: CreateOrganizationParams): Promise<Organization> {
    return unwrap(
      this.api.POST("/admin/organizations", {
        // The generated type wants every field that has a default.
        body: params as Schemas["AdminCreateOrganizationRequest"],
      }),
    );
  }

  /** GET /admin/organizations/:id — get an organization by ID. */
  async getOrganization(orgId: string): Promise<Organization> {
    return unwrap(this.api.GET("/admin/organizations/{id}", { params: { path: { id: orgId } } }));
  }

  /**
   * PATCH /admin/organizations/:id — update an organization. A `slug` change
   * is refused with 400 (the slug is immutable).
   */
  async updateOrganization(orgId: string, params: UpdateOrganizationParams): Promise<Organization> {
    return unwrap(
      this.api.PATCH("/admin/organizations/{id}", {
        params: { path: { id: orgId } },
        body: params,
      }),
    );
  }

  /** DELETE /admin/organizations/:id — delete an organization. */
  async deleteOrganization(orgId: string): Promise<void> {
    await unwrap(this.api.DELETE("/admin/organizations/{id}", { params: { path: { id: orgId } } }));
  }

  /** GET /admin/organizations/:id/members — list the members with optional pagination. */
  async listMembers(
    orgId: string,
    options?: PageOptions,
  ): Promise<PageResponse<OrganizationMember>> {
    const result = await unwrap(
      this.api.GET("/admin/organizations/{id}/members", {
        params: { path: { id: orgId }, query: page(options) },
      }),
    );
    return { items: result.items, next_cursor: result.next_cursor ?? null };
  }

  /**
   * POST /admin/organizations/:id/members — make a user of the realm a member
   * at once, without an email. `createInvitation` asks the person first.
   */
  async addMember(orgId: string, params: AddMemberParams): Promise<OrganizationMember> {
    return unwrap(
      this.api.POST("/admin/organizations/{id}/members", {
        params: { path: { id: orgId } },
        body: params,
      }),
    );
  }

  /** PATCH /admin/organizations/:id/members/:userId — change a member's organization role. */
  async updateMember(
    orgId: string,
    userId: string,
    params: UpdateMemberParams,
  ): Promise<OrganizationMember> {
    return unwrap(
      this.api.PATCH("/admin/organizations/{id}/members/{user_id}", {
        params: { path: { id: orgId, user_id: userId } },
        body: params,
      }),
    );
  }

  /**
   * DELETE /admin/organizations/:id/members/:userId — remove a member, and the
   * roles that the user held in the organization. The last owner stays (409).
   */
  async removeMember(orgId: string, userId: string): Promise<void> {
    await unwrap(
      this.api.DELETE("/admin/organizations/{id}/members/{user_id}", {
        params: { path: { id: orgId, user_id: userId } },
      }),
    );
  }

  /** GET /admin/organizations/:id/invitations — list the invitations with optional pagination. */
  async listInvitations(
    orgId: string,
    options?: PageOptions,
  ): Promise<PageResponse<OrganizationInvitation>> {
    const result = await unwrap(
      this.api.GET("/admin/organizations/{id}/invitations", {
        params: { path: { id: orgId }, query: page(options) },
      }),
    );
    return { items: result.items, next_cursor: result.next_cursor ?? null };
  }

  /**
   * POST /admin/organizations/:id/invitations — invite a person by email. The
   * link is only in the email; `email_sent` says whether the email went out.
   */
  async createInvitation(
    orgId: string,
    params: CreateInvitationParams,
  ): Promise<OrganizationInvitation> {
    return unwrap(
      this.api.POST("/admin/organizations/{id}/invitations", {
        params: { path: { id: orgId } },
        body: params,
      }),
    );
  }

  /** DELETE /admin/organizations/:id/invitations/:invitationId — revoke an invitation. */
  async revokeInvitation(orgId: string, invitationId: string): Promise<void> {
    await unwrap(
      this.api.DELETE("/admin/organizations/{id}/invitations/{invitation_id}", {
        params: { path: { id: orgId, invitation_id: invitationId } },
      }),
    );
  }

  /**
   * GET /admin/organizations/:id/members/:userId/roles — the names of the
   * extra org roles a member holds on top of the organization's base role.
   */
  async listMemberRoles(orgId: string, userId: string): Promise<string[]> {
    const result = await unwrap(
      this.api.GET("/admin/organizations/{id}/members/{user_id}/roles", {
        params: { path: { id: orgId, user_id: userId } },
      }),
    );
    return result.items;
  }

  /**
   * POST /admin/organizations/:id/members/:userId/roles — give a member an
   * extra org role. The user must already be a member (409 otherwise).
   */
  async addMemberRole(orgId: string, userId: string, roleName: string): Promise<void> {
    await unwrap(
      this.api.POST("/admin/organizations/{id}/members/{user_id}/roles", {
        params: { path: { id: orgId, user_id: userId } },
        body: { role_name: roleName },
      }),
    );
  }

  /** DELETE /admin/organizations/:id/members/:userId/roles/:roleName — remove an extra org role. */
  async removeMemberRole(orgId: string, userId: string, roleName: string): Promise<void> {
    await unwrap(
      this.api.DELETE("/admin/organizations/{id}/members/{user_id}/roles/{role_name}", {
        params: { path: { id: orgId, user_id: userId, role_name: roleName } },
      }),
    );
  }
}

/** The `limit` and `cursor` query parameters of a list call; unset ones are left out. */
function page(options?: PageOptions): { limit?: number; cursor?: string } {
  return { limit: options?.limit, cursor: options?.cursor };
}

/**
 * A user from the proto-derived `v1User` schema. Proto3 JSON leaves out a
 * field that holds its default value, so an absent string reads as `""`.
 */
function toUser(user: Schemas["v1User"]): User {
  return {
    id: user.id ?? "",
    email: user.email ?? "",
    display_name: user.display_name ?? "",
    status: user.status ?? "USER_STATUS_UNSPECIFIED",
    created_at: user.created_at,
    updated_at: user.updated_at,
  };
}

/** A realm from the proto-derived `v1Realm` schema (see {@link toUser}). */
function toRealm(realm: Schemas["v1Realm"]): Realm {
  return {
    id: realm.id ?? "",
    name: realm.name ?? "",
    status: realm.status ?? "REALM_STATUS_UNSPECIFIED",
    config: realm.config ?? null,
    created_at: realm.created_at,
    updated_at: realm.updated_at,
  };
}

/**
 * Resolve an openapi-fetch call to its parsed body, typed by the generated
 * schema of the route's success response (`undefined` for an empty body, e.g.
 * 204), or throw {@link HearthError} on any non-2xx status.
 */
async function unwrap<T>(
  call: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  const { data, error, response } = await call;
  if (!response.ok) throw new HearthError(response.status, error === "" ? null : (error ?? null));
  return data as T;
}

/**
 * openapi-fetch calls `fetch(request)`. Forward to the global `fetch` as
 * `(url, init)`, read at call time, so the SDK keeps one transport shape and a
 * stubbed global `fetch` sees every admin call. The body is read here, because
 * openapi-fetch reads one of any size.
 */
async function forwardToGlobalFetch(request: Request, httpTimeout: number): Promise<Response> {
  const body = request.body === null ? undefined : await request.text();
  const init = { method: request.method, headers: request.headers, body };
  const resp = await fetchOrExplain(request.url, init, httpTimeout);
  const text = await readTextCapped(resp, MAX_ADMIN_ANSWER_BYTES);
  return new Response(text || null, resp);
}
