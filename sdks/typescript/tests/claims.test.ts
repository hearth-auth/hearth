/**
 * Unit tests for Claims class — spec §4.
 * Tests are written before implementation (TDD).
 */

import { describe, it, expect } from "vitest";
import { Claims } from "../src/claims.js";

/** Build a fake JWT string with the given payload (no signature verification). */
function forgeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT" }), "utf8").toString(
    "base64url",
  );
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = Buffer.from("fake-sig").toString("base64url");
  return `${header}.${body}.${sig}`;
}

// ── scope() ────────────────────────────────────────────────────────────────

describe("Claims.scope()", () => {
  it("returns the raw space-delimited scope string", () => {
    const c = new Claims({ scope: "openid profile email" });
    expect(c.scope()).toBe("openid profile email");
  });

  it("returns empty string when scope is absent", () => {
    const c = new Claims({});
    expect(c.scope()).toBe("");
  });
});

// ── inGroup() ──────────────────────────────────────────────────────────────

describe("Claims.inGroup()", () => {
  it("returns true when groups claim contains the group", () => {
    const c = new Claims({ groups: ["engineering", "security"] });
    expect(c.inGroup("engineering")).toBe(true);
    expect(c.inGroup("security")).toBe(true);
  });

  it("returns false when group is not in the list", () => {
    const c = new Claims({ groups: ["engineering"] });
    expect(c.inGroup("security")).toBe(false);
  });

  it("returns false when groups claim is absent", () => {
    const c = new Claims({});
    expect(c.inGroup("engineering")).toBe(false);
  });

  it("returns false when groups claim is not an array", () => {
    const c = new Claims({ groups: "engineering" as unknown });
    expect(c.inGroup("engineering")).toBe(false);
  });
});

// ── inOrg() ────────────────────────────────────────────────────────────────

describe("Claims.inOrg()", () => {
  it("returns true when oid claim exactly matches", () => {
    const c = new Claims({ oid: "org_abc123" });
    expect(c.inOrg("org_abc123")).toBe(true);
  });

  it("returns false when oid claim does not match", () => {
    const c = new Claims({ oid: "org_abc123" });
    expect(c.inOrg("org_xyz")).toBe(false);
  });

  it("returns false when oid claim is absent", () => {
    const c = new Claims({});
    expect(c.inOrg("org_abc123")).toBe(false);
  });
});

// ── tokenType() ────────────────────────────────────────────────────────────

describe("Claims.tokenType()", () => {
  it("returns the token_type claim value", () => {
    const c = new Claims({ token_type: "access" });
    expect(c.tokenType()).toBe("access");
  });

  it("returns 'required_action' for required-action tokens", () => {
    const c = new Claims({ token_type: "required_action" });
    expect(c.tokenType()).toBe("required_action");
  });

  it("returns 'refresh' for refresh tokens", () => {
    const c = new Claims({ token_type: "refresh" });
    expect(c.tokenType()).toBe("refresh");
  });

  it("returns empty string when token_type is absent", () => {
    const c = new Claims({});
    expect(c.tokenType()).toBe("");
  });
});

// ── organizationId() ──────────────────────────────────────────────────────

describe("Claims.organizationId()", () => {
  it("returns the oid claim value", () => {
    const c = new Claims({ oid: "org_abc123" });
    expect(c.organizationId()).toBe("org_abc123");
  });

  it("returns undefined when oid is absent", () => {
    const c = new Claims({});
    expect(c.organizationId()).toBeUndefined();
  });
});

// ── orgGroups() ────────────────────────────────────────────────────────────

describe("Claims.orgGroups()", () => {
  it("returns the org_groups claim array", () => {
    const c = new Claims({
      org_groups: ["/acme-corp/admins", "/acme-corp/engineering"],
    });
    expect(c.orgGroups()).toEqual(["/acme-corp/admins", "/acme-corp/engineering"]);
  });

  it("returns empty array when org_groups is absent", () => {
    const c = new Claims({});
    expect(c.orgGroups()).toEqual([]);
  });

  it("returns empty array when org_groups is not an array", () => {
    const c = new Claims({ org_groups: "invalid" as unknown });
    expect(c.orgGroups()).toEqual([]);
  });
});

// ── decode() integration — all new claims survive round-trip ──────────────

describe("Claims.decode() — new claims present in JWT", () => {
  it("parses all new claims from a forged JWT", () => {
    const jwt = forgeJwt({
      sub: "user_1",
      scope: "openid profile",
      groups: ["eng"],
      oid: "org_42",
      token_type: "access",
      org_groups: ["/org/eng"],
    });
    const c = Claims.decode(jwt);
    expect(c.scope()).toBe("openid profile");
    expect(c.inGroup("eng")).toBe(true);
    expect(c.inOrg("org_42")).toBe(true);
    expect(c.tokenType()).toBe("access");
    expect(c.organizationId()).toBe("org_42");
    expect(c.orgGroups()).toEqual(["/org/eng"]);
  });
});

// ── requiredActions() / raw() / notBefore() (ported from the Node SDK) ─────

describe("Claims.requiredActions()", () => {
  it("returns the required_actions claim", () => {
    const c = new Claims({
      token_type: "required_action",
      required_actions: ["VERIFY_EMAIL", "UPDATE_PASSWORD"],
    });
    expect(c.requiredActions()).toEqual(["VERIFY_EMAIL", "UPDATE_PASSWORD"]);
  });

  it("returns an empty array when the claim is absent or not an array", () => {
    expect(new Claims({}).requiredActions()).toEqual([]);
    expect(
      new Claims({ required_actions: "VERIFY_EMAIL" as unknown as string[] }).requiredActions(),
    ).toEqual([]);
  });

  it("returns a copy that does not alias the payload", () => {
    const c = new Claims({ required_actions: ["VERIFY_EMAIL"] });
    c.requiredActions().push("X");
    expect(c.requiredActions()).toEqual(["VERIFY_EMAIL"]);
  });
});

describe("Claims.raw()", () => {
  it("returns a frozen copy of the payload", () => {
    const payload = { sub: "u1", custom: 1 };
    const c = new Claims(payload);
    const raw = c.raw();
    expect(raw).toEqual(payload);
    expect(Object.isFrozen(raw)).toBe(true);
    expect(raw).not.toBe(payload);
  });
});

describe("Claims.notBefore()", () => {
  it("returns nbf as a Date, or null when absent", () => {
    expect(new Claims({ nbf: 1_700_000_000 }).notBefore()).toEqual(new Date(1_700_000_000_000));
    expect(new Claims({}).notBefore()).toBeNull();
  });
});

// ── Lists that are not lists ───────────────────────────────────────────────

describe("Claims.hasPermission() and hasRole()", () => {
  it.each(["no-docs.edit-here", { "docs.edit": false }, null])("read %j as empty", (held) => {
    const c = Claims.decode(forgeJwt({ permissions: held, roles: held }));
    expect(c.hasPermission("docs.edit")).toBe(false);
    expect(c.hasRole("docs.edit")).toBe(false);
  });
});

// ── scopes() ───────────────────────────────────────────────────────────────

describe("Claims.scopes()", () => {
  it("reads the scope claim, not a custom claim named scopes", () => {
    const c = Claims.decode(forgeJwt({ scope: "openid docs", scopes: ["admin"] }));
    expect(c.scopes()).toEqual(["openid", "docs"]);
    expect(c.hasScope("admin")).toBe(false);
  });
});

// ── claims of the wrong type ───────────────────────────────────────────────

describe("Claims — a claim of the wrong type counts as absent", () => {
  const odd = new Claims({
    sub: 7,
    iss: {},
    aud: [1, "hearth"],
    scope: ["admin"],
    token_type: 1,
    oid: 5,
    jti: 9,
    exp: "soon",
    iat: null,
  } as never);

  it("in the accessors", () => {
    expect([odd.subject(), odd.issuer(), odd.scope(), odd.tokenType()]).toEqual(["", "", "", ""]);
    expect(odd.audiences()).toEqual(["hearth"]);
    expect(odd.scopes()).toEqual([]);
    expect(odd.hasScope("admin")).toBe(false);
    expect([odd.organizationId(), odd.jwtID()]).toEqual([undefined, null]);
    expect([odd.expiry(), odd.issuedAt(), odd.notBefore()]).toEqual([null, null, null]);
  });

  it("but an `exp` or `nbf` that is not a number does not pass as valid", () => {
    expect(() => odd.assertValid()).toThrow(/exp/);
    expect(() => new Claims({ nbf: "later" } as never).assertValid()).toThrow(/nbf/);
  });
});
