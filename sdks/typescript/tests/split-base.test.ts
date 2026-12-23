/**
 * Base-URL derivation: the realm issuer and the host root both configure every
 * call. One table, mirroring the Go and Python SDKs.
 */
import { describe, it, expect } from "vitest";
import { HearthClient } from "../src/hearth-client.js";
import { ConfigurationError } from "../src/errors.js";

const UUID = "11111111-1111-1111-1111-111111111111";

describe("base URL derivation", () => {
  it.each([
    ["root and name", "https://h.example.com", "acme", "https://h.example.com", "acme"],
    [
      "issuer and nothing",
      "https://h.example.com/realms/acme",
      undefined,
      "https://h.example.com",
      "acme",
    ],
    [
      "issuer and same name",
      "https://h.example.com/realms/acme",
      "acme",
      "https://h.example.com",
      "acme",
    ],
    [
      "path prefix",
      "https://h.example.com/auth/realms/acme",
      "acme",
      "https://h.example.com/auth",
      "acme",
    ],
    [
      "trailing slash",
      "https://h.example.com/realms/acme/",
      undefined,
      "https://h.example.com",
      "acme",
    ],
  ])("%s", (_name, issuerUrl, realmId, root, realm) => {
    const c = new HearthClient({ issuerUrl, realmId: realmId as string | undefined });
    expect(c.root).toBe(root);
    expect(c.realm).toBe(realm);
    expect(c.issuer).toBe(`${root}/realms/${realm}`);
  });

  it.each([
    ["a realmId that is a UUID", "https://h.example.com", UUID],
    ["a UUID realmId even next to a realm address", "https://h.example.com/realms/acme", UUID],
    ["a realm name that conflicts with the URL", "https://h.example.com/realms/acme", "other"],
    ["a base URL with a query", "https://h.example.com/realms/acme?x=1", undefined],
    ["a base URL with a fragment", "https://h.example.com/realms/acme#x", undefined],
  ])("rejects %s", (_name, issuerUrl, realmId) => {
    expect(() => new HearthClient({ issuerUrl, realmId: realmId as string | undefined })).toThrow(
      ConfigurationError,
    );
  });
});
