/** When the JWKS is fetched again. Spec: sdk-support-contract, "JWKS cache rules". */
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { TokenInvalidError } from "../src/errors.js";
import { JwksClient } from "../src/jwks-client.js";

const ISSUER = "https://auth.example.com/realms/demo";
const { publicKey, privateKey } = await generateKeyPair("EdDSA", { extractable: true });
const jwk = await exportJWK(publicKey);
let published: string[];
let fetches: number;

const token = (kid: string) =>
  new SignJWT({ sub: "u" })
    .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", kid })
    .setIssuer(ISSUER)
    .setAudience("hearth")
    .setExpirationTime("1h")
    .sign(privateKey);

beforeEach(() => {
  published = ["k1"];
  fetches = 0;
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.stubGlobal("fetch", async () => {
    fetches += 1;
    return Response.json({ keys: published.map((kid) => ({ ...jwk, alg: "EdDSA", kid })) });
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("unknown kids share one re-fetch, and a rotated key is found after the pause", async () => {
  const client = new JwksClient({ jwksUri: `${ISSUER}/jwks`, issuer: ISSUER });
  await client.verify(await token("k1"));
  for (let i = 0; i < 20; i += 1) {
    await expect(client.verify(await token(`junk-${i}`))).rejects.toThrow(TokenInvalidError);
  }
  expect(fetches).toBe(2);

  published = ["k2"];
  vi.setSystemTime(Date.now() + 10_000);
  expect((await client.verify(await token("k2"))).subject()).toBe("u");
});

it("requests that need the keys at the same time share one fetch", async () => {
  const client = new JwksClient({ jwksUri: `${ISSUER}/jwks`, issuer: ISSUER });
  const first = await token("k1");
  await Promise.all(Array.from({ length: 50 }, () => client.verify(first)));
  expect(fetches).toBe(1);

  published = ["k2"];
  const rotated = await token("k2");
  await Promise.all(Array.from({ length: 50 }, () => client.verify(rotated)));
  expect(fetches).toBe(2);
});
