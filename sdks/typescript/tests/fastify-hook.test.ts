/**
 * `hearthFastifyHook` inside a real Fastify app: a refused request must never
 * reach the route handler, whatever `onSend` hooks the app registers.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import Fastify from "fastify";
import { HearthClient } from "../src/hearth-client.js";
import { hearthFastifyHook } from "../src/middleware.js";
import { makeIssuer } from "./issuer.js";
import type { TestIssuer } from "./issuer.js";

let issuer: TestIssuer;
let other: TestIssuer;

beforeAll(async () => {
  issuer = await makeIssuer();
  other = await makeIssuer();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

type App = ReturnType<typeof Fastify>;

const onSendSetups: [string, (app: App) => void][] = [
  ["no onSend hook", () => {}],
  [
    "two async onSend hooks",
    (app) => {
      app.addHook("onSend", async (_req, reply) => void reply.header("x-frame-options", "DENY"));
      app.addHook("onSend", async (_req, reply) => void reply.header("x-app", "1"));
    },
  ],
  [
    "an onSend hook that waits for I/O",
    (app) => {
      app.addHook("onSend", () => new Promise<void>((done) => setTimeout(done, 5)));
    },
  ],
];

async function send(setup: (app: App) => void, token?: string) {
  vi.stubGlobal("fetch", vi.fn(issuer.fetchImpl()));
  const handler = vi.fn(async () => ({ deleted: true }));
  const app = Fastify();
  setup(app);
  app.addHook(
    "onRequest",
    hearthFastifyHook({
      client: new HearthClient({ issuerUrl: issuer.issuer }),
      requiredPermission: "docs.write",
    }),
  );
  app.delete("/docs/1", handler);
  const response = await app.inject({
    method: "DELETE",
    url: "/docs/1",
    headers: token ? { authorization: `Bearer ${token}` } : {},
  });
  await app.close();
  return { response, handler };
}

describe.each(onSendSetups)("hearthFastifyHook with %s", (_name, setup) => {
  it("lets a permitted request reach the handler", async () => {
    const { response, handler } = await send(
      setup,
      await issuer.sign({ permissions: ["docs.write"] }),
    );
    expect(response.statusCode).toBe(200);
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it("answers 401 without a token and does not run the handler", async () => {
    const { response, handler } = await send(setup);
    expect(response.statusCode).toBe(401);
    expect(response.headers["www-authenticate"]).toBe('Bearer realm="hearth"');
    expect(handler).not.toHaveBeenCalled();
  });

  it("answers 401 for a token of another key and does not run the handler", async () => {
    const { response, handler } = await send(
      setup,
      await other.sign({ permissions: ["docs.write"] }),
    );
    expect(response.statusCode).toBe(401);
    expect(handler).not.toHaveBeenCalled();
  });

  it("answers 403 without the permission and does not run the handler", async () => {
    const { response, handler } = await send(setup, await issuer.sign({ permissions: [] }));
    expect(response.statusCode).toBe(403);
    expect(handler).not.toHaveBeenCalled();
  });
});
