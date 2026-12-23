/**
 * `hearthFastifyHook` inside a real Fastify app: a refused request must never
 * reach the route handler, whatever `onSend` hooks the app registers, also when
 * the client hangs up early. CI runs this file against older Fastify releases too.
 */
import net from "node:net";
import type { AddressInfo } from "node:net";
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

describe.each(["onRequest", "preHandler"] as const)("a client that hangs up, %s hook", (hook) => {
  it.each([
    ["no token", async () => ""],
    [
      "a missing permission",
      async () => `Authorization: Bearer ${await issuer.sign({ permissions: [] })}\r\n`,
    ],
  ])("a refused request with %s does not run the handler", async (_name, header) => {
    vi.stubGlobal("fetch", vi.fn(issuer.fetchImpl()));
    const app = Fastify();
    let refusals = 0;
    app.addHook("onSend", async () => {
      refusals += 1;
      await new Promise((done) => setTimeout(done, 5));
    });
    app.addHook(
      hook,
      hearthFastifyHook({
        client: new HearthClient({ issuerUrl: issuer.issuer }),
        requiredPermission: "docs.write",
      }),
    );
    const handler = vi.fn(async () => ({ deleted: true }));
    app.delete("/docs/1", handler);
    await app.listen({ port: 0, host: "127.0.0.1" });
    const { port } = app.server.address() as AddressInfo;
    const request = `DELETE /docs/1 HTTP/1.1\r\nHost: x\r\n${await header()}\r\n`;

    for (let i = 1; i <= 10; i += 1) {
      const socket = net.connect(port, "127.0.0.1", () => {
        socket.write(request, () => socket.destroy());
      });
      await vi.waitFor(() => expect(refusals).toBeGreaterThanOrEqual(i), { interval: 1 });
      await new Promise((done) => setTimeout(done, 15));
    }
    await app.close();
    expect(handler).not.toHaveBeenCalled();
  });
});

describe("a hook that is not called the way Fastify calls it", () => {
  it.each([
    ["a token of another key", () => other.sign({ permissions: ["docs.write"] })],
    ["a token without the permission", () => issuer.sign({})],
    ["a permitted token", () => issuer.sign({ permissions: ["docs.write"] })],
  ])("answers 500 when an async wrapper leaves out done: %s", async (_name, sign) => {
    vi.stubGlobal("fetch", vi.fn(issuer.fetchImpl()));
    const handler = vi.fn(async () => ({ deleted: true }));
    const hook = hearthFastifyHook({
      client: new HearthClient({ issuerUrl: issuer.issuer }),
      requiredPermission: "docs.write",
    }) as unknown as (request: unknown, reply: unknown) => Promise<void>;
    const app = Fastify();
    app.addHook("onRequest", async (request, reply) => {
      await hook(request, reply);
    });
    app.delete("/docs/1", handler);
    const response = await app.inject({
      method: "DELETE",
      url: "/docs/1",
      headers: { authorization: `Bearer ${await sign()}` },
    });
    await app.close();
    expect(response.statusCode).toBe(500);
    expect(handler).not.toHaveBeenCalled();
  });

  it.each([undefined, false, 0, ""])(
    "passes an error on when the check fails with %j",
    async (reason) => {
      const client = new HearthClient({ issuerUrl: issuer.issuer });
      const headers = {
        get authorization(): string {
          throw reason;
        },
      };
      const done = vi.fn();
      hearthFastifyHook({ client })({ headers } as never, {} as never, done);
      await vi.waitFor(() => expect(done).toHaveBeenCalled());
      expect(done.mock.calls[0]![0]).toBeInstanceOf(Error);
    },
  );
});
