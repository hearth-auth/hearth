import { describe, it, expect } from "vitest";
import { createServer, type Server } from "node:http";
import { HearthClient } from "../src/hearth-client.js";
import { DiscoveryError } from "../src/errors.js";

function listen(server: Server): Promise<number> {
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve(typeof addr === "object" && addr ? addr.port : 0);
    }),
  );
}

describe("the SDK refuses HTTP redirects", () => {
  it("does not follow a redirect and the target receives nothing", async () => {
    let secondHits = 0;
    const second = createServer((_req, res) => {
      secondHits += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end("{}");
    });
    const secondPort = await listen(second);
    const first = createServer((req, res) => {
      res.writeHead(307, { Location: `http://127.0.0.1:${secondPort}${req.url}` });
      res.end();
    });
    const firstPort = await listen(first);

    try {
      const client = new HearthClient({ issuerUrl: `http://127.0.0.1:${firstPort}` });
      await expect(client.discover()).rejects.toThrow(DiscoveryError);
      expect(secondHits).toBe(0);
    } finally {
      first.close();
      second.close();
    }
  });
});
