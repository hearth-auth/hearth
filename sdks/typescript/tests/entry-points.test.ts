/**
 * What each import path of the package loads. React and Next.js are optional
 * peers, so only the paths that need them may load them.
 */
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
  exports: Record<string, { types: string; import: string; default: string }>;
};

afterEach(() => {
  vi.doUnmock("react");
  vi.resetModules();
});

describe("package entry points", () => {
  it.each([
    ["@hearth-auth/sdk", "../src/index.js"],
    ["@hearth-auth/sdk/nextjs", "../src/nextjs/index.js"],
    ["@hearth-auth/sdk/nextjs/edge", "../src/nextjs/edge.js"],
  ])("%s loads without React", async (_name, path) => {
    vi.doMock("react", () => {
      throw new Error("Cannot find package 'react'");
    });
    await expect(import(path)).resolves.toBeDefined();
  });

  it("@hearth-auth/sdk/react has the provider and the hooks", async () => {
    expect(pkg.exports["./react"]).toEqual({
      types: "./dist/react.d.ts",
      import: "./dist/react.js",
      default: "./dist/react.js",
    });
    expect(Object.keys(await import("../src/react.js")).sort()).toEqual([
      "HearthContext",
      "HearthProvider",
      "useHasPermission",
      "useHasRole",
      "useInGroup",
      "useInOrg",
    ]);
  });
});
