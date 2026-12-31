/**
 * What an app's `tsc --strict` sees of the package: the TypeScript samples of
 * the README and the guide compile, and the types work with and without Fastify.
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const SDK = fileURLToPath(new URL("..", import.meta.url));
const DOCS = ["README.md", "../../docs/guides/sdks/typescript.md"];

/** Packages that the samples import and that are not installed here. */
const STUBS = `
declare module "express" {
  type Request = Express.Request & { headers: any; query: any; session: any };
  type Handler = (req: Request, res: any, next: any) => unknown;
  const express: () => Record<"use" | "get" | "post", (...args: (string | Handler)[]) => void>;
  export default express;
}
declare module "next/server" { export const NextResponse: any; export type NextRequest = any; }
declare module "node:crypto" {
  export const generateKeyPairSync: any, sign: any, createHash: any, randomUUID: () => string;
}
declare module "@/lib/hearth" { export const hearth: import("@hearth-auth/sdk").HearthClient; }
`;

/** Names that a sample uses and an earlier one, or the reader's app, defines. */
const PLACEHOLDERS = `
type Sdk = typeof import("@hearth-auth/sdk");
declare const createHearth: Sdk["createHearth"], HearthClient: Sdk["HearthClient"];
declare const client: InstanceType<Sdk["HearthClient"]>;
declare const admin: InstanceType<Sdk["AdminClient"]>;
declare const auth: import("@hearth-auth/sdk").HearthBrowserAuth;
declare const hearth: import("@hearth-auth/sdk").HearthFacade;
declare const tokens: import("@hearth-auth/sdk").TokenResponse;
declare const TokenExpiredError: Sdk["TokenExpiredError"];
type TokenExpiredError = import("@hearth-auth/sdk").TokenExpiredError;
type LoginOptions = import("@hearth-auth/sdk").LoginOptions;
type TokenStorage = import("@hearth-auth/sdk").TokenStorage;
type MePermissionsResponse = import("@hearth-auth/sdk").MePermissionsResponse;
declare const token: string, accessToken: string, currentAccessToken: string, rawToken: string;
declare const adminToken: string, subjectToken: string, userId: string, roleId: string, orgId: string, ownerUserId: string;
declare const baseUrl: string, realmId: string, realmName: string, tokenUrl: string;
declare const body: URLSearchParams;
declare const agent: any, targetAgent: any, session: any, req: any, res: any, docsHandler: any;
declare const process: any, Buffer: any;
declare const Router: () => any;
declare function post(path: string, body: unknown): Promise<any>;
declare function renderVersionHistory(): void;
declare function renderBillingPanel(): void;
declare function renderInternalToolingLink(): void;
declare function renderAcmeContent(): void;
declare function renderInvoiceForm(): void;
`;

const OPTIONS: ts.CompilerOptions = {
  strict: true,
  noEmit: true,
  // The package's own .d.ts files are checked too.
  skipLibCheck: false,
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  lib: ["lib.es2022.d.ts", "lib.dom.d.ts", "lib.dom.iterable.d.ts"],
  jsx: ts.JsxEmit.ReactJSX,
  types: [],
};

let app = "";

/** What tsc says about `files` in an app that has the package installed. */
function check(files: Record<string, string>, options: ts.CompilerOptions = OPTIONS): string[] {
  const paths = Object.entries(files).map(([name, text]) => {
    writeFileSync(join(app, name), text);
    return join(app, name);
  });
  const found = ts.getPreEmitDiagnostics(ts.createProgram(paths, options));
  // 1108: a sample that shows a part of a handler has a `return` at the top.
  return found
    .filter((d) => d.code !== 1108)
    .map((d) => {
      const line = d.file ? d.file.getLineAndCharacterOfPosition(d.start ?? 0).line + 1 : 0;
      return `${d.file?.fileName.slice(app.length + 1)}:${line} ${ts.flattenDiagnosticMessageText(d.messageText, " ")}`;
    });
}

function install(name: string) {
  const link = join(app, "node_modules", name);
  rmSync(link, { force: true });
  mkdirSync(dirname(link), { recursive: true });
  symlinkSync(join(SDK, "node_modules", name), link);
}

beforeAll(() => {
  app = mkdtempSync(join(tmpdir(), "hearth-samples-"));
  for (const name of ["jose", "openapi-fetch", "react", "@types/react"]) install(name);

  // The package as `npm run build` makes it, without touching dist/.
  const pkg = join(app, "node_modules/@hearth-auth/sdk");
  mkdirSync(pkg, { recursive: true });
  writeFileSync(join(pkg, "package.json"), readFileSync(join(SDK, "package.json")));
  const config = ts.readConfigFile(join(SDK, "tsconfig.json"), ts.sys.readFile).config as object;
  const { fileNames, options } = ts.parseJsonConfigFileContent(config, ts.sys, SDK);
  ts.createProgram(fileNames, {
    ...options,
    emitDeclarationOnly: true,
    outDir: join(pkg, "dist"),
  }).emit();
});

afterAll(() => rmSync(app, { recursive: true, force: true }));

describe("the types of the package", () => {
  it("need no Fastify", () => {
    rmSync(join(app, "node_modules/fastify"), { force: true });
    const use = 'export { hearthFastifyHook, HearthClient } from "@hearth-auth/sdk";';
    expect(check({ "no-fastify.ts": use })).toEqual([]);
  });

  it("give the Fastify request its hearthClaims, and nothing else", () => {
    install("fastify");
    const text = `
      import Fastify from "fastify";
      import { hearthFastifyHook, type HearthClient } from "@hearth-auth/sdk";
      declare const client: HearthClient;
      const app = Fastify();
      app.addHook("onRequest", hearthFastifyHook({ client }));
      app.get("/", async (request) => request.hearthClaims?.subject());
      app.get("/typo", async (request) => request.hearthClaim);
    `;
    // Fastify's own types need those of Node.js, which are not installed here.
    const found = check({ "fastify.ts": text }, { ...OPTIONS, skipLibCheck: true });
    expect(found).toEqual([expect.stringMatching(/^fastify\.ts:8 .*'hearthClaim' does not exist/)]);
  });
});

describe("the samples", () => {
  it.each(DOCS)("of %s compile", (doc) => {
    install("fastify");
    const text = readFileSync(join(SDK, doc), "utf8");
    const files: Record<string, string> = {
      "stubs.d.ts": STUBS,
      "placeholders.d.ts": PLACEHOLDERS,
    };
    for (const block of text.matchAll(/^```(typescript|tsx)\n([\s\S]*?)^```$/gm)) {
      // The same line numbers as in the document.
      const line = text.slice(0, block.index).split("\n").length;
      const name = `L${line}.${block[1] === "tsx" ? "tsx" : "ts"}`;
      const code = block[2].replace("../../lib/hearth", "@/lib/hearth");
      files[name] = `${"\n".repeat(line)}${code}\nexport {};\n`;
    }
    expect(Object.keys(files).length).toBeGreaterThan(20);
    expect(check(files, { ...OPTIONS, skipLibCheck: true })).toEqual([]);
  });
});
