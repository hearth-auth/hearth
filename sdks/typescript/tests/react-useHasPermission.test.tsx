// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import * as React from "react";
import type { HearthFacade } from "../src/hearth.js";
import {
  HearthProvider,
  useHasPermission,
  useHasRole,
  useInGroup,
  useInOrg,
} from "../src/react.js";

/**
 * A facade whose checks resolve from a fixed claim set. The facade's own
 * verification is covered in hasPermission.test.ts; here the hooks only need
 * the async predicates.
 */
function stubFacade(claims: {
  permissions?: string[];
  roles?: string[];
  groups?: string[];
  oid?: string;
}): HearthFacade {
  return {
    hasPermission: async (p) => (claims.permissions ?? []).includes(p),
    hasRole: async (r) => (claims.roles ?? []).includes(r),
    inGroup: async (g) => (claims.groups ?? []).includes(g),
    inOrg: async (o) => claims.oid === o,
    client: { permissions: () => Promise.reject(new Error("not used")) },
  };
}

function Probe(): React.ReactElement {
  const canEdit = useHasPermission("docs.edit");
  const isAdmin = useHasRole("admin");
  const inEng = useInGroup("engineering");
  const inOrg42 = useInOrg("org_42");
  return (
    <div>
      <span data-testid="perm">{String(canEdit)}</span>
      <span data-testid="role">{String(isAdmin)}</span>
      <span data-testid="group">{String(inEng)}</span>
      <span data-testid="org">{String(inOrg42)}</span>
    </div>
  );
}

describe("react hooks", () => {
  afterEach(() => {
    cleanup();
  });

  it("reads RBAC claims from the provider client once the check resolves", async () => {
    const hearth = stubFacade({
      permissions: ["docs.edit"],
      roles: ["admin"],
      groups: ["engineering"],
      oid: "org_42",
    });
    render(
      <HearthProvider client={hearth}>
        <Probe />
      </HearthProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("perm").textContent).toBe("true"));
    expect(screen.getByTestId("role").textContent).toBe("true");
    expect(screen.getByTestId("group").textContent).toBe("true");
    expect(screen.getByTestId("org").textContent).toBe("true");
  });

  it("returns false until the check resolves", () => {
    const pending = new Promise<boolean>(() => undefined);
    const hearth: HearthFacade = {
      ...stubFacade({}),
      hasPermission: () => pending,
    };
    render(
      <HearthProvider client={hearth}>
        <Probe />
      </HearthProvider>,
    );
    expect(screen.getByTestId("perm").textContent).toBe("false");
  });

  it("returns false when the check rejects", async () => {
    let settled = false;
    const hearth: HearthFacade = {
      ...stubFacade({ permissions: ["docs.edit"] }),
      hasPermission: () => {
        settled = true;
        return Promise.reject(new Error("revoked"));
      },
    };
    render(
      <HearthProvider client={hearth}>
        <Probe />
      </HearthProvider>,
    );
    await waitFor(() => expect(settled).toBe(true));
    expect(screen.getByTestId("perm").textContent).toBe("false");
  });

  it("returns false when the token lacks the requested claims", async () => {
    render(
      <HearthProvider client={stubFacade({})}>
        <Probe />
      </HearthProvider>,
    );
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.getByTestId("perm").textContent).toBe("false");
    expect(screen.getByTestId("role").textContent).toBe("false");
    expect(screen.getByTestId("group").textContent).toBe("false");
    expect(screen.getByTestId("org").textContent).toBe("false");
  });

  it("returns false when no HearthProvider is mounted", () => {
    render(<Probe />);
    expect(screen.getByTestId("perm").textContent).toBe("false");
    expect(screen.getByTestId("role").textContent).toBe("false");
    expect(screen.getByTestId("group").textContent).toBe("false");
    expect(screen.getByTestId("org").textContent).toBe("false");
  });

  it("does not show a stale answer when the checked permission changes", async () => {
    const hearth = stubFacade({ permissions: ["docs.edit"] });
    function Dyn({ perm }: { perm: string }): React.ReactElement {
      return <span data-testid="perm">{String(useHasPermission(perm))}</span>;
    }
    const { rerender } = render(
      <HearthProvider client={hearth}>
        <Dyn perm="docs.edit" />
      </HearthProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("perm").textContent).toBe("true"));

    rerender(
      <HearthProvider client={hearth}>
        <Dyn perm="docs.delete" />
      </HearthProvider>,
    );
    // The granted answer for docs.edit must not leak as the answer for the new,
    // ungranted docs.delete while its check is still running.
    expect(screen.getByTestId("perm").textContent).toBe("false");
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.getByTestId("perm").textContent).toBe("false");
  });

  it("does not show the old client's answer when the provider gets another client", async () => {
    function Dyn(): React.ReactElement {
      return <span data-testid="perm">{String(useHasPermission("docs.edit"))}</span>;
    }
    const { rerender } = render(
      <HearthProvider client={stubFacade({ permissions: ["docs.edit"] })}>
        <Dyn />
      </HearthProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("perm").textContent).toBe("true"));

    rerender(
      <HearthProvider client={stubFacade({})}>
        <Dyn />
      </HearthProvider>,
    );
    expect(screen.getByTestId("perm").textContent).toBe("false");
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.getByTestId("perm").textContent).toBe("false");
  });

  it("checks again when the token changes, without a render by the app", async () => {
    const claims: { permissions: string[] } = { permissions: [] };
    const listeners = new Set<() => void>();
    const hearth: HearthFacade = {
      ...stubFacade(claims),
      onTokenChange: (listener) => {
        const entry = () => listener();
        listeners.add(entry);
        return () => void listeners.delete(entry);
      },
    };
    const tree = (client: HearthFacade) => (
      <React.StrictMode>
        <HearthProvider client={client}>
          <Probe />
        </HearthProvider>
      </React.StrictMode>
    );
    const { rerender } = render(tree(hearth));
    await act(async () => {});
    expect(screen.getByTestId("perm").textContent).toBe("false");

    claims.permissions = ["docs.edit"]; // login, or a restored session
    await act(async () => listeners.forEach((changed) => changed()));
    expect(screen.getByTestId("perm").textContent).toBe("true");

    claims.permissions = []; // logout in another tab
    await act(async () => listeners.forEach((changed) => changed()));
    expect(screen.getByTestId("perm").textContent).toBe("false");

    // One listener per hook, also after StrictMode's second run; none is left behind.
    expect(listeners.size).toBe(4);
    rerender(tree(stubFacade({})));
    expect(listeners.size).toBe(0);
  });
});
