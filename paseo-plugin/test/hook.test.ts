import { describe, expect, it, vi } from "vitest";
import type { AgentToolDefinition } from "@getpaseo/plugin/server";
import { attachTool } from "../server/hook";
import { vaultTarget } from "../server/tool";

const other = { name: "other_tool" } as unknown as AgentToolDefinition;

interface Req {
  agentId: string;
  tools: readonly AgentToolDefinition[];
  env: Record<string, string>;
}

const req = (tools: readonly AgentToolDefinition[] = []): Req => ({ agentId: "a1", tools, env: { X: "1" } });

describe("attachTool", () => {
  it("adds the tool to every agent and keeps the rest of the request", async () => {
    const hook = attachTool<Req>(vaultTarget);
    const out = await hook({ request: req([other]) });
    expect(out.tools.map((t) => t.name)).toEqual(["other_tool", "vault_target"]);
    expect(out.agentId).toBe("a1");
    expect(out.env).toEqual({ X: "1" });
  });

  it("does not add it twice", async () => {
    const hook = attachTool<Req>(vaultTarget);
    const once = await hook({ request: req() });
    const twice = await hook({ request: once });
    expect(twice.tools.filter((t) => t.name === "vault_target")).toHaveLength(1);
  });

  it("returns the same request when anything throws, and does not throw", async () => {
    const warn = vi.fn();
    const hook = attachTool<Req>(vaultTarget, warn);
    const broken = { agentId: "a1", env: {} } as unknown as Req; // no tools
    await expect(hook({ request: broken })).resolves.toBe(broken);
    expect(warn).toHaveBeenCalledOnce();
    const getter = Object.defineProperty({ env: {} }, "tools", {
      get() {
        throw new Error("boom");
      },
    }) as unknown as Req;
    await expect(hook({ request: getter })).resolves.toBe(getter);
  });

  it("survives a warning function that throws", async () => {
    const hook = attachTool<Req>(vaultTarget, () => {
      throw new Error("log failed");
    });
    const broken = {} as unknown as Req;
    await expect(hook({ request: broken })).resolves.toBe(broken);
  });
});
