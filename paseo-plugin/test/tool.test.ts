import { describe, expect, it } from "vitest";
import type { AgentToolContext } from "@getpaseo/plugin/server";
import { makeVaultTarget, type Bind } from "../server/tool";
import type { ControlResult } from "../shared/contracts";

function ctx(agentId: string, title: string | null = "Fix the build", provider = "claude"): AgentToolContext {
  // The tool reads only `agent.id`, `agent.title` and `agent.provider`.
  return {
    agent: { id: agentId, title, provider },
    signal: new AbortController().signal,
  } as unknown as AgentToolContext;
}

function setup(result: ControlResult | Error = { running: true }) {
  const bound: [string, string][] = [];
  const bind: Bind = (target, label) => {
    bound.push([target, label]);
    return result instanceof Error ? Promise.reject(result) : Promise.resolve(result);
  };
  return { bound, tool: makeVaultTarget(bind) };
}

describe("vault_target", () => {
  it("has a valid tool name and says what never to do", () => {
    const { tool } = setup();
    expect(tool.name).toBe("vault_target");
    expect(tool.name).toMatch(/^[a-z][a-z0-9_]*$/);
    expect(tool.description).toMatch(/never ask the person to type a password/i);
  });

  it("says vaultd hands its own tab over after the login", () => {
    const { tool } = setup();
    expect(tool.description).toMatch(/closes your login tab and hands you its own tab/);
    expect(tool.description).toMatch(/browser_list_tabs/);
  });

  it("returns the target of the calling agent and binds it with the agent's title", async () => {
    const { bound, tool } = setup();
    const r = await tool.execute({ browserId: "tab_1" }, ctx("agent-7"));
    expect(r.isError).toBeUndefined();
    expect(r.structuredContent).toEqual({ target: "paseo:agent-7/tab_1" });
    expect(r.text).toContain("paseo:agent-7/tab_1");
    expect(bound).toEqual([["paseo:agent-7/tab_1", "Fix the build"]]);
  });

  it("names the provider when the agent has no title, and cleans a title vaultd would refuse", async () => {
    const { bound, tool } = setup();
    await tool.execute({ browserId: "tab_1" }, ctx("agent-7", null));
    await tool.execute({ browserId: "tab_1" }, ctx("agent-7", 'say "hi" <b>' + "x".repeat(60)));
    expect(bound[0]?.[1]).toBe("claude");
    expect(bound[1]?.[1]).toBe("say hi b " + "x".repeat(39));
  });

  it("takes the agent id from the context, never from the arguments", async () => {
    const { tool } = setup();
    const parsed = tool.input.parse({ browserId: "tab_1", agentId: "other-agent" });
    expect(parsed).toEqual({ browserId: "tab_1" });
    const r = await tool.execute({ browserId: "tab_1", agentId: "other-agent" }, ctx("agent-7"));
    expect(r.structuredContent).toEqual({ target: "paseo:agent-7/tab_1" });
  });

  it("answers an error without repeating the input, and binds nothing", async () => {
    const { bound, tool } = setup();
    const r = await tool.execute({ browserId: "bad id/with-secret-marker" }, ctx("agent-7"));
    expect(r.isError).toBe(true);
    expect(r.text).not.toContain("secret-marker");
    expect(bound).toEqual([]);
  });

  it("refuses an agent id vaultd would not accept", async () => {
    const { tool } = setup();
    const r = await tool.execute({ browserId: "tab_1" }, ctx("bad/agent"));
    expect(r.isError).toBe(true);
  });

  it("says so when vaultd is not running, refuses, or the call fails", async () => {
    for (const res of [{ running: false }, { running: true, error: "invalid" }, new Error("x")]) {
      const { tool } = setup(res);
      const r = await tool.execute({ browserId: "tab_1" }, ctx("agent-7"));
      expect(r.isError).toBe(true);
      expect(r.structuredContent).toBeUndefined();
    }
  });

  it("has the schema of one string", () => {
    const { tool } = setup();
    expect(tool.input.safeParse({}).success).toBe(false);
    expect(tool.input.safeParse({ browserId: 5 }).success).toBe(false);
  });
});
