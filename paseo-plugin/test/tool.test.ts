import { describe, expect, it } from "vitest";
import type { AgentToolContext } from "@getpaseo/plugin/server";
import { vaultTarget } from "../server/tool";

function ctx(agentId: string): AgentToolContext {
  // The tool reads only `agent.id`; the rest of the context is never touched.
  return { agent: { id: agentId }, signal: new AbortController().signal } as unknown as AgentToolContext;
}

describe("vault_target", () => {
  it("has a valid tool name and says what never to do", () => {
    expect(vaultTarget.name).toBe("vault_target");
    expect(vaultTarget.name).toMatch(/^[a-z][a-z0-9_]*$/);
    expect(vaultTarget.description).toMatch(/never ask the person to type a password/i);
  });

  it("returns the target of the calling agent", async () => {
    const r = await vaultTarget.execute({ browserId: "tab_1" }, ctx("agent-7"));
    expect(r.isError).toBeUndefined();
    expect(r.structuredContent).toEqual({ target: "paseo:agent-7/tab_1" });
    expect(r.text).toContain("paseo:agent-7/tab_1");
  });

  it("takes the agent id from the context, never from the arguments", async () => {
    const parsed = vaultTarget.input.parse({ browserId: "tab_1", agentId: "other-agent" });
    expect(parsed).toEqual({ browserId: "tab_1" });
    const r = await vaultTarget.execute({ browserId: "tab_1", agentId: "other-agent" }, ctx("agent-7"));
    expect(r.structuredContent).toEqual({ target: "paseo:agent-7/tab_1" });
  });

  it("answers an error without repeating the input", async () => {
    const r = await vaultTarget.execute({ browserId: "bad id/with-secret-marker" }, ctx("agent-7"));
    expect(r.isError).toBe(true);
    expect(r.text).not.toContain("secret-marker");
  });

  it("refuses an agent id vaultd would not accept", async () => {
    const r = await vaultTarget.execute({ browserId: "tab_1" }, ctx("bad/agent"));
    expect(r.isError).toBe(true);
  });

  it("has the schema of one string", () => {
    expect(vaultTarget.input.safeParse({}).success).toBe(false);
    expect(vaultTarget.input.safeParse({ browserId: 5 }).success).toBe(false);
  });
});
