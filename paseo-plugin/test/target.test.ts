import { describe, expect, it } from "vitest";
import { buildTarget } from "../shared/target";

describe("buildTarget", () => {
  it("joins the agent id and the tab id", () => {
    expect(buildTarget("agent-123", "tab_456")).toEqual({ ok: true, target: "paseo:agent-123/tab_456" });
  });

  it("accepts the characters Paseo ids use", () => {
    expect(buildTarget("a1.b:c-d_e", "0f8fad5b-d9cb-469f-a165-70867728950e").ok).toBe(true);
  });

  it.each([
    ["", "tab"],
    ["agent/x", "tab"],
    ["agent x", "tab"],
    ["a".repeat(97), "tab"],
    [undefined, "tab"],
    [42, "tab"],
  ])("refuses the agent id %j", (agent, tab) => {
    expect(buildTarget(agent, tab)).toEqual({ ok: false, reason: "bad_agent_id" });
  });

  it.each(["", "tab/../x", "tab\nx", "tab x", "a".repeat(97), "paseo:x/y z"])("refuses the tab id %j", (tab) => {
    expect(buildTarget("agent", tab)).toEqual({ ok: false, reason: "bad_browser_id" });
  });

  it("refuses non-strings for the tab", () => {
    expect(buildTarget("agent", { toString: () => "tab" })).toEqual({ ok: false, reason: "bad_browser_id" });
  });
});
