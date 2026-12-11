import { afterEach, describe, expect, it, vi } from "vitest";
import type { ControlRequest } from "../server/control";
import { createHandlers } from "../server/rpc";
import type { ControlResult } from "../shared/contracts";

const ok: ControlResult = { running: true };

function setup(result: ControlResult | Error = ok) {
  const calls: ControlRequest[] = [];
  const handlers = createHandlers(
    () => "/tmp/test.sock",
    (_sock, req) => {
      calls.push(req);
      if (result instanceof Error) return Promise.reject(result);
      return Promise.resolve(result);
    },
  );
  return { calls, handlers };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("rpc handlers", () => {
  it("status and unpair take no input", async () => {
    const { calls, handlers } = setup();
    await handlers.status();
    await handlers.unpair();
    expect(calls).toEqual([{ op: "status" }, { op: "unpair" }]);
  });

  it("pair trims and passes the fields on", async () => {
    const { calls, handlers } = setup();
    await handlers.pair({ hub: " https://hub.example.com ", name: " mac ", code: " ABCDE-12345 " });
    expect(calls).toEqual([{ op: "pair", hub: "https://hub.example.com", name: "mac", code: "ABCDE-12345" }]);
  });

  it.each([
    { hub: "", name: "mac", code: "ABCDE-12345" },
    { hub: "https://hub.example.com", name: "Mac", code: "ABCDE-12345" },
    { hub: "https://hub.example.com", name: "mac", code: "" },
    { hub: "https://hub.example.com", name: "mac", code: "ABCDE-12345\nextra" },
    { hub: "https://hub.example.com", name: "mac", code: "x".repeat(33) },
    { hub: "h".repeat(201), name: "mac", code: "ABCDE-12345" },
  ])("refuses a bad pair input without calling the socket", async (input) => {
    const { calls, handlers } = setup();
    expect(await handlers.pair(input)).toEqual({ running: true, error: "invalid" });
    expect(calls).toEqual([]);
  });

  it("pair passes a phone fingerprint on, and refuses a bad one", async () => {
    const { calls, handlers } = setup();
    await handlers.pair({ hub: "https://hub.example.com", name: "mac", code: "ABCDE-12345", device: " ABCD EFGH IJKL MNOP " });
    expect(calls).toEqual([
      { op: "pair", hub: "https://hub.example.com", name: "mac", code: "ABCDE-12345", devices: ["ABCD EFGH IJKL MNOP"] },
    ]);
    const bad = { hub: "https://hub.example.com", name: "mac", code: "ABCDE-12345", device: "x;y" };
    expect(await handlers.pair(bad)).toEqual({ running: true, error: "invalid" });
  });

  it("trusts with replace and forgets a device", async () => {
    const { calls, handlers } = setup();
    await handlers.trustDevice({ fingerprint: "ABCD EFGH IJKL MNOP", replace: true });
    await handlers.forgetDevice({ fingerprint: "ABCD EFGH IJKL MNOP" });
    expect(calls).toEqual([
      { op: "trust_device", fingerprint: "ABCD EFGH IJKL MNOP", replace: true },
      { op: "forget_device", fingerprint: "ABCD EFGH IJKL MNOP" },
    ]);
    expect(await handlers.forgetDevice({ fingerprint: "" })).toEqual({ running: true, error: "invalid" });
  });

  it("passes a fingerprint on and refuses a bad one", async () => {
    const { calls, handlers } = setup();
    await handlers.trustDevice({ fingerprint: "ABCD EFGH IJKL MNOP" });
    expect(calls).toEqual([{ op: "trust_device", fingerprint: "ABCD EFGH IJKL MNOP" }]);
    expect(await handlers.trustDevice({ fingerprint: "" })).toEqual({ running: true, error: "invalid" });
    expect(await handlers.trustDevice({ fingerprint: "ab;rm -rf" })).toEqual({ running: true, error: "invalid" });
  });

  it("never throws and never repeats an error's text", async () => {
    const { handlers } = setup(new Error("leaky CODE-MARKER"));
    const out = await handlers.pair({ hub: "https://hub.example.com", name: "mac", code: "CODE-MARKER" });
    expect(out).toEqual({ running: true, error: "internal" });
    expect(JSON.stringify(out)).not.toContain("MARKER");
  });

  it("logs nothing, a pairing code included", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const { handlers } = setup(new Error("x"));
    await handlers.pair({ hub: "https://hub.example.com", name: "mac", code: "CODE-MARKER" });
    await handlers.status();
    for (const s of spies) expect(s).not.toHaveBeenCalled();
  });
});
