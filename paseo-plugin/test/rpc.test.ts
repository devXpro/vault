import { afterEach, describe, expect, it, vi } from "vitest";
import type { ControlRequest } from "../server/control";
import { createHandlers, normalizeHub } from "../server/rpc";
import type { RuntimeApi } from "../server/runtime";
import { pathsFor } from "../server/paths";
import type { ControlResult, Prepare } from "../shared/contracts";
import { PLUGIN_VERSION } from "../shared/version";

const ok: ControlResult = { running: true };

function fakeRuntime(prepare: Prepare = { state: "ready", detail: "" }) {
  const calls: string[] = [];
  const rt: RuntimeApi = {
    prepare,
    paths: pathsFor("/home/alice"),
    socket: "/tmp/test.sock",
    childState: (r) => (r.status ? "own" : "starting"),
    rebuild: () => {
      calls.push("rebuild");
    },
    installClt: () => {
      calls.push("install_clt");
      return Promise.resolve(true);
    },
  };
  return { rt, calls };
}

function setup(result: ControlResult | Error = ok, prepare?: Prepare) {
  const sent: ControlRequest[] = [];
  const { rt, calls } = fakeRuntime(prepare);
  const handlers = createHandlers(rt, (sock, req) => {
    expect(sock).toBe("/tmp/test.sock");
    sent.push(req);
    if (result instanceof Error) return Promise.reject(result);
    return Promise.resolve(result);
  });
  return { sent, calls, handlers };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("rpc handlers", () => {
  it("status adds the builder's state, the child, the log paths and the plugin's version", async () => {
    const { sent, handlers } = setup({ running: false }, { state: "building", detail: "Building vaultd from source." });
    const r = await handlers.status();
    expect(sent).toEqual([{ op: "status" }]);
    expect(r).toEqual({
      running: false,
      prepare: { state: "building", detail: "Building vaultd from source." },
      child: "starting",
      log: "/home/alice/Library/Logs/vaultd/vaultd.log",
      build_log: "/home/alice/Library/Logs/vaultd/build.log",
      plugin_version: PLUGIN_VERSION,
    });
  });

  it("pair sends the normalised hub only", async () => {
    const { sent, handlers } = setup();
    await handlers.pair({ hub: " hub.example.com/ " });
    expect(sent).toEqual([{ op: "pair", hub: "https://hub.example.com" }]);
  });

  it.each(["", "   ", "h".repeat(201), "https://hub.example.com/path", "ftp://hub.example.com", "https://a b", "https://u:p@hub.example.com", "https://hub.example.com/?x=1", "https://"])(
    "refuses the hub %j without calling the socket",
    async (hub) => {
      const { sent, handlers } = setup();
      expect(await handlers.pair({ hub })).toEqual({ running: true, error: "invalid" });
      expect(sent).toEqual([]);
    },
  );

  it("pair_cancel and unpair take no input", async () => {
    const { sent, handlers } = setup();
    await handlers.pairCancel();
    await handlers.unpair();
    expect(sent).toEqual([{ op: "pair_cancel" }, { op: "unpair" }]);
  });

  it("install_clt and rebuild go to the runtime, not the socket", async () => {
    const { sent, calls, handlers } = setup();
    expect(await handlers.installClt()).toEqual({ running: true });
    expect(await handlers.rebuild()).toEqual({ running: true });
    expect(calls).toEqual(["install_clt", "rebuild"]);
    expect(sent).toEqual([]);
  });

  it("never throws and never repeats an error's text", async () => {
    const { handlers } = setup(new Error("leaky HUB-MARKER"));
    const out = await handlers.pair({ hub: "https://hub.example.com" });
    expect(out).toEqual({ running: true, error: "internal" });
    expect(JSON.stringify(out)).not.toContain("MARKER");
    const st = await handlers.status();
    expect(st.error).toBe("internal");
    expect(st.prepare.state).toBe("ready");
  });

  it("logs nothing", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const { handlers } = setup(new Error("x"));
    await handlers.pair({ hub: "https://hub.example.com" });
    await handlers.status();
    await handlers.unpair();
    for (const s of spies) expect(s).not.toHaveBeenCalled();
  });
});

describe("normalizeHub", () => {
  it("keeps the scheme, host and port", () => {
    expect(normalizeHub("https://hub.example.com")).toBe("https://hub.example.com");
    expect(normalizeHub("HTTPS://Hub.Example.com:8443/")).toBe("https://hub.example.com:8443");
    expect(normalizeHub("http://localhost:8080")).toBe("http://localhost:8080");
  });
});
