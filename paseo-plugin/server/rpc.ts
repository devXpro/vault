// The daemon side of the settings screen: each handler checks its input, makes at most one call on the control
// socket and answers. A handler never throws and never logs an input.
import type { RpcInput } from "@getpaseo/plugin";
import type { ControlResult, PluginStatus } from "../shared/contracts";
import { PLUGIN_VERSION } from "../shared/version";
import type { pairRpc } from "../shared/contracts";
import { callControl } from "./control";
import type { RuntimeApi } from "./runtime";

const INVALID: ControlResult = { running: true, error: "invalid" };
const INTERNAL: ControlResult = { running: true, error: "internal" };

type Call = typeof callControl;

/**
 * The hub's address as vaultd wants it: `https://` added when no scheme was typed, no path, no trailing slash. ""
 * when it is not an address. vaultd checks it again (it must be the hub's issuer).
 */
export function normalizeHub(input: string): string {
  let s = input.trim();
  if (s.length === 0 || s.length > 200 || /\s/.test(s)) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `https://${s}`;
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return "";
  }
  if ((u.protocol !== "https:" && u.protocol !== "http:") || !u.hostname || u.username || u.password) return "";
  if (u.search || u.hash || (u.pathname !== "/" && u.pathname !== "")) return "";
  return `${u.protocol}//${u.host}`;
}

/** Handlers bound to the runtime and a socket caller (tests pass fakes). */
export function createHandlers(rt: RuntimeApi, call: Call = callControl) {
  const safe = async (fn: () => Promise<ControlResult>): Promise<ControlResult> => {
    try {
      return await fn();
    } catch {
      // Not even the error text: it could carry an input.
      return INTERNAL;
    }
  };
  return {
    status: async (): Promise<PluginStatus> => {
      const r = await safe(() => call(rt.socket, { op: "status" }));
      let child: PluginStatus["child"] = "none";
      try {
        child = rt.childState(r);
      } catch {
        // Keep "none".
      }
      return {
        ...r,
        prepare: rt.prepare,
        child,
        log: rt.paths.log,
        build_log: rt.paths.buildLog,
        plugin_version: PLUGIN_VERSION,
      };
    },
    pair: (input: RpcInput<typeof pairRpc>) =>
      safe(() => {
        const hub = normalizeHub(input.hub);
        if (!hub) return Promise.resolve(INVALID);
        return call(rt.socket, { op: "pair", hub });
      }),
    pairCancel: () => safe(() => call(rt.socket, { op: "pair_cancel" })),
    unpair: () => safe(() => call(rt.socket, { op: "unpair" })),
    installClt: () =>
      safe(async () => ((await rt.installClt()) ? { running: true } : { running: true, error: "clt_install" })),
    rebuild: () =>
      safe(() => {
        rt.rebuild();
        return Promise.resolve({ running: true });
      }),
  };
}
