// The daemon side of the settings screen: each handler checks its input, makes one call on the control socket and
// answers with a ControlResult. A handler never throws and never logs an input.
import type { RpcInput } from "@getpaseo/plugin";
import type { ControlResult } from "../shared/contracts";
import { type forgetDeviceRpc, type pairRpc, type trustDeviceRpc } from "../shared/contracts";
import { callControl, socketPath } from "./control";

const NAME = /^[a-z][a-z0-9-]{0,31}$/;
/** Code and fingerprint are only passed on: a generous bound is enough, vaultd normalises and checks them. */
const CODE = /^[A-Za-z0-9 -]{1,32}$/;
const FINGERPRINT = /^[A-Za-z0-9 -]{1,64}$/;
const INVALID: ControlResult = { running: true, error: "invalid" };

type Call = typeof callControl;

/** Handlers bound to a socket and a caller (tests pass a fake caller). */
export function createHandlers(sock: () => string = socketPath, call: Call = callControl) {
  const safe = async (fn: () => Promise<ControlResult>): Promise<ControlResult> => {
    try {
      return await fn();
    } catch {
      // Not even the error text: it could carry an input.
      return { running: true, error: "internal" };
    }
  };
  return {
    status: () => safe(() => call(sock(), { op: "status" })),
    unpair: () => safe(() => call(sock(), { op: "unpair" })),
    pair: (input: RpcInput<typeof pairRpc>) =>
      safe(() => {
        const hub = input.hub.trim();
        const name = input.name.trim();
        const code = input.code.trim();
        const device = (input.device ?? "").trim();
        if (hub.length === 0 || hub.length > 200 || !NAME.test(name) || !CODE.test(code) ||
          (device !== "" && !FINGERPRINT.test(device))) {
          return Promise.resolve(INVALID);
        }
        return call(sock(), device ? { op: "pair", hub, name, code, devices: [device] } : { op: "pair", hub, name, code });
      }),
    trustDevice: (input: RpcInput<typeof trustDeviceRpc>) =>
      safe(() => {
        const fingerprint = input.fingerprint.trim();
        if (!FINGERPRINT.test(fingerprint)) return Promise.resolve(INVALID);
        return call(sock(), input.replace ? { op: "trust_device", fingerprint, replace: true } : { op: "trust_device", fingerprint });
      }),
    forgetDevice: (input: RpcInput<typeof forgetDeviceRpc>) =>
      safe(() => {
        const fingerprint = input.fingerprint.trim();
        if (!FINGERPRINT.test(fingerprint)) return Promise.resolve(INVALID);
        return call(sock(), { op: "forget_device", fingerprint });
      }),
  };
}
