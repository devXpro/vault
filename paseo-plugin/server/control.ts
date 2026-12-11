// A client of vaultd's control socket (docs/PROTOCOL.md section 9.2): one JSON object per line each way. It never
// throws and never logs a request: a pairing code crosses here once.
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { z } from "zod";
import type { ControlResult, VaultdStatus } from "../shared/contracts";

export type ControlRequest =
  | { op: "status" }
  | { op: "pair"; hub: string; name: string; code: string; devices?: string[] }
  | { op: "trust_device"; fingerprint: string; replace?: boolean }
  | { op: "forget_device"; fingerprint: string }
  | { op: "target"; target: string; label: string }
  | { op: "unpair" };

/** Time to wait for the answer to an op: pairing and unpairing talk to the hub, the rest is local. */
const TIMEOUT_MS: Record<ControlRequest["op"], number> = {
  status: 5_000,
  trust_device: 10_000,
  forget_device: 10_000,
  target: 3_000,
  pair: 70_000,
  unpair: 40_000,
};

/** An answer is a status plus at most a few hundred bytes of history; anything larger is not vaultd. */
const MAX_ANSWER_BYTES = 64 * 1024;

/** Where vaultd listens by default; `VAULTD_SOCKET` overrides it (vaultd's `--socket`). */
export function socketPath(env: NodeJS.ProcessEnv = process.env): string {
  const own = env.VAULTD_SOCKET;
  if (own && path.isAbsolute(own)) return own;
  return path.join(os.homedir(), "Library", "Application Support", "vaultd", "control.sock");
}

// What vaultd sends: a status, or {"error": code}. Go sends null for an empty list.
const wireStatus = z.object({
  state: z.string(),
  mode: z.string().optional(),
  name: z.string().optional(),
  hub: z.string().optional(),
  fingerprint: z.string().optional(),
  online: z.boolean().optional(),
  device_fingerprints: z.array(z.string()).nullish(),
  unconfirmed_devices: z.array(z.string()).nullish(),
  expected_devices: z.array(z.string()).nullish(),
  pins_suspect: z.boolean().optional(),
  refused_device: z.string().optional(),
  last_error: z.string().optional(),
  version: z.string().optional(),
  recent: z.array(z.object({ req: z.string(), outcome: z.string(), at: z.number() })).nullish(),
});

const wireError = z.object({ error: z.string().min(1).max(64) });

/** Turns one answer line into a result. Exported for tests. */
export function parseAnswer(line: string): ControlResult {
  let raw: unknown;
  try {
    raw = JSON.parse(line);
  } catch {
    return { running: true, error: "bad_answer" };
  }
  const err = wireError.safeParse(raw);
  if (err.success) return { running: true, error: err.data.error };
  const s = wireStatus.safeParse(raw);
  if (!s.success) return { running: true, error: "bad_answer" };
  const w = s.data;
  const status: VaultdStatus = {
    state: w.state,
    mode: w.mode ?? "",
    name: w.name ?? "",
    hub: w.hub ?? "",
    fingerprint: w.fingerprint ?? "",
    online: w.online ?? false,
    device_fingerprints: w.device_fingerprints ?? [],
    unconfirmed_devices: w.unconfirmed_devices ?? [],
    expected_devices: w.expected_devices ?? [],
    pins_suspect: w.pins_suspect ?? false,
    refused_device: w.refused_device ?? "",
    last_error: w.last_error ?? "",
    version: w.version ?? "",
    recent: w.recent ?? [],
  };
  return { running: true, status };
}

const NOT_RUNNING = new Set(["ENOENT", "ECONNREFUSED", "ENOTDIR", "ENOTSOCK", "EACCES", "EPERM"]);

/** Sends one request to the socket at `sock` and waits for the answer line. */
export function callControl(
  sock: string,
  req: ControlRequest,
  timeoutMs: number = TIMEOUT_MS[req.op],
): Promise<ControlResult> {
  return new Promise((resolve) => {
    let done = false;
    let buf = "";
    const conn = net.createConnection({ path: sock });
    const finish = (r: ControlResult): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      conn.destroy();
      resolve(r);
    };
    const timer = setTimeout(() => {
      finish({ running: true, error: "timeout" });
    }, timeoutMs);
    conn.setEncoding("utf8");
    conn.on("connect", () => {
      conn.write(`${JSON.stringify(req)}\n`);
    });
    conn.on("data", (chunk: string) => {
      buf += chunk;
      const nl = buf.indexOf("\n");
      if (nl >= 0) finish(parseAnswer(buf.slice(0, nl)));
      else if (buf.length > MAX_ANSWER_BYTES) finish({ running: true, error: "bad_answer" });
    });
    conn.on("error", (e: NodeJS.ErrnoException) => {
      finish(NOT_RUNNING.has(e.code ?? "") ? { running: false } : { running: true, error: "unreachable" });
    });
    conn.on("close", () => {
      finish({ running: true, error: "bad_answer" });
    });
  });
}
