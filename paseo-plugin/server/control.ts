// A client of vaultd's control socket (docs/PROTOCOL.md section 9.2): one JSON object per line each way. It never
// throws and never logs a request.
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { z } from "zod";
import type { ControlResult, VaultdStatus } from "../shared/contracts";

export type ControlRequest =
  | { op: "status" }
  | { op: "pair"; hub: string }
  | { op: "pair_cancel" }
  | { op: "target"; target: string; label: string }
  | { op: "unpair" };

/** Time to wait for the answer to an op: pairing and unpairing talk to the hub, the rest is local. */
const TIMEOUT_MS: Record<ControlRequest["op"], number> = {
  status: 5_000,
  pair: 70_000,
  pair_cancel: 10_000,
  target: 3_000,
  unpair: 40_000,
};

/** An answer is a status with a QR of a few kilobytes; anything much larger is not vaultd. */
const MAX_ANSWER_BYTES = 256 * 1024;

/** Where vaultd listens by default; `VAULTD_SOCKET` overrides it (vaultd's `--socket`). */
export function socketPath(env: NodeJS.ProcessEnv = process.env): string {
  const own = env.VAULTD_SOCKET;
  if (own && path.isAbsolute(own)) return own;
  return path.join(os.homedir(), "Library", "Application Support", "vaultd", "control.sock");
}

// What vaultd sends: a status, `{}` for an op without one, or {"error": code}. Go sends null for an empty list.
const wirePairing = z.object({
  code: z.string().max(64),
  // A PNG in base64, nothing else: it becomes a data URI on the screen.
  qr_png: z.string().max(200_000).regex(/^[A-Za-z0-9+/]*={0,2}$/),
  expires_at: z.number(),
  phase: z.string().max(32),
});

const wireStatus = z.object({
  state: z.string().min(1).max(32),
  mode: z.string().optional(),
  version: z.string().optional(),
  hub: z.string().optional(),
  name: z.string().optional(),
  fingerprint: z.string().optional(),
  // The pinned phone's key fingerprint; absent from a vaultd that does not send it, or before a phone is pinned.
  device_fingerprint: z.string().max(128).optional(),
  online: z.boolean().optional(),
  pairing: wirePairing.nullish(),
  last_error: z.string().optional(),
  recent: z
    .array(z.object({ req: z.string(), outcome: z.string(), at: z.number(), alias: z.string().optional() }))
    .nullish(),
});

const wireError = z.object({ error: z.string().min(1).max(64) });

/**
 * Turns one answer line into a result. An object without `error` and without `state` is a plain success (`{}`);
 * `wantStatus` makes it `bad_answer` instead. Exported for tests.
 */
export function parseAnswer(line: string, wantStatus = false): ControlResult {
  let raw: unknown;
  try {
    raw = JSON.parse(line);
  } catch {
    return { running: true, error: "bad_answer" };
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return { running: true, error: "bad_answer" };
  if ("error" in raw) {
    const err = wireError.safeParse(raw);
    return { running: true, error: err.success ? err.data.error : "bad_answer" };
  }
  if (!("state" in raw)) return wantStatus ? { running: true, error: "bad_answer" } : { running: true };
  const s = wireStatus.safeParse(raw);
  if (!s.success) return { running: true, error: "bad_answer" };
  const w = s.data;
  const status: VaultdStatus = {
    state: w.state,
    mode: w.mode ?? "",
    version: w.version ?? "",
    hub: w.hub ?? "",
    name: w.name ?? "",
    fingerprint: w.fingerprint ?? "",
    device_fingerprint: w.device_fingerprint ?? "",
    online: w.online ?? false,
    pairing: w.state === "pairing" && w.pairing ? w.pairing : null,
    last_error: w.last_error ?? "",
    recent: (w.recent ?? []).map((f) => ({ req: f.req, outcome: f.outcome, at: f.at, alias: f.alias ?? "" })),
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
      if (nl >= 0) finish(parseAnswer(buf.slice(0, nl), req.op === "status"));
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

/** True when a vaultd answers `status` on the socket with a status. */
export async function answers(sock: string, call: typeof callControl = callControl): Promise<boolean> {
  const r = await call(sock, { op: "status" }, 2_000);
  return r.status !== undefined;
}
