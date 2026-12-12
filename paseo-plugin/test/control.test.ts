import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { answers, callControl, parseAnswer, socketPath } from "../server/control";

let dir: string;
let server: net.Server | undefined;
const seen: string[] = [];
const conns = new Set<net.Socket>();

beforeEach(() => {
  // Unix socket paths are short on macOS: keep the directory directly under the temp root.
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "vp-"));
  seen.length = 0;
  conns.clear();
});

afterEach(async () => {
  for (const c of conns) c.destroy();
  await new Promise<void>((resolve) => {
    if (!server) {
      resolve();
      return;
    }
    server.close(() => {
      resolve();
    });
  });
  server = undefined;
  fs.rmSync(dir, { recursive: true, force: true });
});

/** A fake vaultd: answers each request line with whatever `answer` returns (a string is sent as is). */
function listen(answer: (line: string) => string | null): Promise<string> {
  const sock = path.join(dir, "c.sock");
  server = net.createServer((c) => {
    conns.add(c);
    let buf = "";
    c.on("data", (d: Buffer) => {
      buf += d.toString();
      const nl = buf.indexOf("\n");
      if (nl < 0) return;
      const line = buf.slice(0, nl);
      seen.push(line);
      const a = answer(line);
      if (a === null) c.end();
      else c.write(a);
    });
  });
  return new Promise((resolve) => {
    server?.listen(sock, () => {
      resolve(sock);
    });
  });
}

const goStatus = {
  state: "paired",
  mode: "keychain",
  version: "v1.1.0",
  hub: "https://hub.example.com",
  name: "macbook-pro",
  fingerprint: "AAAA BBBB CCCC DDDD",
  online: true,
  last_error: "",
  recent: null,
};

const pairingStatus = {
  ...goStatus,
  state: "pairing",
  online: false,
  pairing: { code: "YEKP ZFYQ 5X32 FGLV", qr_png: "iVBORw0KGgo=", expires_at: 1765480120, phase: "scan" },
};

describe("callControl", () => {
  it("asks for the status and reads the answer, null lists included", async () => {
    const sock = await listen(() => `${JSON.stringify(goStatus)}\n`);
    const r = await callControl(sock, { op: "status" });
    expect(seen).toEqual(['{"op":"status"}']);
    expect(r.running).toBe(true);
    expect(r.error).toBeUndefined();
    expect(r.status).toMatchObject({ state: "paired", name: "macbook-pro", online: true, last_error: "", pairing: null });
    expect(r.status?.recent).toEqual([]);
  });

  it("reads the pinned phone's fingerprint", async () => {
    const sock = await listen(() => `${JSON.stringify({ ...goStatus, device_fingerprint: "EEEE FFFF GGGG HHHH" })}\n`);
    expect((await callControl(sock, { op: "status" })).status?.device_fingerprint).toBe("EEEE FFFF GGGG HHHH");
  });

  it("gives an empty phone fingerprint when vaultd sends none", async () => {
    const sock = await listen(() => `${JSON.stringify(goStatus)}\n`);
    expect((await callControl(sock, { op: "status" })).status?.device_fingerprint).toBe("");
  });

  it("reads a pairing with its QR, and the alias of recent logins", async () => {
    const st = { ...pairingStatus, recent: [{ req: "lr_1", outcome: "done", at: 5, alias: "fakebank" }, { req: "lr_2", outcome: "done", at: 6 }] };
    const sock = await listen(() => `${JSON.stringify(st)}\n`);
    const r = await callControl(sock, { op: "status" });
    expect(r.status?.pairing).toEqual(pairingStatus.pairing);
    expect(r.status?.recent).toEqual([
      { req: "lr_1", outcome: "done", at: 5, alias: "fakebank" },
      { req: "lr_2", outcome: "done", at: 6, alias: "" },
    ]);
  });

  it("drops a pairing outside the pairing state, and refuses a QR that is not base64", () => {
    expect(parseAnswer(JSON.stringify({ ...pairingStatus, state: "paired" })).status?.pairing).toBeNull();
    const bad = { ...pairingStatus, pairing: { ...pairingStatus.pairing, qr_png: '"><script>' } };
    expect(parseAnswer(JSON.stringify(bad))).toEqual({ running: true, error: "bad_answer" });
  });

  it("sends pair with the hub only and pair_cancel, and takes {} as a success", async () => {
    const sock = await listen(() => "{}\n");
    expect(await callControl(sock, { op: "pair", hub: "https://hub.example.com" })).toEqual({ running: true });
    expect(await callControl(sock, { op: "pair_cancel" })).toEqual({ running: true });
    expect(seen.map((l) => JSON.parse(l) as unknown)).toEqual([
      { op: "pair", hub: "https://hub.example.com" },
      { op: "pair_cancel" },
    ]);
  });

  it("does not take {} as a status", async () => {
    const sock = await listen(() => "{}\n");
    expect(await callControl(sock, { op: "status" })).toEqual({ running: true, error: "bad_answer" });
  });

  it("returns the socket's error code", async () => {
    const sock = await listen(() => '{"error":"already_paired"}\n');
    expect(await callControl(sock, { op: "pair", hub: "https://hub.example.com" })).toEqual({
      running: true,
      error: "already_paired",
    });
  });

  it("says vaultd is not running when the socket is missing or refuses", async () => {
    expect(await callControl(path.join(dir, "none.sock"), { op: "status" })).toEqual({ running: false });
    const stale = path.join(dir, "stale.sock");
    fs.writeFileSync(stale, "not a socket");
    expect(await callControl(stale, { op: "status" })).toEqual({ running: false });
  });

  it("does not trust a junk answer", async () => {
    const sock = await listen(() => "<html>\n");
    expect(await callControl(sock, { op: "status" })).toEqual({ running: true, error: "bad_answer" });
  });

  it("gives up on an answer that never ends", async () => {
    const sock = await listen(() => "x".repeat(300_000));
    expect(await callControl(sock, { op: "status" })).toEqual({ running: true, error: "bad_answer" });
  });

  it("reports a closed connection without an answer", async () => {
    const sock = await listen(() => null);
    expect(await callControl(sock, { op: "status" })).toEqual({ running: true, error: "bad_answer" });
  });

  it("times out", async () => {
    const sock = path.join(dir, "slow.sock");
    server = net.createServer((c) => {
      conns.add(c);
    });
    await new Promise<void>((resolve) => {
      server?.listen(sock, () => {
        resolve();
      });
    });
    expect(await callControl(sock, { op: "status" }, 50)).toEqual({ running: true, error: "timeout" });
  });
});

describe("parseAnswer", () => {
  it("refuses a status without a state, an empty error, and what is not an object", () => {
    expect(parseAnswer("{}", true)).toEqual({ running: true, error: "bad_answer" });
    expect(parseAnswer('{"error":""}')).toEqual({ running: true, error: "bad_answer" });
    expect(parseAnswer("null")).toEqual({ running: true, error: "bad_answer" });
    expect(parseAnswer("[]")).toEqual({ running: true, error: "bad_answer" });
    expect(parseAnswer('{"state":""}')).toEqual({ running: true, error: "bad_answer" });
  });
});

describe("socketPath", () => {
  it("defaults to vaultd's directory under Application Support", () => {
    expect(socketPath({})).toBe(path.join(os.homedir(), "Library", "Application Support", "vaultd", "control.sock"));
  });

  it("takes an absolute override and ignores a relative one", () => {
    expect(socketPath({ VAULTD_SOCKET: "/tmp/x/c.sock" })).toBe("/tmp/x/c.sock");
    expect(socketPath({ VAULTD_SOCKET: "rel/c.sock" })).toBe(socketPath({}));
  });
});

describe("target and liveness", () => {
  it("sends the target op as vaultd reads it", async () => {
    const sock = await listen(() => `${JSON.stringify(goStatus)}\n`);
    await callControl(sock, { op: "target", target: "paseo:agent-1/tab_1", label: "Fix the build" });
    expect(seen.map((l) => JSON.parse(l) as unknown)).toEqual([
      { op: "target", target: "paseo:agent-1/tab_1", label: "Fix the build" },
    ]);
  });

  it("says a vaultd answers only when it gives a status", async () => {
    const sock = await listen(() => `${JSON.stringify(goStatus)}\n`);
    expect(await answers(sock)).toBe(true);
    expect(await answers(path.join(dir, "none.sock"))).toBe(false);
  });

  it("does not count a listener that answers junk", async () => {
    const sock = await listen(() => "junk\n");
    expect(await answers(sock)).toBe(false);
  });
});
