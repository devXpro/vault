import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { callControl, parseAnswer, socketPath } from "../server/control";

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
  name: "mac",
  hub: "https://hub.example.com",
  fingerprint: "AAAA BBBB CCCC DDDD",
  online: true,
  device_fingerprints: null,
  version: "test",
  recent: null,
};

describe("callControl", () => {
  it("asks for the status and reads the answer, null lists included", async () => {
    const sock = await listen(() => `${JSON.stringify(goStatus)}\n`);
    const r = await callControl(sock, { op: "status" });
    expect(seen).toEqual(['{"op":"status"}']);
    expect(r.running).toBe(true);
    expect(r.error).toBeUndefined();
    expect(r.status).toMatchObject({ state: "paired", name: "mac", online: true, last_error: "", refused_device: "" });
    expect(r.status?.device_fingerprints).toEqual([]);
    expect(r.status?.recent).toEqual([]);
  });

  it("sends a pair request with the fields vaultd reads", async () => {
    const sock = await listen(() => `${JSON.stringify({ ...goStatus, state: "unpaired" })}\n`);
    await callControl(sock, { op: "pair", hub: "https://hub.example.com", name: "mac", code: "ABCDE-12345" });
    expect(JSON.parse(seen[0] ?? "")).toEqual({
      op: "pair",
      hub: "https://hub.example.com",
      name: "mac",
      code: "ABCDE-12345",
    });
  });

  it("returns the socket's error code", async () => {
    const sock = await listen(() => '{"error":"name_taken"}\n');
    expect(await callControl(sock, { op: "unpair" })).toEqual({ running: true, error: "name_taken" });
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
    const sock = await listen(() => "x".repeat(70_000));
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
  it("refuses a status without a state and an empty error", () => {
    expect(parseAnswer("{}")).toEqual({ running: true, error: "bad_answer" });
    expect(parseAnswer('{"error":""}')).toEqual({ running: true, error: "bad_answer" });
    expect(parseAnswer("null")).toEqual({ running: true, error: "bad_answer" });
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

describe("device and target ops", () => {
  it("reads the pin fields and sends the new ops as vaultd reads them", async () => {
    const st = { ...goStatus, unconfirmed_devices: ["AAAA BBBB CCCC DDDD"], expected_devices: null, pins_suspect: true };
    const sock = await listen(() => `${JSON.stringify(st)}\n`);
    const r = await callControl(sock, { op: "target", target: "paseo:agent-1/tab_1", label: "Fix the build" });
    expect(r.status).toMatchObject({ unconfirmed_devices: ["AAAA BBBB CCCC DDDD"], expected_devices: [], pins_suspect: true });
    await callControl(sock, { op: "trust_device", fingerprint: "AAAA BBBB CCCC DDDD", replace: true });
    await callControl(sock, { op: "forget_device", fingerprint: "AAAA BBBB CCCC DDDD" });
    expect(seen.map((l) => JSON.parse(l) as unknown)).toEqual([
      { op: "target", target: "paseo:agent-1/tab_1", label: "Fix the build" },
      { op: "trust_device", fingerprint: "AAAA BBBB CCCC DDDD", replace: true },
      { op: "forget_device", fingerprint: "AAAA BBBB CCCC DDDD" },
    ]);
  });
});
