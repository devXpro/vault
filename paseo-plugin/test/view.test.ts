import { describe, expect, it } from "vitest";
import type { PluginStatus, VaultdStatus } from "../shared/contracts";
import { clock, groupCode, hostOf, keyOf, secondsLeft, timeOf, viewOf, OUTCOMES, PROBLEMS } from "../shared/view";

const vaultd: VaultdStatus = {
  state: "unpaired",
  mode: "keychain",
  version: "v1.1.0",
  hub: "",
  name: "macbook-pro",
  fingerprint: "",
  device_fingerprint: "",
  online: false,
  pairing: null,
  last_error: "",
  recent: [],
};

const base: PluginStatus = {
  running: true,
  status: vaultd,
  prepare: { state: "ready", detail: "" },
  child: "own",
  log: "/home/alice/Library/Logs/vaultd/vaultd.log",
  build_log: "/home/alice/Library/Logs/vaultd/build.log",
  plugin_version: "1.1.0",
};

const at = (s: Partial<VaultdStatus>, r: Partial<PluginStatus> = {}): PluginStatus => ({
  ...base,
  ...r,
  status: { ...vaultd, ...s },
});

describe("viewOf", () => {
  it("not paired: the hub prefilled, the last problem as one sentence", () => {
    expect(viewOf(at({ hub: "https://hub.example.com" }))).toEqual({
      kind: "unpaired",
      hub: "https://hub.example.com",
      problem: "",
    });
    expect(viewOf(at({ last_error: "pair_expired" }))).toMatchObject({ kind: "unpaired", problem: "pair_expired" });
    expect(viewOf(at({ last_error: "pair_invalid" }))).toMatchObject({ kind: "unpaired", problem: "pair_invalid" });
    expect(viewOf(at({ state: "revoked" }))).toMatchObject({ kind: "unpaired", problem: "revoked" });
  });

  it("pairing: the QR and the code, or not paired when vaultd sent no pairing", () => {
    const pairing = { code: "YEKP ZFYQ 5X32 FGLV", qr_png: "iVBO", expires_at: 100, phase: "scan" };
    expect(viewOf(at({ state: "pairing", pairing }))).toEqual({ kind: "pairing", pairing });
    expect(viewOf(at({ state: "pairing" })).kind).toBe("unpaired");
  });

  it("paired: host and name, the newest login, details", () => {
    const v = viewOf(
      at({
        state: "paired",
        online: true,
        hub: "https://hub.example.com",
        fingerprint: "AAAA BBBB CCCC DDDD",
        device_fingerprint: "EEEE FFFF GGGG HHHH",
        recent: [
          { req: "lr_1", outcome: "done", at: 10, alias: "old" },
          { req: "lr_2", outcome: "needs_code", at: 20, alias: "fakebank" },
          { req: "lr_3", outcome: "done", at: 15, alias: "" },
        ],
      }),
    );
    expect(v).toEqual({
      kind: "paired",
      online: true,
      repairing: false,
      host: "hub.example.com",
      name: "macbook-pro",
      last: { alias: "fakebank", at: 20, outcome: "needs_code" },
      problem: "",
      pairAgain: false,
      fingerprint: "AAAA BBBB CCCC DDDD",
      deviceFingerprint: "EEEE FFFF GGGG HHHH",
      version: "v1.1.0",
      pluginVersion: "1.1.0",
      log: base.log,
    });
  });

  it("paired: no phone fingerprint from vaultd means an empty one, so the screen shows no row", () => {
    expect(viewOf(at({ state: "paired" }))).toMatchObject({ kind: "paired", deviceFingerprint: "" });
  });

  it("paired: a changed phone key offers pairing again; other problems are a sentence only", () => {
    expect(viewOf(at({ state: "paired", last_error: "device_changed" }))).toMatchObject({ pairAgain: true });
    expect(viewOf(at({ state: "paired", last_error: "keychain_denied" }))).toMatchObject({
      problem: "keychain_denied",
      pairAgain: false,
    });
    expect(viewOf(at({ state: "paired", last_error: "paseo_auth" }))).toMatchObject({
      problem: "paseo_auth",
      pairAgain: false,
    });
    expect(viewOf(at({ state: "repairing" }))).toMatchObject({ kind: "paired", repairing: true, last: null });
  });

  it("the builder's state while vaultd does not answer", () => {
    const r = { running: false, prepare: { state: "failed" as const, detail: "go build failed.", reason: "build" } };
    expect(viewOf({ ...base, ...r, status: undefined })).toEqual({
      kind: "prepare",
      state: "failed",
      reason: "build",
      detail: "go build failed.",
      buildLog: base.build_log,
    });
    const building = { ...base, running: false, status: undefined, prepare: { state: "building" as const, detail: "" } };
    expect(viewOf(building)).toMatchObject({ kind: "prepare", state: "building", reason: "" });
  });

  it("another vaultd's status wins over the builder's state", () => {
    expect(viewOf(at({}, { prepare: { state: "needs_clt", detail: "" }, child: "external" })).kind).toBe("unpaired");
  });

  it("starting, or waiting after the child stopped", () => {
    const off = { ...base, running: false, status: undefined };
    expect(viewOf({ ...off, child: "starting" })).toEqual({ kind: "starting", waiting: false, log: base.log });
    expect(viewOf({ ...off, child: "waiting" })).toMatchObject({ kind: "starting", waiting: true });
  });

  it("an error answer, and a state this plugin does not know", () => {
    expect(viewOf({ ...base, status: undefined, error: "timeout" })).toEqual({ kind: "error", code: "timeout" });
    expect(viewOf({ ...base, status: undefined })).toEqual({ kind: "error", code: "bad_answer" });
    expect(viewOf(at({ state: "future" }))).toEqual({ kind: "error", code: "future" });
  });
});

describe("helpers", () => {
  it("counts down", () => {
    expect(secondsLeft(100, 40_500)).toBe(59);
    expect(secondsLeft(100, 200_000)).toBe(0);
    expect(clock(581)).toBe("9:41");
    expect(clock(5)).toBe("0:05");
  });

  it("formats a time and a host", () => {
    expect(timeOf(0)).toMatch(/^\d\d:\d\d$/);
    expect(hostOf("https://hub.example.com:8443")).toBe("hub.example.com:8443");
    expect(hostOf("not a url")).toBe("not a url");
  });

  it("maps codes to keys", () => {
    expect(keyOf(PROBLEMS, "store")).toBe("store");
    expect(keyOf(PROBLEMS, "nope")).toBe("other");
    for (const o of ["login_sent", "login_rejected", "not_accepted"]) expect(keyOf(OUTCOMES, o)).toBe(o);
    expect(keyOf(OUTCOMES, "login_only")).toBe("other");
  });
});

describe("groupCode", () => {
  it("shows a pairing code in four groups of four", () => {
    expect(groupCode("ABCDEFGHIJKLMNOP")).toBe("ABCD EFGH IJKL MNOP");
    expect(groupCode("ABCD EFGH IJKL MNOP")).toBe("ABCD EFGH IJKL MNOP");
    expect(groupCode("")).toBe("");
  });
});
