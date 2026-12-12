import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Builder, checkoutVersion, GO_DIST, goVersionOf, isVaultCheckout, type GoDist } from "../server/builder";
import { sourceDigest } from "../server/digest";
import type { Exec } from "../server/exec";
import { pathsFor } from "../server/paths";
import { PLUGIN_VERSION } from "../shared/version";
import { checkout, commandLineTools, fakeExec, fakeFetch, goOnPath, scratch, write, type Toolbox } from "./fakes";

let home: string;

beforeEach(() => {
  home = scratch("vb-");
});

afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

const ARCHIVE = Buffer.from("not really a tarball");
const ARCHIVE_SHA = createHash("sha256").update(ARCHIVE).digest("hex");
const DIST: GoDist = { version: "go1.27.5", base: "https://go.example.com/dl/", sha256: { arm64: ARCHIVE_SHA } };

/** A pause that does not wait; the pauses it was asked for are kept. */
function fakeSleep(onSleep: () => void = () => undefined) {
  const slept: number[] = [];
  return {
    slept,
    sleep: (ms: number): Promise<void> => {
      slept.push(ms);
      onSleep();
      return Promise.resolve();
    },
  };
}

function builder(exec: Exec, opts: { pathEnv?: string; fetch?: ReturnType<typeof fakeFetch>["fetch"]; root?: string } = {}) {
  return new Builder({
    home,
    arch: "arm64",
    pathEnv: opts.pathEnv ?? "",
    version: PLUGIN_VERSION,
    checkoutRoot: () => Promise.resolve(opts.root ?? path.join(home, "src", "vault")),
    exec,
    fetch: opts.fetch ?? fakeFetch(null).fetch,
    goDist: DIST,
    sleep: fakeSleep().sleep,
  });
}

/** A Mac with the tools and a Go on the PATH. */
function readyMac(box: Partial<Toolbox> = {}) {
  checkout(home);
  const f = fakeExec({ developerDir: commandLineTools(home), ...box });
  const pathEnv = goOnPath(home, "go version go1.26.2 darwin/arm64", f.box);
  return { ...f, pathEnv };
}

const paths = () => pathsFor(home);

describe("the builder", () => {
  it("builds, signs ad hoc with the hardened runtime, moves the binary into place and writes the digest", async () => {
    const { exec, calls, pathEnv } = readyMac();
    const b = builder(exec, { pathEnv });
    const r = await b.ensure();
    expect(r).toEqual({ prepare: { state: "ready", detail: "" }, built: true });
    const p = paths();
    expect(fs.statSync(p.bin).mode & 0o777).toBe(0o755);
    const digest = await sourceDigest(path.join(home, "src", "vault"), PLUGIN_VERSION);
    expect(fs.readFileSync(p.digest, "utf8").trim()).toBe(digest);
    expect(fs.statSync(p.support).mode & 0o777).toBe(0o700);

    const build = calls.find((c) => c.args[0] === "build");
    expect(build?.cmd).toBe(path.join(pathEnv, "go"));
    expect(build?.opts.cwd).toBe(path.join(home, "src", "vault"));
    const args = build?.args ?? [];
    expect(args.slice(0, 5)).toEqual(["build", "-mod=vendor", "-trimpath", "-ldflags", `-s -w -X main.version=v${PLUGIN_VERSION}`]);
    expect(args.at(-1)).toBe("./cmd/vaultd");
    const out = args[args.indexOf("-o") + 1] ?? "";
    expect(path.dirname(out)).toBe(path.dirname(p.bin));
    expect(fs.existsSync(out)).toBe(false); // the temp file was renamed
    expect(build?.opts.env).toMatchObject({
      CGO_ENABLED: "1",
      GOTOOLCHAIN: "auto",
      CC: path.join(home, "CommandLineTools", "usr", "bin", "clang"),
      SDKROOT: path.join(home, "CommandLineTools", "SDKs", "MacOSX.sdk"),
      HOME: home,
    });
    expect(build?.opts.env?.PATH?.split(":")[0]).toBe(pathEnv);

    const signs = calls.filter((c) => c.cmd === "/usr/bin/codesign").map((c) => c.args.slice(0, -1));
    expect(signs).toEqual([
      ["--force", "--sign", "-", "--options", "runtime", "--identifier", "vaultd"],
      ["--verify", "--strict", "--verbose=2"],
      ["--display", "--verbose=2"],
    ]);
    const log = fs.readFileSync(p.buildLog, "utf8");
    expect(log).toContain("[go]");
    expect(log).toContain(`built ${p.bin}`);
  });

  it("never runs /usr/bin/clang, and runs nothing with Paseo's environment", async () => {
    const { exec, calls, pathEnv } = readyMac();
    await builder(exec, { pathEnv }).ensure();
    expect(calls.some((c) => c.cmd.endsWith("/usr/bin/clang") || c.args.includes("/usr/bin/clang"))).toBe(false);
    for (const c of calls) expect(Object.keys(c.opts.env ?? {})).not.toContain("PASEO_PASSWORD");
  });

  it("skips the build when the binary and its digest match the sources", async () => {
    const { exec, calls, pathEnv } = readyMac();
    await builder(exec, { pathEnv }).ensure();
    calls.length = 0;
    const r = await builder(exec, { pathEnv }).ensure();
    expect(r).toEqual({ prepare: { state: "ready", detail: "" }, built: false });
    expect(calls).toEqual([]);
  });

  it("builds again when a source or the plugin version changes, but not for a test file", async () => {
    const { exec, pathEnv } = readyMac();
    await builder(exec, { pathEnv }).ensure();
    write(path.join(home, "src", "vault", "internal", "wire", "wire_test.go"), "package wire\n");
    expect((await builder(exec, { pathEnv }).ensure()).built).toBe(false);
    write(path.join(home, "src", "vault", "internal", "wire", "wire.go"), "package wire\n// changed\n");
    expect((await builder(exec, { pathEnv }).ensure()).built).toBe(true);
  });

  it("refuses a directory that is not the vault checkout", async () => {
    const { exec, calls } = fakeExec();
    write(path.join(home, "other", "go.mod"), "module example.com/other\n");
    const r = await builder(exec, { root: path.join(home, "other") }).ensure();
    expect(r.prepare).toMatchObject({ state: "failed", reason: "no_checkout" });
    expect(calls).toEqual([]);
    expect((await builder(exec, { root: "" }).ensure()).prepare.reason).toBe("no_checkout");
  });

  it("waits for a plugin update: a missing checkout is looked for again every 500 ms for 10 s, then no_checkout", async () => {
    const { exec, calls } = fakeExec();
    const s = fakeSleep();
    const gone = path.join(home, "src", "old-vault");
    let reads = 0;
    const b = new Builder({
      home,
      arch: "arm64",
      pathEnv: "",
      version: PLUGIN_VERSION,
      checkoutRoot: () => {
        reads++;
        return Promise.resolve(gone);
      },
      exec,
      fetch: fakeFetch(null).fetch,
      sleep: s.sleep,
    });
    const r = await b.ensure();
    expect(r.prepare).toMatchObject({ state: "failed", reason: "no_checkout" });
    expect(reads).toBe(21);
    expect(s.slept).toEqual(Array<number>(20).fill(500));
    expect(calls).toEqual([]);
  });

  it("plays the update race: the config names a directory that disappears, then the new one", async () => {
    const { root } = checkout(home);
    const f = fakeExec({ developerDir: commandLineTools(home) });
    const pathEnv = goOnPath(home, "go version go1.26.2 darwin/arm64", f.box);
    // Paseo's old checkout, still named by the config for the first reads, then deleted under the builder.
    const old = path.join(home, "src", "old-vault");
    fs.cpSync(root, old, { recursive: true });
    let reads = 0;
    const s = fakeSleep(() => {
      // The new path is written to the config by the third pause.
      if (s.slept.length === 3) reads = -1;
    });
    const b = new Builder({
      home,
      arch: "arm64",
      pathEnv,
      version: PLUGIN_VERSION,
      checkoutRoot: () => {
        if (reads === 0) {
          reads = 1;
          fs.rmSync(old, { recursive: true, force: true }); // Paseo deletes it after the builder named it
          return Promise.resolve(old);
        }
        return Promise.resolve(reads === -1 ? root : old);
      },
      exec: f.exec,
      fetch: fakeFetch(null).fetch,
      sleep: s.sleep,
    });
    const r = await b.ensure();
    expect(r).toEqual({ prepare: { state: "ready", detail: "" }, built: true });
    expect(s.slept).toEqual([500, 500, 500]);
    expect(fs.readFileSync(path.join(home, "Library", "Logs", "vaultd", "build.log"), "utf8")).not.toContain("error:");
  });

  it("never builds an old checkout during an update: the config first names the previous version, then the new one", async () => {
    const old = checkout(home, { dir: "old-vault", version: "1.0.9" });
    const fresh = checkout(home, { dir: "new-vault", config: false });
    const f = fakeExec({ developerDir: commandLineTools(home) });
    const pathEnv = goOnPath(home, "go version go1.26.2 darwin/arm64", f.box);
    const s = fakeSleep();
    let reads = 0;
    const b = new Builder({
      home,
      arch: "arm64",
      pathEnv,
      version: PLUGIN_VERSION,
      // The old checkout is intact for the first reads; the new path is written by the fourth.
      checkoutRoot: () => Promise.resolve(++reads <= 3 ? old.root : fresh.root),
      exec: f.exec,
      fetch: fakeFetch(null).fetch,
      sleep: s.sleep,
    });
    const r = await b.ensure();
    expect(r).toEqual({ prepare: { state: "ready", detail: "" }, built: true });
    expect(s.slept).toEqual([500, 500, 500]);
    const build = f.calls.filter((c) => c.args[0] === "build");
    expect(build).toHaveLength(1);
    expect(build[0]?.opts.cwd).toBe(fresh.root);
    const log = fs.readFileSync(path.join(home, "Library", "Logs", "vaultd", "build.log"), "utf8");
    expect(log).toContain(`checkout ${fresh.root}`);
    expect(log).not.toContain(`checkout ${old.root}\n`);
  });

  it("with only the old checkout for 10 s: no_checkout, nothing built", async () => {
    const old = checkout(home, { dir: "old-vault", version: "1.0.9" });
    const f = fakeExec({ developerDir: commandLineTools(home) });
    const s = fakeSleep();
    let reads = 0;
    const b = new Builder({
      home,
      arch: "arm64",
      pathEnv: goOnPath(home, "go version go1.26.2 darwin/arm64", f.box),
      version: PLUGIN_VERSION,
      checkoutRoot: () => {
        reads++;
        return Promise.resolve(old.root);
      },
      exec: f.exec,
      fetch: fakeFetch(null).fetch,
      sleep: s.sleep,
    });
    const r = await b.ensure();
    expect(r.prepare).toMatchObject({ state: "failed", reason: "no_checkout" });
    expect(r.built).toBe(false);
    expect(reads).toBe(21);
    expect(s.slept).toEqual(Array<number>(20).fill(500));
    expect(f.calls).toEqual([]);
    expect(fs.existsSync(b.binary)).toBe(false);
  });

  it("reads a checkout's plugin version strictly: anything unreadable is a mismatch", async () => {
    const { root } = checkout(home);
    const file = path.join(root, "paseo-plugin", "shared", "version.ts");
    expect(await checkoutVersion(root)).toBe(PLUGIN_VERSION);
    write(file, `export const PLUGIN_VERSION = "1.2.3"; // x\n`);
    expect(await checkoutVersion(root)).toBeNull();
    write(file, `export const PLUGIN_VERSION = "latest";\n`);
    expect(await checkoutVersion(root)).toBeNull();
    write(file, `const PLUGIN_VERSION = "${PLUGIN_VERSION}";\n`);
    expect(await checkoutVersion(root)).toBeNull();
    fs.rmSync(file);
    expect(await checkoutVersion(root)).toBeNull();
    const { exec, calls } = fakeExec();
    expect((await builder(exec).ensure()).prepare.reason).toBe("no_checkout");
    expect(calls).toEqual([]);
  });

  it("looks again when the sources vanish while they are hashed, and never says io for it", async () => {
    const { root } = checkout(home);
    const f = fakeExec({ developerDir: commandLineTools(home) });
    const pathEnv = goOnPath(home, "go version go1.26.2 darwin/arm64", f.box);
    const unreadable = path.join(root, "internal", "wire", "wire.go");
    // A source file that goes away between the directory listing and the read: ENOENT from the digest, once.
    const fsp = (await import("node:fs/promises")).default;
    const realReadFile = fsp.readFile.bind(fsp) as (...a: unknown[]) => Promise<unknown>;
    let hits = 0;
    const spy = vi.spyOn(fsp, "readFile").mockImplementation(((p: unknown, ...rest: unknown[]) => {
      if (p === unreadable && hits++ === 0) return Promise.reject(Object.assign(new Error("gone"), { code: "ENOENT" }));
      return realReadFile(p, ...rest);
    }) as typeof fsp.readFile);
    try {
      const s = fakeSleep();
      const b = new Builder({
        home,
        arch: "arm64",
        pathEnv,
        version: PLUGIN_VERSION,
        checkoutRoot: () => Promise.resolve(root),
        exec: f.exec,
        fetch: fakeFetch(null).fetch,
        sleep: s.sleep,
      });
      const r = await b.ensure();
      expect(r.prepare).toEqual({ state: "ready", detail: "" });
      expect(s.slept).toEqual([500]);
    } finally {
      spy.mockRestore();
    }
  });

  it("needs the Command Line Tools when xcode-select has none, or the directory has no clang", async () => {
    checkout(home);
    const none = fakeExec({ developerDir: null });
    expect((await builder(none.exec).ensure()).prepare.state).toBe("needs_clt");
    const empty = fakeExec({ developerDir: path.join(home, "empty") });
    expect((await builder(empty.exec).ensure()).prepare.state).toBe("needs_clt");
    expect(fs.existsSync(paths().bin)).toBe(false);
  });

  it("finds clang and the SDK in an Xcode developer directory", async () => {
    checkout(home);
    const dev = path.join(home, "Xcode.app", "Contents", "Developer");
    const clang = path.join(dev, "Toolchains", "XcodeDefault.xctoolchain", "usr", "bin", "clang");
    write(clang, "#!/bin/sh\n", 0o755);
    fs.mkdirSync(path.join(dev, "Platforms", "MacOSX.platform", "Developer", "SDKs", "MacOSX.sdk"), { recursive: true });
    const f = fakeExec({ developerDir: dev });
    const pathEnv = goOnPath(home, "go version go1.27.5 darwin/arm64", f.box);
    await builder(f.exec, { pathEnv }).ensure();
    expect(f.calls.find((c) => c.args[0] === "build")?.opts.env?.CC).toBe(clang);
  });

  it("downloads the pinned Go when the Mac has none, checks it, and builds with it", async () => {
    checkout(home);
    const f = fakeExec({ developerDir: commandLineTools(home) });
    const dl = fakeFetch(ARCHIVE);
    const r = await builder(f.exec, { fetch: dl.fetch }).ensure();
    expect(r.prepare.state).toBe("ready");
    expect(dl.urls).toEqual(["https://go.example.com/dl/go1.27.5.darwin-arm64.tar.gz"]);
    const go = path.join(paths().goRoot, "bin", "go");
    expect(f.calls.find((c) => c.args[0] === "build")?.cmd).toBe(go);
    // Nothing of the download is left beside it.
    expect(fs.readdirSync(paths().support).sort()).toEqual(["bin", "go"]);
  });

  it("refuses a Go download with another checksum, and leaves nothing behind", async () => {
    checkout(home);
    const f = fakeExec({ developerDir: commandLineTools(home) });
    const r = await builder(f.exec, { fetch: fakeFetch(Buffer.from("tampered")).fetch }).ensure();
    expect(r.prepare).toMatchObject({ state: "failed", reason: "go_checksum" });
    expect(f.calls.some((c) => c.cmd === "/usr/bin/tar")).toBe(false);
    expect(fs.readdirSync(paths().support)).toEqual([]);
  });

  it("fails go_download when the download fails or answers an error", async () => {
    checkout(home);
    const f = fakeExec({ developerDir: commandLineTools(home) });
    expect((await builder(f.exec, { fetch: fakeFetch(null).fetch }).ensure()).prepare.reason).toBe("go_download");
    expect((await builder(f.exec, { fetch: fakeFetch(ARCHIVE, 404).fetch }).ensure()).prepare.reason).toBe("go_download");
  });

  it("takes a Go older than 1.21 as none", async () => {
    checkout(home);
    const f = fakeExec({ developerDir: commandLineTools(home) });
    const pathEnv = goOnPath(home, "go version go1.20.14 darwin/arm64", f.box);
    const dl = fakeFetch(ARCHIVE);
    await builder(f.exec, { pathEnv, fetch: dl.fetch }).ensure();
    expect(dl.urls).toHaveLength(1);
  });

  it("asks a Go its version without letting it fetch a toolchain", async () => {
    const { exec, calls, pathEnv } = readyMac();
    await builder(exec, { pathEnv }).ensure();
    expect(calls.find((c) => c.args[0] === "version")?.opts.env?.GOTOOLCHAIN).toBe("local");
  });

  it("builds with pinned Go settings whatever the user or Paseo has set (SR3 L6)", async () => {
    vi.stubEnv("GOENV", "/tmp/evil-env");
    vi.stubEnv("GOWORK", "/tmp/evil.work");
    vi.stubEnv("GOFLAGS", "-toolexec=/tmp/evil");
    vi.stubEnv("GOPROXY", "off");
    vi.stubEnv("GOSUMDB", "off");
    vi.stubEnv("GOINSECURE", "*");
    vi.stubEnv("CGO_LDFLAGS", "-evil");
    try {
      const { exec, calls, pathEnv } = readyMac();
      await builder(exec, { pathEnv }).ensure();
      const pinned = {
        GOENV: "off",
        GOWORK: "off",
        GOFLAGS: "-mod=vendor",
        GOPROXY: "https://proxy.golang.org,direct",
        GOSUMDB: "sum.golang.org",
      };
      const build = calls.find((c) => c.args[0] === "build");
      expect(build?.opts.env).toMatchObject({ ...pinned, GOTOOLCHAIN: "auto" });
      expect(Object.keys(build?.opts.env ?? {})).not.toContain("GOINSECURE");
      expect(Object.keys(build?.opts.env ?? {})).not.toContain("CGO_LDFLAGS");
      // The version probe ignores the env file too, and still never fetches a toolchain.
      expect(calls.find((c) => c.args[0] === "version")?.opts.env).toMatchObject({ ...pinned, GOTOOLCHAIN: "local" });
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("fails `build` and leaves no binary when go build fails", async () => {
    const { exec, pathEnv } = readyMac({ buildCode: 1 });
    const r = await builder(exec, { pathEnv }).ensure();
    expect(r.prepare).toMatchObject({ state: "failed", reason: "build" });
    expect(fs.readdirSync(path.dirname(paths().bin))).toEqual([]);
    expect(fs.readFileSync(paths().buildLog, "utf8")).toContain("compile error");
  });

  it("fails `sign` when codesign fails or the signature lacks the hardened runtime", async () => {
    const a = readyMac({ codesignCode: 1 });
    expect((await builder(a.exec, { pathEnv: a.pathEnv }).ensure()).prepare.reason).toBe("sign");
    expect(fs.existsSync(paths().bin)).toBe(false);
    const b = fakeExec({ developerDir: commandLineTools(home), codesignDisplay: "flags=0x2(adhoc)" });
    const pathEnv = goOnPath(home, "go version go1.27.5 darwin/arm64", b.box);
    expect((await builder(b.exec, { pathEnv }).ensure()).prepare.reason).toBe("sign");
    expect(fs.readdirSync(path.dirname(paths().bin))).toEqual([]);
  });

  it("runs one build at a time", async () => {
    const { exec, calls, pathEnv } = readyMac();
    const b = builder(exec, { pathEnv });
    const [x, y] = await Promise.all([b.ensure(), b.ensure()]);
    expect(x).toBe(y);
    expect(calls.filter((c) => c.args[0] === "build")).toHaveLength(1);
  });

  it("reports the states it goes through", async () => {
    checkout(home);
    const seen: string[] = [];
    const f = fakeExec({ developerDir: commandLineTools(home) });
    const b = new Builder({
      home,
      arch: "arm64",
      pathEnv: "",
      version: PLUGIN_VERSION,
      checkoutRoot: () => Promise.resolve(path.join(home, "src", "vault")),
      exec: f.exec,
      fetch: fakeFetch(ARCHIVE).fetch,
      goDist: DIST,
      log: (l) => seen.push(l.split(":")[1]?.trim() ?? ""),
    });
    expect(b.prepare.state).toBe("checking");
    await b.ensure();
    expect(seen).toEqual(["checking", "downloading_go", "building", "ready"]);
  });

  it("has no download for an unknown processor", async () => {
    checkout(home);
    const f = fakeExec({ developerDir: commandLineTools(home) });
    const b = new Builder({
      home,
      arch: "ppc",
      pathEnv: "",
      version: PLUGIN_VERSION,
      checkoutRoot: () => Promise.resolve(path.join(home, "src", "vault")),
      exec: f.exec,
      fetch: fakeFetch(ARCHIVE).fetch,
    });
    expect((await b.ensure()).prepare.reason).toBe("unsupported_arch");
  });
});

describe("builder helpers", () => {
  it("reads go version lines", () => {
    expect(goVersionOf("go version go1.27.5 darwin/arm64")).toEqual([1, 27]);
    expect(goVersionOf("go version go1.21 darwin/amd64")).toEqual([1, 21]);
    expect(goVersionOf("go version devel")).toBeNull();
  });

  it("checks the checkout", async () => {
    const { root } = checkout(home);
    expect(await isVaultCheckout(root)).toBe(true);
    expect(await isVaultCheckout("relative/path")).toBe(false);
    fs.rmSync(path.join(root, "cmd"), { recursive: true });
    expect(await isVaultCheckout(root)).toBe(false);
  });

  it("pins go.dev's checksums for both Mac processors and the toolchain go.mod names", () => {
    expect(Object.keys(GO_DIST.sha256).sort()).toEqual(["amd64", "arm64"]);
    for (const v of Object.values(GO_DIST.sha256)) expect(v).toMatch(/^[0-9a-f]{64}$/);
    expect(GO_DIST.base).toBe("https://go.dev/dl/");
    const mod = fs.readFileSync(path.join(import.meta.dirname, "..", "..", "go.mod"), "utf8");
    expect(/^toolchain (\S+)$/m.exec(mod)?.[1]).toBe(GO_DIST.version);
  });
});
