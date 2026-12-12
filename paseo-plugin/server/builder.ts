// The builder (PLAN section 10, D1 and D2): builds vaultd from the plugin's own checkout, so nobody runs a binary
// someone else built. It skips the build when the binary in place was built from the same sources; otherwise it
// needs Apple's Command Line Tools (cgo, for the Keychain) and a Go (on the PATH, in the usual places, or the
// official archive it downloads with a pinned checksum), builds with vendored modules, signs ad hoc with the
// hardened runtime, and moves the binary into place. Every step goes to the build log.
import { createHash, randomBytes } from "node:crypto";
import { createWriteStream, type WriteStream } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import type { Prepare } from "../shared/contracts";
import { sourceDigest } from "./digest";
import type { Exec } from "./exec";
import { pathsFor, type Paths } from "./paths";

/** The module path go.mod must name: the plugin builds only the vault repository it sits in. */
export const MODULE_PATH = "github.com/devXpro/vault";

/** The official Go archive the builder downloads when the Mac has no Go. The checksums are go.dev's. */
export interface GoDist {
  version: string;
  base: string;
  sha256: Readonly<Record<string, string>>;
}

export const GO_DIST: GoDist = {
  // go.mod's toolchain line; a newer toolchain line is fetched by GOTOOLCHAIN=auto.
  version: "go1.27.5",
  base: "https://go.dev/dl/",
  sha256: {
    arm64: "fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0",
    amd64: "830cfc7aa9cac957f03908131bee2a0e0e5d5b22f1596e2b5dcdd8740e1ee597",
  },
};

/** The oldest Go that switches to go.mod's toolchain by itself (GOTOOLCHAIN=auto). */
const MIN_GO_MINOR = 21;

const MAX_GO_ARCHIVE = 400 * 1024 * 1024;
const MAX_BUILD_LOG = 5 * 1024 * 1024;

const XCODE_SELECT = "/usr/bin/xcode-select";
const CODESIGN = "/usr/bin/codesign";
const TAR = "/usr/bin/tar";
const SYSTEM_PATH = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/**
 * The go command's settings, all pinned (SR3 L6). `GOENV=off` makes it ignore the user's go env file (an empty
 * variable would not: cmd/go falls back to the file for ""), `GOWORK=off` ignores a go.work in any parent directory,
 * and the proxy, checksum database and flags are the defaults, never what the user or Paseo has set. The toolchain
 * switch (`GOTOOLCHAIN=auto`) therefore always checks what it fetches against sum.golang.org.
 */
export const GO_SETTINGS: Readonly<Record<string, string>> = {
  GOENV: "off",
  GOWORK: "off",
  GOFLAGS: "-mod=vendor",
  GOTOOLCHAIN: "auto",
  GOPROXY: "https://proxy.golang.org,direct",
  GOSUMDB: "sum.golang.org",
};

/** Failure codes the screen translates (shared/view.ts). */
export type FailReason =
  | "no_checkout"
  | "unsupported_arch"
  | "go_download"
  | "go_checksum"
  | "build"
  | "sign"
  | "io";

const FAIL_DETAIL: Record<FailReason, string> = {
  no_checkout: "The plugin's files were not found.",
  unsupported_arch: "This Mac's processor has no official Go download.",
  go_download: "Go could not be downloaded.",
  go_checksum: "The Go download did not match its checksum.",
  build: "go build failed; see the build log.",
  sign: "codesign failed; see the build log.",
  io: "vaultd's files could not be written.",
};

export interface BuilderDeps {
  home: string;
  /** `process.arch`. */
  arch: string;
  /** The PATH Paseo gave the plugin (often minimal). */
  pathEnv: string;
  /** The plugin's version; vaultd is built as `v<version>`. */
  version: string;
  /** The checkout root (the plugin directory's parent), "" when unknown. */
  checkoutRoot: () => Promise<string>;
  exec: Exec;
  fetch: (url: string, init: { signal: AbortSignal }) => Promise<Response>;
  goDist?: GoDist;
  /** Pauses between looks for the checkout; tests replace it. */
  sleep?: (ms: number) => Promise<void>;
  /** How long the builder keeps looking for a missing checkout (default 10 s). */
  checkoutWaitMs?: number;
  /** State changes, for the plugin's log. */
  log?: (line: string) => void;
}

export interface EnsureResult {
  prepare: Prepare;
  /** A new binary was put in place. */
  built: boolean;
}

class Failure extends Error {
  constructor(readonly reason: FailReason) {
    super(reason);
  }
}

interface Toolchain {
  clang: string;
  sdk: string;
}

/** The Go version `go version` prints, as [major, minor], or null. */
export function goVersionOf(output: string): [number, number] | null {
  const m = /\bgo version go(\d+)\.(\d+)/.exec(output);
  return m ? [Number(m[1]), Number(m[2])] : null;
}

/** `paseo plugin update` restarts the plugin before Paseo writes the new checkout's path: the builder waits for it. */
const CHECKOUT_RETRY_MS = 500;
const CHECKOUT_WAIT_MS = 10_000;

/** The checkout root is usable: go.mod names the vault module and cmd/vaultd exists. */
export async function isVaultCheckout(root: string): Promise<boolean> {
  if (!root || !path.isAbsolute(root)) return false;
  try {
    const mod = await fs.readFile(path.join(root, "go.mod"), "utf8");
    const line = /^module\s+(\S+)\s*$/m.exec(mod);
    if (line?.[1] !== MODULE_PATH) return false;
    return (await fs.stat(path.join(root, "cmd", "vaultd"))).isDirectory();
  } catch {
    return false;
  }
}

/**
 * The plugin version a checkout carries: `paseo-plugin/shared/version.ts` read with a strict regex. Anything
 * unreadable or oddly shaped is null, which never equals the running version.
 */
export async function checkoutVersion(root: string): Promise<string | null> {
  try {
    const src = await fs.readFile(path.join(root, "paseo-plugin", "shared", "version.ts"), "utf8");
    return /^export const PLUGIN_VERSION = "(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)";$/m.exec(src)?.[1] ?? null;
  } catch {
    return null;
  }
}

async function isExecutable(p: string): Promise<boolean> {
  try {
    await fs.access(p, fs.constants.X_OK);
    return (await fs.stat(p)).isFile();
  } catch {
    return false;
  }
}

async function exists(p: string): Promise<boolean> {
  try {
    await fs.stat(p);
    return true;
  } catch {
    return false;
  }
}

export class Builder {
  private current: Prepare = { state: "checking", detail: "Checking vaultd." };
  private inflight: Promise<EnsureResult> | null = null;
  private readonly paths: Paths;
  private readonly dist: GoDist;
  private buildLog: WriteStream | null = null;

  constructor(private readonly deps: BuilderDeps) {
    this.paths = pathsFor(deps.home);
    this.dist = deps.goDist ?? GO_DIST;
  }

  get prepare(): Prepare {
    return this.current;
  }

  get binary(): string {
    return this.paths.bin;
  }

  /** Builds vaultd when needed. One run at a time: a second call while one runs gets the same promise. */
  ensure(): Promise<EnsureResult> {
    this.inflight ??= this.run().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private set(state: Prepare["state"], detail: string, reason?: FailReason): void {
    this.current = reason ? { state, detail, reason } : { state, detail };
    this.note(`${state}${detail ? `: ${detail}` : ""}`);
    try {
      this.deps.log?.(`vault: ${state}${detail ? `: ${detail}` : ""}`);
    } catch {
      // Logging never stops the builder.
    }
  }

  private note(line: string): void {
    this.buildLog?.write(`${new Date().toISOString()} ${line}\n`);
  }

  private async run(): Promise<EnsureResult> {
    this.set("checking", "Checking vaultd.");
    try {
      await this.openLog();
      return await this.steps();
    } catch (e) {
      const reason = e instanceof Failure ? e.reason : "io";
      if (!(e instanceof Failure)) this.note(`error: ${e instanceof Error ? e.message : "unknown"}`);
      this.set("failed", FAIL_DETAIL[reason], reason);
      return { prepare: this.current, built: false };
    } finally {
      await this.closeLog();
    }
  }

  private async steps(): Promise<EnsureResult> {
    const { root, digest } = await this.locate();
    if (await this.upToDate(digest)) {
      this.set("ready", "");
      return { prepare: this.current, built: false };
    }
    const tools = await this.findToolchain();
    if (!tools) {
      this.set("needs_clt", "Apple's Command Line Tools are needed to build vaultd.");
      return { prepare: this.current, built: false };
    }
    const go = (await this.findGo()) ?? (await this.downloadGo());
    this.set("building", "Building vaultd from source.");
    await this.build(root, go, tools, digest);
    this.set("ready", "");
    return { prepare: this.current, built: true };
  }

  /**
   * The checkout root and its source digest. A path that is not a vault checkout, a checkout of another plugin
   * version than the running one (the old checkout Paseo has not yet replaced: building it would make a vaultd that
   * rejects the new plugin's flags), or sources that vanish while they are hashed, mean Paseo is replacing the
   * checkout (a plugin update): re-read Paseo's config and look again every 500 ms for up to 10 s, then
   * `no_checkout`. A missing checkout is never an `io` failure.
   */
  private async locate(): Promise<{ root: string; digest: string }> {
    const sleep = this.deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
    const tries = Math.floor((this.deps.checkoutWaitMs ?? CHECKOUT_WAIT_MS) / CHECKOUT_RETRY_MS) + 1;
    for (let i = 0; i < tries; i++) {
      if (i > 0) await sleep(CHECKOUT_RETRY_MS);
      const root = await this.deps.checkoutRoot();
      if (!(await isVaultCheckout(root))) continue;
      const found = await checkoutVersion(root);
      if (found !== this.deps.version) {
        if (i === 0) this.note(`checkout ${root} is plugin version ${found ?? "unknown"}, not ${this.deps.version}: waiting`);
        continue;
      }
      try {
        const digest = await sourceDigest(root, this.deps.version);
        // The digest counts a vanished root as empty: it must still be there once the sources were read.
        if (!(await isVaultCheckout(root)) || (await checkoutVersion(root)) !== this.deps.version) continue;
        this.note(`checkout ${root}`);
        return { root, digest };
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      }
    }
    throw new Failure("no_checkout");
  }

  private async upToDate(digest: string): Promise<boolean> {
    if (!(await isExecutable(this.paths.bin))) return false;
    try {
      return (await fs.readFile(this.paths.digest, "utf8")).trim() === digest;
    } catch {
      return false;
    }
  }

  /**
   * clang and the macOS SDK inside the developer directory `xcode-select -p` names. `/usr/bin/clang` is never run:
   * without the tools it is a stub that pops Apple's install dialog.
   */
  async findToolchain(): Promise<Toolchain | null> {
    const r = await this.deps.exec(XCODE_SELECT, ["-p"], { timeoutMs: 10_000, env: this.baseEnv() });
    const dev = r.output.trim();
    if (r.code !== 0 || !path.isAbsolute(dev) || dev.includes("\n")) return null;
    const clangs = [
      path.join(dev, "usr", "bin", "clang"),
      path.join(dev, "Toolchains", "XcodeDefault.xctoolchain", "usr", "bin", "clang"),
    ];
    const sdks = [
      path.join(dev, "SDKs", "MacOSX.sdk"),
      path.join(dev, "Platforms", "MacOSX.platform", "Developer", "SDKs", "MacOSX.sdk"),
    ];
    let clang = "";
    for (const c of clangs) {
      if (await isExecutable(c)) {
        clang = c;
        break;
      }
    }
    if (!clang) return null;
    let sdk = "";
    for (const s of sdks) {
      if (await exists(s)) {
        sdk = s;
        break;
      }
    }
    this.note(`clang ${clang}${sdk ? `, SDK ${sdk}` : ""}`);
    return { clang, sdk };
  }

  /** A Go of at least 1.21 on the PATH, in the usual places, or the one the builder downloaded before. */
  async findGo(): Promise<string | null> {
    const home = this.deps.home;
    const candidates = [
      ...this.deps.pathEnv.split(":").filter((d) => path.isAbsolute(d)).map((d) => path.join(d, "go")),
      "/opt/homebrew/bin/go", // Homebrew on Apple silicon
      "/usr/local/go/bin/go", // go.dev's installer
      "/usr/local/bin/go", // Homebrew on Intel
      "/opt/local/bin/go", // MacPorts
      path.join(this.paths.goRoot, "bin", "go"),
    ];
    for (const go of [...new Set(candidates)]) {
      if (!(await isExecutable(go))) continue;
      // GOTOOLCHAIN=local: asking for the version must not fetch anything.
      const r = await this.deps.exec(go, ["version"], {
        timeoutMs: 30_000,
        cwd: home,
        env: { ...this.baseEnv(), ...GO_SETTINGS, GOTOOLCHAIN: "local" },
      });
      const v = r.code === 0 ? goVersionOf(r.output) : null;
      if (v && (v[0] > 1 || v[1] >= MIN_GO_MINOR)) {
        this.note(`go ${go} (${r.output.trim()})`);
        return go;
      }
    }
    return null;
  }

  /** Downloads the pinned Go archive, checks its SHA-256, and unpacks it into the plugin's Go directory. */
  private async downloadGo(): Promise<string> {
    const arch = this.deps.arch === "arm64" ? "arm64" : this.deps.arch === "x64" ? "amd64" : "";
    const want = this.dist.sha256[arch];
    if (!arch || !want) throw new Failure("unsupported_arch");
    this.set("downloading_go", `Downloading ${this.dist.version} from go.dev.`);
    const support = this.paths.support;
    await fs.mkdir(support, { recursive: true, mode: 0o700 });
    const tag = randomBytes(6).toString("hex");
    const archive = path.join(support, `.go-download-${tag}.tar.gz`);
    const unpack = path.join(support, `.go-unpack-${tag}`);
    try {
      const url = `${this.dist.base}${this.dist.version}.darwin-${arch}.tar.gz`;
      this.note(`download ${url}`);
      const got = await this.fetchTo(url, archive);
      if (got !== want) {
        this.note(`checksum ${got}, expected ${want}`);
        throw new Failure("go_checksum");
      }
      await fs.mkdir(unpack, { mode: 0o700 });
      const r = await this.deps.exec(TAR, ["-xzf", archive, "-C", unpack], {
        timeoutMs: 10 * 60_000,
        env: this.baseEnv(),
        onOutput: (s) => this.buildLog?.write(s),
      });
      const go = path.join(unpack, "go", "bin", "go");
      if (r.code !== 0 || !(await isExecutable(go))) throw new Failure("go_download");
      await fs.rm(this.paths.goRoot, { recursive: true, force: true });
      await fs.rename(path.join(unpack, "go"), this.paths.goRoot);
      return path.join(this.paths.goRoot, "bin", "go");
    } finally {
      await fs.rm(archive, { force: true });
      await fs.rm(unpack, { recursive: true, force: true });
    }
  }

  /** Streams `url` into `file` and answers its SHA-256. */
  private async fetchTo(url: string, file: string): Promise<string> {
    const abort = new AbortController();
    const timer = setTimeout(() => {
      abort.abort();
    }, 15 * 60_000);
    try {
      let res: Response;
      try {
        res = await this.deps.fetch(url, { signal: abort.signal });
      } catch {
        throw new Failure("go_download");
      }
      if (!res.ok || !res.body) {
        this.note(`download answered ${res.status}`);
        throw new Failure("go_download");
      }
      const h = createHash("sha256");
      const out = await fs.open(file, "w", 0o600);
      let size = 0;
      try {
        for await (const chunk of res.body) {
          const bytes = chunk as Uint8Array;
          size += bytes.length;
          if (size > MAX_GO_ARCHIVE) throw new Failure("go_download");
          h.update(bytes);
          await out.write(bytes);
        }
      } catch (e) {
        throw e instanceof Failure ? e : new Failure("go_download");
      } finally {
        await out.close();
      }
      return h.digest("hex");
    } finally {
      clearTimeout(timer);
    }
  }

  private async build(root: string, go: string, tools: Toolchain, digest: string): Promise<void> {
    const binDir = path.dirname(this.paths.bin);
    await fs.mkdir(this.paths.support, { recursive: true, mode: 0o700 });
    await fs.mkdir(binDir, { recursive: true, mode: 0o700 });
    const tmp = path.join(binDir, `.vaultd-build-${randomBytes(6).toString("hex")}`);
    const env: NodeJS.ProcessEnv = {
      ...this.baseEnv(),
      PATH: [path.dirname(go), ...SYSTEM_PATH].join(":"),
      CGO_ENABLED: "1",
      CC: tools.clang,
      ...GO_SETTINGS,
      ...(tools.sdk ? { SDKROOT: tools.sdk } : {}),
    };
    const log = (s: string): void => {
      this.buildLog?.write(s);
    };
    try {
      const args = [
        "build",
        "-mod=vendor",
        "-trimpath",
        "-ldflags",
        `-s -w -X main.version=v${this.deps.version}`,
        "-o",
        tmp,
        "./cmd/vaultd",
      ];
      this.note(`${go} ${args.join(" ")}`);
      const b = await this.deps.exec(go, args, { cwd: root, env, timeoutMs: 30 * 60_000, onOutput: log });
      if (b.code !== 0 || !(await isExecutable(tmp))) throw new Failure("build");
      const sign = ["--force", "--sign", "-", "--options", "runtime", "--identifier", "vaultd", tmp];
      const s = await this.deps.exec(CODESIGN, sign, { env: this.baseEnv(), timeoutMs: 120_000, onOutput: log });
      if (s.code !== 0) throw new Failure("sign");
      const v = await this.deps.exec(CODESIGN, ["--verify", "--strict", "--verbose=2", tmp], {
        env: this.baseEnv(),
        timeoutMs: 120_000,
        onOutput: log,
      });
      if (v.code !== 0) throw new Failure("sign");
      const d = await this.deps.exec(CODESIGN, ["--display", "--verbose=2", tmp], {
        env: this.baseEnv(),
        timeoutMs: 120_000,
        onOutput: log,
      });
      if (d.code !== 0 || !/flags=\S*\([^)]*\bruntime\b/.test(d.output)) throw new Failure("sign");
      await fs.chmod(tmp, 0o755);
      await fs.rename(tmp, this.paths.bin);
      const dtmp = `${this.paths.digest}.tmp`;
      await fs.writeFile(dtmp, `${digest}\n`, { mode: 0o600 });
      await fs.rename(dtmp, this.paths.digest);
      this.note(`built ${this.paths.bin}`);
    } finally {
      await fs.rm(tmp, { force: true });
    }
  }

  /** The environment of every program the builder runs: nothing of Paseo's, the system PATH. */
  private baseEnv(): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = { HOME: this.deps.home, PATH: SYSTEM_PATH.join(":"), LANG: "en_US.UTF-8" };
    for (const k of ["USER", "LOGNAME", "TMPDIR"] as const) {
      const v = process.env[k];
      if (v) env[k] = v;
    }
    return env;
  }

  private async openLog(): Promise<void> {
    await fs.mkdir(this.paths.logs, { recursive: true, mode: 0o700 });
    try {
      if ((await fs.stat(this.paths.buildLog)).size > MAX_BUILD_LOG) {
        await fs.rename(this.paths.buildLog, `${this.paths.buildLog}.1`);
      }
    } catch {
      // No log yet.
    }
    const stream = createWriteStream(this.paths.buildLog, { flags: "a", mode: 0o600 });
    stream.on("error", () => {
      this.buildLog = null;
    });
    this.buildLog = stream;
    this.note(`vault plugin ${this.deps.version}: checking vaultd`);
  }

  private closeLog(): Promise<void> {
    const s = this.buildLog;
    this.buildLog = null;
    if (!s) return Promise.resolve();
    return new Promise((resolve) => {
      s.end(() => {
        resolve();
      });
    });
  }
}
