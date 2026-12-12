// Fakes for the builder and the runtime: a scratch home, a vault checkout, a fake `exec` that plays xcode-select,
// go, codesign and tar, a fake download, and a fake vaultd child. Nothing here runs a real program or touches the
// network.
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { PLUGIN_VERSION } from "../shared/version";
import type { Exec, ExecOptions, ExecResult } from "../server/exec";
import type { ChildLike } from "../server/supervisor";

/** A scratch directory directly under the temp root (Unix socket paths are short on macOS). */
export function scratch(prefix = "vp-"): string {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

export function write(file: string, text: string, mode = 0o644): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text, { mode });
}

/** A checkout of the vault repository with a plugin directory, and Paseo's config naming it. */
export function checkout(
  home: string,
  opts: { dir?: string; version?: string; config?: boolean } = {},
): { root: string; pluginDir: string } {
  const root = path.join(home, "src", opts.dir ?? "vault");
  write(path.join(root, "go.mod"), "module github.com/devXpro/vault\n\ngo 1.26.0\n\ntoolchain go1.27.5\n");
  write(path.join(root, "go.sum"), "");
  write(path.join(root, "vendor", "modules.txt"), "# example.com/x v1.0.0\n");
  write(path.join(root, "cmd", "vaultd", "main.go"), "package main\n\nfunc main() {}\n");
  write(path.join(root, "internal", "wire", "wire.go"), "package wire\n");
  const pluginDir = path.join(root, "paseo-plugin");
  write(
    path.join(pluginDir, "shared", "version.ts"),
    `/** The plugin's version. */\nexport const PLUGIN_VERSION = "${opts.version ?? PLUGIN_VERSION}";\n`,
  );
  if (opts.config === false) return { root, pluginDir };
  paseoConfig(home, { plugins: { vault: { source: "directory", path: pluginDir, enabled: true } } });
  return { root, pluginDir };
}

export function paseoConfig(home: string, config: unknown): void {
  write(path.join(home, ".paseo", "config.json"), JSON.stringify(config));
}

export interface Call {
  cmd: string;
  args: string[];
  opts: ExecOptions;
}

export interface Toolbox {
  /** What `xcode-select -p` prints; null: it fails (no developer directory). */
  developerDir: string | null;
  /** `go version` of every Go the fake knows, by path. */
  goVersions: Record<string, string>;
  /** go build: exit code (0 writes the -o file). */
  buildCode: number;
  /** codesign --display output. */
  codesignDisplay: string;
  codesignCode: number;
  /** tar: writes <dir>/go/bin/go (a Go the fake then knows as `tarGoVersion`). */
  tarGoVersion: string;
}

/** A fake exec and the calls it saw. Every Go it is asked about must be an executable file too. */
export function fakeExec(box: Partial<Toolbox> = {}): { exec: Exec; calls: Call[]; box: Toolbox } {
  const b: Toolbox = {
    developerDir: null,
    goVersions: {},
    buildCode: 0,
    codesignDisplay: "Executable=/x\nIdentifier=vaultd\nCodeDirectory v=20500 size=1 flags=0x10002(adhoc,runtime)\n",
    codesignCode: 0,
    tarGoVersion: "go version go1.27.5 darwin/arm64",
    ...box,
  };
  const calls: Call[] = [];
  const out = (code: number, output = ""): Promise<ExecResult> => Promise.resolve({ code, output });
  const exec: Exec = async (cmd, args, opts) => {
    calls.push({ cmd, args: [...args], opts });
    opts.onOutput?.(`[${path.basename(cmd)}]\n`);
    // Like the real one, the output goes to the log as it comes.
    const r = await play(cmd, args);
    if (r.output) opts.onOutput?.(r.output);
    return r;
  };
  const play = (cmd: string, args: readonly string[]): Promise<ExecResult> => {
    if (cmd === "/usr/bin/xcode-select") {
      if (args[0] === "-p") return b.developerDir === null ? out(2, "error: no developer tools") : out(0, `${b.developerDir}\n`);
      return out(0);
    }
    if (cmd === "/usr/bin/codesign") {
      if (args[0] === "--display") return out(b.codesignCode, b.codesignDisplay);
      return out(b.codesignCode);
    }
    if (cmd === "/usr/bin/tar") {
      const dir = args[args.indexOf("-C") + 1] ?? "";
      const go = path.join(dir, "go", "bin", "go");
      write(go, "#!/bin/sh\n", 0o755);
      b.goVersions[go] = b.tarGoVersion;
      return out(0);
    }
    // A Go: version or build. The Go the builder unpacked has moved into vaultd's directory by now.
    const unpacked = cmd.endsWith(path.join("vaultd", "go", "bin", "go")) ? b.tarGoVersion : undefined;
    const version = b.goVersions[cmd] ?? unpacked;
    if (args[0] === "version") return version ? out(0, `${version}\n`) : out(1, "unknown");
    if (args[0] === "build") {
      const o = args[args.indexOf("-o") + 1] ?? "";
      if (b.buildCode === 0) write(o, "#!/bin/sh\n", 0o755);
      return out(b.buildCode, b.buildCode === 0 ? "" : "compile error");
    }
    return out(127, "not found");
  };
  return { exec, calls, box: b };
}

/** A developer directory with clang and the SDK (the Command Line Tools layout). */
export function commandLineTools(home: string): string {
  const dev = path.join(home, "CommandLineTools");
  write(path.join(dev, "usr", "bin", "clang"), "#!/bin/sh\n", 0o755);
  fs.mkdirSync(path.join(dev, "SDKs", "MacOSX.sdk"), { recursive: true });
  return dev;
}

/** A Go binary file on a fake PATH directory. */
export function goOnPath(home: string, version: string, box: Toolbox): string {
  const dir = path.join(home, "bin");
  const go = path.join(dir, "go");
  write(go, "#!/bin/sh\n", 0o755);
  box.goVersions[go] = version;
  return dir;
}

/** A fetch that answers `body` for any URL, and the URLs it saw. */
export function fakeFetch(body: Buffer | null, status = 200) {
  const urls: string[] = [];
  const fetch = (url: string): Promise<Response> => {
    urls.push(url);
    if (body === null) return Promise.reject(new Error("offline"));
    return Promise.resolve(new Response(status === 200 ? new Uint8Array(body) : null, { status }));
  };
  return { fetch, urls };
}

/** A fake vaultd child: exits when its stdin ends (as `--parent-watch` does), or when killed. */
export class FakeChild extends EventEmitter implements ChildLike {
  readonly stdin = new PassThrough();
  exitCode: number | null = null;
  signalCode: NodeJS.Signals | null = null;
  readonly signals: NodeJS.Signals[] = [];

  constructor(private readonly honoursEof = true) {
    super();
    this.stdin.on("finish", () => {
      if (this.honoursEof) this.exit(0, null);
    });
    this.stdin.resume();
  }

  kill(signal: NodeJS.Signals = "SIGTERM"): boolean {
    this.signals.push(signal);
    if (signal === "SIGKILL" || this.honoursEof) this.exit(null, signal);
    return true;
  }

  /** Ends the child as if it crashed or exited. */
  exit(code: number | null, signal: NodeJS.Signals | null): void {
    if (this.exitCode !== null || this.signalCode !== null) return;
    this.exitCode = code;
    this.signalCode = signal;
    setImmediate(() => this.emit("exit", code, signal));
  }
}

export const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

/** Waits until `cond` holds, up to `ms`. */
export async function until(cond: () => boolean, ms = 2_000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error("condition not reached");
    await sleep(5);
  }
}
