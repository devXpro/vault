// Ties the builder and the child together: at plugin start (and on `vault.rebuild`) build vaultd when needed, then
// run it; after a new build, restart our child on the new binary. `vault.install_clt` opens Apple's installer and
// then looks for the tools every 15 seconds for an hour, so the build goes on by itself once they are in.
import { spawn as spawnChild } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ChildState, ControlResult, Prepare } from "../shared/contracts";
import { PLUGIN_VERSION } from "../shared/version";
import { Builder, type BuilderDeps } from "./builder";
import { answers } from "./control";
import { execFile, type Exec } from "./exec";
import { paseoHome, pathsFor, readPaseoConfig, type Paths } from "./paths";
import { Supervisor, type ChildLike, type SupervisorDeps } from "./supervisor";

const MAX_LOG = 10 * 1024 * 1024;
const CLT_POLL_MS = 15_000;
const CLT_POLL_FOR_MS = 60 * 60_000;

export interface RuntimeDeps {
  home: string;
  env: NodeJS.ProcessEnv;
  arch: string;
  exec: Exec;
  fetch: BuilderDeps["fetch"];
  /** Starts a program with a stdin pipe and its output in the log file descriptor. */
  spawn: (cmd: string, args: readonly string[], logFd: number, env: NodeJS.ProcessEnv) => ChildLike;
  log: (line: string) => void;
  /** Overrides for tests. */
  supervisor?: Partial<SupervisorDeps>;
  goDist?: BuilderDeps["goDist"];
  cltPollMs?: number;
}

export interface RuntimeApi {
  readonly prepare: Prepare;
  readonly paths: Paths;
  readonly socket: string;
  childState(r: ControlResult): ChildState;
  rebuild(): void;
  installClt(): Promise<boolean>;
}

/** The real dependencies of a plugin process. */
export function realDeps(): RuntimeDeps {
  return {
    home: os.homedir(),
    env: process.env,
    arch: process.arch,
    exec: execFile,
    fetch: (url, init) => fetch(url, { redirect: "follow", signal: init.signal }),
    spawn: (cmd, args, logFd, env) => {
      const child = spawnChild(cmd, [...args], { stdio: ["pipe", logFd, logFd], env });
      // vaultd closing its end is not the plugin's problem.
      child.stdin?.on("error", () => undefined);
      return child;
    },
    log: (line) => {
      console.error(line);
    },
  };
}

export class Runtime implements RuntimeApi {
  readonly paths: Paths;
  private readonly builder: Builder;
  private readonly supervisor: Supervisor;
  /** vaultd's control socket. */
  readonly socket: string;
  private stopped = false;
  private cltTimer: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly deps: RuntimeDeps) {
    this.paths = pathsFor(deps.home);
    const own = deps.env.VAULTD_SOCKET;
    this.socket = own && path.isAbsolute(own) ? own : path.join(this.paths.support, "control.sock");
    this.builder = new Builder({
      home: deps.home,
      arch: deps.arch,
      pathEnv: deps.env.PATH ?? "",
      version: PLUGIN_VERSION,
      checkoutRoot: async () => {
        const { pluginDir } = await readPaseoConfig(deps.home, deps.env);
        return pluginDir ? path.dirname(pluginDir) : "";
      },
      exec: deps.exec,
      fetch: deps.fetch,
      log: deps.log,
      ...(deps.goDist ? { goDist: deps.goDist } : {}),
    });
    this.supervisor = new Supervisor({
      probe: () => answers(this.socket),
      spawn: () => this.spawnVaultd(),
      log: deps.log,
      ...deps.supervisor,
    });
  }

  get prepare(): Prepare {
    return this.builder.prepare;
  }

  childState(r: ControlResult): ChildState {
    const s = this.supervisor.state;
    if (s === "starting") return r.status ? "own" : "starting";
    return s;
  }

  start(): void {
    void this.prepareAndRun();
  }

  rebuild(): void {
    if (this.stopped) return;
    void this.prepareAndRun();
  }

  async installClt(): Promise<boolean> {
    if (this.stopped) return false;
    // Opens Apple's dialog; it answers at once (1 when the tools are there already).
    const r = await this.deps.exec("/usr/bin/xcode-select", ["--install"], {
      timeoutMs: 30_000,
      env: { HOME: this.deps.home, PATH: "/usr/bin:/bin:/usr/sbin:/sbin" },
    });
    this.watchClt();
    return r.code !== -1;
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.cltTimer) clearInterval(this.cltTimer);
    this.cltTimer = null;
    await this.supervisor.stop();
  }

  /** Builds when needed, then runs (or restarts) the child. Resolves when the build is over. */
  async prepareAndRun(): Promise<void> {
    const r = await this.builder.ensure();
    if (this.stopped || r.prepare.state !== "ready") return;
    if (r.built && this.supervisor.hasChild) await this.supervisor.restart();
    else this.supervisor.start();
  }

  private watchClt(): void {
    if (this.cltTimer) return;
    const until = Date.now() + CLT_POLL_FOR_MS;
    this.cltTimer = setInterval(() => {
      if (this.stopped || Date.now() > until || this.builder.prepare.state !== "needs_clt") {
        if (this.cltTimer) clearInterval(this.cltTimer);
        this.cltTimer = null;
        return;
      }
      void this.prepareAndRun();
    }, this.deps.cltPollMs ?? CLT_POLL_MS);
  }

  private async spawnVaultd(): Promise<ChildLike> {
    const bin = this.builder.binary;
    await fs.promises.access(bin, fs.constants.X_OK);
    // vaultd finds Paseo's owner socket from Paseo's home itself; the child's environment carries nothing of Paseo's.
    const args = ["run", "--backend", "paseo", "--paseo-home", paseoHome(this.deps.home, this.deps.env), "--parent-watch"];
    if (this.socket !== path.join(this.paths.support, "control.sock")) args.push("--socket", this.socket);
    fs.mkdirSync(this.paths.logs, { recursive: true, mode: 0o700 });
    try {
      if (fs.statSync(this.paths.log).size > MAX_LOG) fs.renameSync(this.paths.log, `${this.paths.log}.1`);
    } catch {
      // No log yet.
    }
    const fd = fs.openSync(this.paths.log, "a", 0o600);
    try {
      return this.deps.spawn(bin, args, fd, this.childEnv());
    } finally {
      fs.closeSync(fd);
    }
  }

  /**
   * vaultd's environment: the user's basics only, nothing of Paseo's (its password, tokens). TMPDIR, TMP, TEMP and
   * XDG_RUNTIME_DIR name the directory of Paseo's owner socket, so vaultd gets them as Paseo has them.
   */
  private childEnv(): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = { HOME: this.deps.home, PATH: "/usr/bin:/bin:/usr/sbin:/sbin" };
    for (const k of ["USER", "LOGNAME", "TMPDIR", "TMP", "TEMP", "XDG_RUNTIME_DIR", "LANG"] as const) {
      const v = this.deps.env[k];
      if (v) env[k] = v;
    }
    return env;
  }
}
