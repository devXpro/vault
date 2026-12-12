// The child (PLAN section 10, D2): runs vaultd as the plugin's child with a stdin pipe (`run --parent-watch`: vaultd
// exits when the pipe closes, so it never outlives the plugin), restarts it with a growing pause when it exits, and
// stops it when the plugin unloads. When another vaultd already answers on the control socket (a LaunchAgent, a
// terminal), the plugin uses that one and starts nothing; it looks again now and then and takes over when it is gone.
import type { Writable } from "node:stream";
import type { ChildState } from "../shared/contracts";

/** The part of a ChildProcess the supervisor uses. */
export interface ChildLike {
  readonly stdin: Writable | null;
  readonly exitCode: number | null;
  readonly signalCode: NodeJS.Signals | null;
  kill(signal?: NodeJS.Signals): boolean;
  once(event: "exit", listener: (code: number | null, signal: NodeJS.Signals | null) => void): unknown;
}

export interface SupervisorDeps {
  /** True when a vaultd answers on the control socket. */
  probe: () => Promise<boolean>;
  /** Starts vaultd; rejects when it cannot (no binary). */
  spawn: () => Promise<ChildLike>;
  log?: (line: string) => void;
  now?: () => number;
  /** Pauses before restarts, in ms; the last one repeats. */
  delays?: readonly number[];
  /** How often to look at another vaultd, in ms. */
  watchMs?: number;
  /** A child that ran this long starts over at the first pause. */
  stableMs?: number;
  /** How long to wait for an exit after closing stdin, then after SIGTERM. */
  stopWaitMs?: number;
}

const DELAYS = [1_000, 2_000, 5_000, 10_000, 30_000, 60_000];

export class Supervisor {
  private child: ChildLike | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopping = false;
  private restarting = false;
  private ticking = false;
  private failures = 0;
  private startedAt = 0;
  private current: Exclude<ChildState, "own"> = "none";

  constructor(private readonly deps: SupervisorDeps) {}

  /** `starting` while our child is alive (the caller makes it `own` once it answers), else what we wait for. */
  get state(): Exclude<ChildState, "own"> {
    return this.current;
  }

  /** True while our own child process is alive. */
  get hasChild(): boolean {
    return this.child !== null;
  }

  /** Starts watching (idempotent). */
  start(): void {
    this.stopping = false;
    if (this.child || this.timer || this.ticking) return;
    this.schedule(0);
  }

  /** Stops our child (closes its stdin, then SIGTERM, then SIGKILL) and watches no more. */
  async stop(): Promise<void> {
    this.stopping = true;
    this.clear();
    const c = this.child;
    if (c) await this.terminate(c);
    this.child = null;
    this.current = "none";
  }

  /** Restarts our child at once (a new binary is in place); without a child, looks now. */
  async restart(): Promise<void> {
    if (this.stopping) return;
    const c = this.child;
    if (!c) {
      this.clear();
      this.schedule(0);
      return;
    }
    this.restarting = true;
    await this.terminate(c);
  }

  private clear(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private schedule(ms: number): void {
    this.clear();
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.tick();
    }, ms);
  }

  private now(): number {
    return (this.deps.now ?? Date.now)();
  }

  private say(line: string): void {
    try {
      this.deps.log?.(`vault: ${line}`);
    } catch {
      // Logging never stops the supervisor.
    }
  }

  /** Read after an await: stop() may have run, or a child may have started, meanwhile. */
  private halted(): boolean {
    return this.stopping || this.child !== null;
  }

  private async tick(): Promise<void> {
    if (this.stopping || this.child || this.ticking) return;
    this.ticking = true;
    try {
      let other = false;
      try {
        other = await this.deps.probe();
      } catch {
        other = false;
      }
      if (this.halted()) return;
      if (other) {
        if (this.current !== "external") this.say("another vaultd answers on the socket; using it");
        this.current = "external";
        this.failures = 0;
        this.schedule(this.deps.watchMs ?? 10_000);
        return;
      }
      let c: ChildLike;
      try {
        c = await this.deps.spawn();
      } catch (e) {
        this.say(`vaultd could not start: ${e instanceof Error ? e.message : "error"}`);
        this.waitAndRetry();
        return;
      }
      if (this.halted()) {
        await this.terminate(c);
        return;
      }
      this.child = c;
      this.current = "starting";
      this.startedAt = this.now();
      this.say("vaultd started");
      c.once("exit", (code, signal) => {
        this.exited(c, code, signal);
      });
    } finally {
      this.ticking = false;
    }
  }

  private exited(c: ChildLike, code: number | null, signal: NodeJS.Signals | null): void {
    if (this.child !== c) return;
    this.child = null;
    this.say(`vaultd exited (${signal ?? String(code)})`);
    if (this.stopping) {
      this.current = "none";
      return;
    }
    if (this.restarting) {
      this.restarting = false;
      this.failures = 0;
      this.current = "none";
      this.schedule(0);
      return;
    }
    if (this.now() - this.startedAt >= (this.deps.stableMs ?? 60_000)) this.failures = 0;
    this.waitAndRetry();
  }

  private waitAndRetry(): void {
    const delays = this.deps.delays ?? DELAYS;
    const ms = delays[Math.min(this.failures, delays.length - 1)] ?? 60_000;
    this.failures++;
    this.current = "waiting";
    this.schedule(ms);
  }

  private async terminate(c: ChildLike): Promise<void> {
    const wait = this.deps.stopWaitMs ?? 5_000;
    try {
      c.stdin?.end();
    } catch {
      // Already closed.
    }
    if (await exitWithin(c, wait)) return;
    c.kill("SIGTERM");
    if (await exitWithin(c, wait)) return;
    c.kill("SIGKILL");
    await exitWithin(c, 1_000);
  }
}

function exitWithin(c: ChildLike, ms: number): Promise<boolean> {
  if (c.exitCode !== null || c.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      resolve(false);
    }, ms);
    c.once("exit", () => {
      clearTimeout(timer);
      resolve(true);
    });
  });
}
