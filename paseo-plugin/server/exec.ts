// Runs a program without a shell, with a timeout, and hands its output to a callback (the build log).
import { spawn } from "node:child_process";

export interface ExecOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs: number;
  /** Every chunk of stdout and stderr, as it comes. */
  onOutput?: (chunk: string) => void;
}

export interface ExecResult {
  /** The exit code; -1 when the program could not start, was killed or timed out. */
  code: number;
  /** stdout and stderr together, the last 64 KB. */
  output: string;
}

export type Exec = (cmd: string, args: readonly string[], opts: ExecOptions) => Promise<ExecResult>;

const KEEP = 64 * 1024;

export const execFile: Exec = (cmd, args, opts) =>
  new Promise((resolve) => {
    let output = "";
    let settled = false;
    const done = (r: ExecResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(r);
    };
    const child = spawn(cmd, [...args], { cwd: opts.cwd, env: opts.env, stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      done({ code: -1, output: `${output}\n(timed out)` });
    }, opts.timeoutMs);
    const take = (b: Buffer): void => {
      const s = b.toString("utf8");
      output = (output + s).slice(-KEEP);
      try {
        opts.onOutput?.(s);
      } catch {
        // A log that cannot be written does not stop the program.
      }
    };
    child.stdout.on("data", take);
    child.stderr.on("data", take);
    child.on("error", (e: NodeJS.ErrnoException) => {
      done({ code: -1, output: e.code ?? "spawn failed" });
    });
    child.on("close", (code) => {
      done({ code: code ?? -1, output });
    });
  });
