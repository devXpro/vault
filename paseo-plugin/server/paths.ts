// Where things live on the Mac, and what the plugin reads out of Paseo's config: its own directory and Paseo's
// address. Pure functions over their inputs so the tests can hand them a scratch home.
import fs from "node:fs/promises";
import path from "node:path";

/** The plugin's id in paseo-plugin.json and in Paseo's config. */
export const PLUGIN_ID = "vault";

export interface Paths {
  /** ~/Library/Application Support/vaultd */
  support: string;
  /** The built vaultd. */
  bin: string;
  /** The source digest vaultd was built from. */
  digest: string;
  /** A Go the plugin downloaded (the archive's `go/` directory). */
  goRoot: string;
  /** ~/Library/Logs/vaultd */
  logs: string;
  /** The builder's log. */
  buildLog: string;
  /** vaultd's log (the child's stdout and stderr). */
  log: string;
}

export function pathsFor(home: string): Paths {
  const support = path.join(home, "Library", "Application Support", "vaultd");
  const logs = path.join(home, "Library", "Logs", "vaultd");
  return {
    support,
    bin: path.join(support, "bin", "vaultd"),
    digest: path.join(support, "bin", "vaultd.digest"),
    goRoot: path.join(support, "go"),
    logs,
    buildLog: path.join(logs, "build.log"),
    log: path.join(logs, "vaultd.log"),
  };
}

/** Paseo's default address (its `127.0.0.1:6767`). */
export const DEFAULT_PASEO = "http://127.0.0.1:6767";

export interface PaseoConfig {
  /** The plugin's directory, from `plugins.vault.path` of a directory install; "" when unknown. */
  pluginDir: string;
  /** Paseo's address for vaultd's `--paseo`: always a loopback http URL. */
  paseo: string;
}

/** Paseo's home directory: `$PASEO_HOME` when it is an absolute path, else `<home>/.paseo`. */
export function paseoHome(home: string, env: NodeJS.ProcessEnv): string {
  return env.PASEO_HOME && path.isAbsolute(env.PASEO_HOME) ? env.PASEO_HOME : path.join(home, ".paseo");
}

/**
 * Reads Paseo's config (`$PASEO_HOME/config.json`, default `~/.paseo/config.json`). A plugin cannot find its own
 * directory otherwise: Paseo compiles it to a bundle without `import.meta` or `__dirname`, and its working directory
 * is Paseo's. Paseo writes the directory down as `plugins.<id>.path`, in a file of the same user. Only that field and
 * `daemon.listen` are read; nothing of the file is logged.
 */
export async function readPaseoConfig(home: string, env: NodeJS.ProcessEnv): Promise<PaseoConfig> {
  let text = "";
  try {
    text = await fs.readFile(path.join(paseoHome(home, env), "config.json"), "utf8");
  } catch {
    // No config: Paseo's defaults.
  }
  return parsePaseoConfig(text, env);
}

/** The pure part of readPaseoConfig. */
export function parsePaseoConfig(text: string, env: NodeJS.ProcessEnv): PaseoConfig {
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    // Unreadable: defaults.
  }
  const obj = (v: unknown): Record<string, unknown> =>
    typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  const root = obj(parsed);
  const entry = obj(obj(root.plugins)[PLUGIN_ID]);
  const pluginDir =
    entry.source === "directory" && typeof entry.path === "string" && path.isAbsolute(entry.path) ? entry.path : "";
  // Paseo's own order: PASEO_LISTEN, then daemon.listen, then the default.
  const listen = env.PASEO_LISTEN ?? obj(root.daemon).listen;
  return { pluginDir, paseo: paseoURL(typeof listen === "string" ? listen : "") };
}

const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1"]);

/**
 * Turns Paseo's listen address into vaultd's `--paseo`. vaultd talks to Paseo over loopback TCP only, so a Unix
 * socket, a non-loopback host or junk gives the default.
 */
export function paseoURL(listen: string): string {
  const first = listen.split(",")[0]?.trim() ?? "";
  const m = /^(?:\[([^\]]+)\]|([^:/\s]+)):(\d{1,5})$/.exec(first);
  if (!m) return DEFAULT_PASEO;
  const host = m[1] ?? m[2] ?? "";
  const port = Number(m[3]);
  if (!LOOPBACK.has(host) || port < 1 || port > 65535) return DEFAULT_PASEO;
  return host === "::1" ? `http://[::1]:${port}` : `http://${host}:${port}`;
}
