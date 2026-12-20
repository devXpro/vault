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

export interface PaseoConfig {
  /** The plugin's directory, from `plugins.vault.path` of a directory install; "" when unknown. */
  pluginDir: string;
}

/**
 * Paseo's home directory, as Paseo resolves it (its daemon names its owner socket by this path): `$PASEO_HOME`, else
 * `~/.paseo`, with `~` or a leading `~/` meaning `<home>`, resolved to an absolute path (a relative one against the
 * working directory the plugin shares with Paseo's daemon).
 */
export function paseoHome(home: string, env: NodeJS.ProcessEnv): string {
  const raw = env.PASEO_HOME ?? "~/.paseo";
  return path.resolve(raw === "~" ? home : raw.replace(/^~\//u, `${home}/`));
}

/**
 * Reads Paseo's config (`$PASEO_HOME/config.json`, default `~/.paseo/config.json`). A plugin cannot find its own
 * directory otherwise: Paseo compiles it to a bundle without `import.meta` or `__dirname`, and its working directory
 * is Paseo's. Paseo writes the directory down as `plugins.<id>.path`, in a file of the same user. Only that field is
 * read; nothing of the file is logged.
 */
export async function readPaseoConfig(home: string, env: NodeJS.ProcessEnv): Promise<PaseoConfig> {
  let text = "";
  try {
    text = await fs.readFile(path.join(paseoHome(home, env), "config.json"), "utf8");
  } catch {
    // No config: Paseo's defaults.
  }
  return parsePaseoConfig(text);
}

/** The pure part of readPaseoConfig. */
export function parsePaseoConfig(text: string): PaseoConfig {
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
  return { pluginDir };
}
