// The digest of the sources vaultd is built from: when it and the built binary match, the builder skips the build.
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

/** The files and directories the digest covers, relative to the checkout root. */
export const DIGEST_ROOTS = ["go.mod", "go.sum", "vendor/modules.txt", "cmd", "internal"] as const;

/** Directories that hold only tests or their tooling. */
const SKIP_DIRS = new Set(["testdata", "node_modules", "pagetest"]);

/** Tests and dotfiles do not go into vaultd. */
function skipFile(name: string): boolean {
  return name.endsWith("_test.go") || name.startsWith(".");
}

async function walk(root: string, rel: string, out: string[]): Promise<void> {
  const full = path.join(root, rel);
  const st = await fs.lstat(full);
  if (st.isSymbolicLink()) return;
  if (st.isFile()) {
    if (!skipFile(path.basename(rel))) out.push(rel);
    return;
  }
  if (!st.isDirectory()) return;
  for (const e of await fs.readdir(full)) {
    if (SKIP_DIRS.has(e) || e.startsWith(".")) continue;
    await walk(root, path.join(rel, e), out);
  }
}

/**
 * SHA-256 over the plugin's version and, for each file in path order, its path and its contents (each length-prefixed
 * so no two different trees hash alike). A missing root counts as empty. Throws on an unreadable file.
 */
export async function sourceDigest(root: string, version: string): Promise<string> {
  const files: string[] = [];
  for (const r of DIGEST_ROOTS) {
    try {
      await walk(root, r, files);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
    }
  }
  files.sort();
  const h = createHash("sha256");
  const put = (b: Buffer): void => {
    const n = Buffer.alloc(8);
    n.writeBigUInt64BE(BigInt(b.length));
    h.update(n);
    h.update(b);
  };
  put(Buffer.from(`vaultd-src/v1 ${version}`));
  for (const f of files) {
    put(Buffer.from(f.split(path.sep).join("/")));
    put(await fs.readFile(path.join(root, f)));
  }
  return h.digest("hex");
}
