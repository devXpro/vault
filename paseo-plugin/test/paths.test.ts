import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parsePaseoConfig, paseoHome, pathsFor, readPaseoConfig } from "../server/paths";
import { paseoConfig, scratch } from "./fakes";

describe("paths", () => {
  it("puts vaultd under Application Support and its logs under Logs", () => {
    const p = pathsFor("/home/alice");
    expect(p.bin).toBe("/home/alice/Library/Application Support/vaultd/bin/vaultd");
    expect(p.digest).toBe("/home/alice/Library/Application Support/vaultd/bin/vaultd.digest");
    expect(p.goRoot).toBe("/home/alice/Library/Application Support/vaultd/go");
    expect(p.buildLog).toBe("/home/alice/Library/Logs/vaultd/build.log");
    expect(p.log).toBe("/home/alice/Library/Logs/vaultd/vaultd.log");
  });
});

describe("Paseo's config", () => {
  const cfg = (o: unknown) => JSON.stringify(o);

  it("names the plugin's directory only for a directory install with an absolute path", () => {
    const dir = "/opt/checkout/vault/paseo-plugin";
    expect(parsePaseoConfig(cfg({ plugins: { vault: { source: "directory", path: dir } } })).pluginDir).toBe(dir);
    expect(parsePaseoConfig(cfg({ plugins: { vault: { source: "npm", path: dir } } })).pluginDir).toBe("");
    expect(parsePaseoConfig(cfg({ plugins: { vault: { source: "directory", path: "rel" } } })).pluginDir).toBe("");
    expect(parsePaseoConfig(cfg({ plugins: { other: { source: "directory", path: dir } } })).pluginDir).toBe("");
    expect(parsePaseoConfig("not json").pluginDir).toBe("");
    expect(parsePaseoConfig(cfg({ plugins: [] })).pluginDir).toBe("");
  });

  it("finds Paseo's home as Paseo does: PASEO_HOME, else ~/.paseo, with ~ expanded, resolved", () => {
    expect(paseoHome("/home/alice", {})).toBe("/home/alice/.paseo");
    expect(paseoHome("/home/alice", { PASEO_HOME: "/data/paseo" })).toBe("/data/paseo");
    expect(paseoHome("/home/alice", { PASEO_HOME: "/data/paseo/" })).toBe("/data/paseo");
    expect(paseoHome("/home/alice", { PASEO_HOME: "~/elsewhere" })).toBe("/home/alice/elsewhere");
    expect(paseoHome("/home/alice", { PASEO_HOME: "~" })).toBe("/home/alice");
    expect(paseoHome("/home/alice", { PASEO_HOME: "relative/paseo" })).toBe(path.resolve("relative/paseo"));
    expect(paseoHome("/home/alice", { PASEO_HOME: "" })).toBe(path.resolve(""));
  });

  it("reads the file under PASEO_HOME or ~/.paseo", async () => {
    const home = scratch("vc-");
    try {
      paseoConfig(home, { plugins: { vault: { source: "directory", path: "/x/vault/paseo-plugin" } } });
      expect((await readPaseoConfig(home, {})).pluginDir).toBe("/x/vault/paseo-plugin");
      const other = path.join(home, "elsewhere");
      fs.mkdirSync(other);
      fs.writeFileSync(
        path.join(other, "config.json"),
        JSON.stringify({ plugins: { vault: { source: "directory", path: "/y/vault/paseo-plugin" } } }),
      );
      expect(await readPaseoConfig(home, { PASEO_HOME: other })).toEqual({ pluginDir: "/y/vault/paseo-plugin" });
      expect(await readPaseoConfig(path.join(home, "nobody"), {})).toEqual({ pluginDir: "" });
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
