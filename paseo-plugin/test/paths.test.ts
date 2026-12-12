import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { DEFAULT_PASEO, parsePaseoConfig, paseoHome, paseoURL, pathsFor, readPaseoConfig } from "../server/paths";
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
    expect(parsePaseoConfig(cfg({ plugins: { vault: { source: "directory", path: dir } } }), {}).pluginDir).toBe(dir);
    expect(parsePaseoConfig(cfg({ plugins: { vault: { source: "npm", path: dir } } }), {}).pluginDir).toBe("");
    expect(parsePaseoConfig(cfg({ plugins: { vault: { source: "directory", path: "rel" } } }), {}).pluginDir).toBe("");
    expect(parsePaseoConfig(cfg({ plugins: { other: { source: "directory", path: dir } } }), {}).pluginDir).toBe("");
    expect(parsePaseoConfig("not json", {}).pluginDir).toBe("");
    expect(parsePaseoConfig(cfg({ plugins: [] }), {}).pluginDir).toBe("");
  });

  it("takes Paseo's address from PASEO_LISTEN, then daemon.listen, then the default", () => {
    const c = cfg({ daemon: { listen: "127.0.0.1:7000" } });
    expect(parsePaseoConfig(c, {}).paseo).toBe("http://127.0.0.1:7000");
    expect(parsePaseoConfig(c, { PASEO_LISTEN: "localhost:7001" }).paseo).toBe("http://localhost:7001");
    expect(parsePaseoConfig("", {}).paseo).toBe(DEFAULT_PASEO);
  });

  it("gives vaultd only a loopback TCP address", () => {
    expect(paseoURL("127.0.0.1:6767,0.0.0.0:7000")).toBe("http://127.0.0.1:6767");
    expect(paseoURL("[::1]:6767")).toBe("http://[::1]:6767");
    expect(paseoURL("0.0.0.0:6767")).toBe(DEFAULT_PASEO);
    expect(paseoURL("192.168.1.10:6767")).toBe(DEFAULT_PASEO);
    expect(paseoURL("/tmp/paseo.sock")).toBe(DEFAULT_PASEO);
    expect(paseoURL("unix:///tmp/paseo.sock")).toBe(DEFAULT_PASEO);
    expect(paseoURL("127.0.0.1:99999")).toBe(DEFAULT_PASEO);
    expect(paseoURL("")).toBe(DEFAULT_PASEO);
  });

  it("finds Paseo's home: an absolute PASEO_HOME, else ~/.paseo", () => {
    expect(paseoHome("/home/alice", {})).toBe("/home/alice/.paseo");
    expect(paseoHome("/home/alice", { PASEO_HOME: "/data/paseo" })).toBe("/data/paseo");
    expect(paseoHome("/home/alice", { PASEO_HOME: "relative/paseo" })).toBe("/home/alice/.paseo");
    expect(paseoHome("/home/alice", { PASEO_HOME: "" })).toBe("/home/alice/.paseo");
  });

  it("reads the file under PASEO_HOME or ~/.paseo", async () => {
    const home = scratch("vc-");
    try {
      paseoConfig(home, { plugins: { vault: { source: "directory", path: "/x/vault/paseo-plugin" } } });
      expect((await readPaseoConfig(home, {})).pluginDir).toBe("/x/vault/paseo-plugin");
      const other = path.join(home, "elsewhere");
      fs.mkdirSync(other);
      fs.writeFileSync(path.join(other, "config.json"), JSON.stringify({ daemon: { listen: "127.0.0.1:7100" } }));
      expect(await readPaseoConfig(home, { PASEO_HOME: other })).toEqual({ pluginDir: "", paseo: "http://127.0.0.1:7100" });
      expect(await readPaseoConfig(path.join(home, "nobody"), {})).toEqual({ pluginDir: "", paseo: DEFAULT_PASEO });
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
