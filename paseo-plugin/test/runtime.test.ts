import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PluginServerContext } from "@getpaseo/plugin/server";
import { contributeWith } from "../index.server";
import { createHandlers } from "../server/rpc";
import { Runtime, type RuntimeDeps } from "../server/runtime";
import { checkout, commandLineTools, fakeExec, fakeFetch, FakeChild, goOnPath, paseoConfig, scratch, until, write } from "./fakes";

let home: string;
let sockDir: string;
let server: net.Server | null = null;
let runtime: Runtime | null = null;

beforeEach(() => {
  home = scratch("vr-");
  sockDir = scratch("vs-");
});

afterEach(async () => {
  await runtime?.stop();
  runtime = null;
  await new Promise<void>((resolve) => {
    if (server) server.close(() => { resolve(); });
    else resolve();
  });
  server = null;
  fs.rmSync(home, { recursive: true, force: true });
  fs.rmSync(sockDir, { recursive: true, force: true });
});

interface Spawned {
  cmd: string;
  args: string[];
  env: NodeJS.ProcessEnv;
  child: FakeChild;
}

function deps(over: Partial<RuntimeDeps> = {}, withTools = true) {
  const { pluginDir } = checkout(home);
  const f = fakeExec({ developerDir: withTools ? commandLineTools(home) : null });
  const pathEnv = goOnPath(home, "go version go1.27.5 darwin/arm64", f.box);
  const spawned: Spawned[] = [];
  const d: RuntimeDeps = {
    home,
    env: {
      PATH: pathEnv,
      USER: "alice",
      PASEO_PASSWORD: "PASEO-SECRET-MARKER",
      VAULTD_SOCKET: path.join(sockDir, "c.sock"),
    },
    arch: "arm64",
    exec: f.exec,
    fetch: fakeFetch(null).fetch,
    spawn: (cmd, args, logFd, env) => {
      expect(typeof logFd).toBe("number");
      const child = new FakeChild();
      spawned.push({ cmd, args: [...args], env, child });
      return child;
    },
    log: () => undefined,
    supervisor: { delays: [10], watchMs: 10, stopWaitMs: 30 },
    cltPollMs: 10,
    ...over,
  };
  return { d, f, spawned, pluginDir };
}

/** A fake vaultd answering every status line on the socket. */
function fakeVaultd(sock: string): Promise<void> {
  server = net.createServer((c) => {
    c.on("data", () => {
      c.write(`${JSON.stringify({ state: "unpaired", hub: "https://hub.example.com" })}\n`);
    });
  });
  return new Promise((resolve) => server?.listen(sock, () => { resolve(); }));
}

describe("the runtime", () => {
  it("builds vaultd, then runs it as a child with the parent watch and Paseo's home", async () => {
    const { d, spawned } = deps();
    paseoConfig(home, {
      plugins: { vault: { source: "directory", path: path.join(home, "src", "vault", "paseo-plugin") } },
    });
    runtime = new Runtime(d);
    await runtime.prepareAndRun();
    await until(() => spawned.length === 1);
    const s = spawned[0];
    expect(s?.cmd).toBe(path.join(home, "Library", "Application Support", "vaultd", "bin", "vaultd"));
    expect(s?.args).toEqual([
      "run",
      "--backend",
      "paseo",
      "--paseo-home",
      path.join(home, ".paseo"),
      "--parent-watch",
      "--socket",
      path.join(sockDir, "c.sock"),
    ]);
    expect(s?.env).toEqual({ HOME: home, PATH: "/usr/bin:/bin:/usr/sbin:/sbin", USER: "alice" });
    expect(JSON.stringify(s?.env)).not.toContain("MARKER");
    expect(fs.statSync(path.join(home, "Library", "Logs", "vaultd", "vaultd.log")).mode & 0o777).toBe(0o600);
    expect(runtime.childState({ running: false })).toBe("starting");
  });

  it("passes Paseo's home as --paseo-home, resolved from PASEO_HOME as Paseo does", async () => {
    for (const [paseoHomeEnv, want] of [
      [path.join(home, "elsewhere"), path.join(home, "elsewhere")],
      ["~/tilde", path.join(home, "tilde")],
    ] as const) {
      const { d, spawned, pluginDir } = deps();
      const cfg = { plugins: { vault: { source: "directory", path: pluginDir } } };
      // The config lives where Paseo's home is, so the plugin finds its checkout through the same helper.
      write(path.join(want, "config.json"), JSON.stringify(cfg));
      d.env.PASEO_HOME = paseoHomeEnv;
      const r = new Runtime(d);
      try {
        await r.prepareAndRun();
        await until(() => spawned.length === 1);
        const args = spawned[0]?.args ?? [];
        expect(args[args.indexOf("--paseo-home") + 1]).toBe(want);
        // The child's environment stays minimal: no Paseo variable reaches it.
        expect(Object.keys(spawned[0]?.env ?? {}).sort()).toEqual(["HOME", "PATH", "USER"]);
      } finally {
        await r.stop();
      }
    }
  });

  it("hands vaultd TMPDIR, TMP, TEMP and XDG_RUNTIME_DIR, which name the directory of Paseo's owner socket", async () => {
    const { d, spawned, pluginDir } = deps();
    paseoConfig(home, { plugins: { vault: { source: "directory", path: pluginDir } } });
    d.env.TMPDIR = "/var/folders/ab/cd/T/";
    d.env.TMP = "/tmp/a";
    d.env.TEMP = "/tmp/b";
    d.env.XDG_RUNTIME_DIR = "/run/user/501";
    runtime = new Runtime(d);
    await runtime.prepareAndRun();
    await until(() => spawned.length === 1);
    expect(spawned[0]?.env).toEqual({
      HOME: home,
      PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
      USER: "alice",
      TMPDIR: "/var/folders/ab/cd/T/",
      TMP: "/tmp/a",
      TEMP: "/tmp/b",
      XDG_RUNTIME_DIR: "/run/user/501",
    });
  });

  it("uses a vaultd that already answers on the socket and starts none", async () => {
    const { d, spawned } = deps();
    await fakeVaultd(path.join(sockDir, "c.sock"));
    runtime = new Runtime(d);
    await runtime.prepareAndRun();
    await until(() => runtime?.childState({ running: true }) === "external");
    const h = createHandlers(runtime);
    const st = await h.status();
    expect(st).toMatchObject({ running: true, child: "external", prepare: { state: "ready" } });
    expect(st.status?.hub).toBe("https://hub.example.com");
    expect(spawned).toHaveLength(0);
  });

  it("restarts its child after a rebuild put a new binary in place", async () => {
    const { d, spawned } = deps();
    runtime = new Runtime(d);
    await runtime.prepareAndRun();
    await until(() => spawned.length === 1);
    fs.writeFileSync(path.join(home, "src", "vault", "internal", "wire", "wire.go"), "package wire\n// v2\n");
    await runtime.prepareAndRun();
    await until(() => spawned.length === 2);
    expect(spawned[0]?.child.exitCode).toBe(0);
  });

  it("does not restart its child when nothing changed", async () => {
    const { d, spawned } = deps();
    runtime = new Runtime(d);
    await runtime.prepareAndRun();
    await until(() => spawned.length === 1);
    await runtime.prepareAndRun();
    await new Promise((r) => setTimeout(r, 30));
    expect(spawned).toHaveLength(1);
  });

  it("opens Apple's installer and builds by itself once the tools are there", async () => {
    const { d, f, spawned } = deps({}, false);
    runtime = new Runtime(d);
    await runtime.prepareAndRun();
    expect(runtime.prepare.state).toBe("needs_clt");
    expect(await runtime.installClt()).toBe(true);
    expect(f.calls.some((c) => c.cmd === "/usr/bin/xcode-select" && c.args[0] === "--install")).toBe(true);
    f.box.developerDir = commandLineTools(home);
    await until(() => spawned.length === 1);
    expect(runtime.prepare.state).toBe("ready");
  });

  it("stops its child when the plugin unloads", async () => {
    const { d, spawned } = deps();
    runtime = new Runtime(d);
    await runtime.prepareAndRun();
    await until(() => spawned.length === 1);
    await runtime.stop();
    expect(spawned[0]?.child.exitCode).toBe(0);
  });
});

describe("the server entry", () => {
  function fakeServer() {
    const handled: string[] = [];
    const hooks: Record<string, unknown> = {};
    const removed = vi.fn();
    const server = {
      handle: (contract: { name: string }) => {
        handled.push(contract.name);
      },
      addHook: (name: string, fn: unknown) => {
        hooks[name] = fn;
        return removed;
      },
    } as unknown as PluginServerContext;
    return { server, handled, hooks, removed };
  }

  it("registers the six RPCs and the open hook, starts the runtime, and cleans up", async () => {
    const { d, spawned } = deps();
    const { server, handled, hooks, removed } = fakeServer();
    const cleanup = contributeWith(server, d);
    expect(handled.sort()).toEqual([
      "vault.install_clt",
      "vault.pair",
      "vault.pair_cancel",
      "vault.rebuild",
      "vault.status",
      "vault.unpair",
    ]);
    expect(Object.keys(hooks)).toEqual(["agent.open.before"]);
    await until(() => spawned.length === 1);
    await cleanup();
    expect(removed).toHaveBeenCalledOnce();
    expect(spawned[0]?.child.exitCode).toBe(0);
  });

  it("attaches the tool through the registered hook", async () => {
    const { d } = deps();
    const { server, hooks } = fakeServer();
    const cleanup = contributeWith(server, d);
    const hook = hooks["agent.open.before"] as (a: { request: { tools: { name: string }[] } }) => Promise<{
      tools: { name: string }[];
    }>;
    const out = await hook({ request: { tools: [] } });
    expect(out.tools.map((t) => t.name)).toEqual(["vault_target"]);
    await cleanup();
  });
});
