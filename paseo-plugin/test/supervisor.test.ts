import { afterEach, describe, expect, it } from "vitest";
import { Supervisor, type SupervisorDeps } from "../server/supervisor";
import { FakeChild, sleep, until } from "./fakes";

let current: Supervisor | null = null;

afterEach(async () => {
  await current?.stop();
  current = null;
});

function setup(over: Partial<SupervisorDeps> & { other?: () => boolean; honoursEof?: boolean } = {}) {
  const children: FakeChild[] = [];
  let clock = 0;
  const s = new Supervisor({
    probe: () => Promise.resolve(over.other?.() ?? false),
    spawn: () => {
      const c = new FakeChild(over.honoursEof ?? true);
      children.push(c);
      return Promise.resolve(c);
    },
    delays: [10, 20, 40],
    watchMs: 10,
    stableMs: 1_000,
    stopWaitMs: 30,
    now: () => clock,
    ...over,
  });
  current = s;
  return {
    s,
    children,
    advance: (ms: number) => {
      clock += ms;
    },
  };
}

describe("the supervisor", () => {
  it("starts vaultd when nothing answers on the socket", async () => {
    const { s, children } = setup();
    s.start();
    await until(() => children.length === 1);
    expect(s.state).toBe("starting");
    expect(s.hasChild).toBe(true);
  });

  it("uses another vaultd and starts none while it answers, then takes over", async () => {
    let other = true;
    const { s, children } = setup({ other: () => other });
    s.start();
    await until(() => s.state === "external");
    await sleep(40);
    expect(children).toHaveLength(0);
    other = false;
    await until(() => children.length === 1);
  });

  it("restarts a child that exits, with growing pauses, and resets after a stable run", async () => {
    const { s, children, advance } = setup();
    s.start();
    await until(() => children.length === 1);
    children[0]?.exit(1, null);
    await until(() => s.state === "waiting");
    await until(() => children.length === 2);
    children[1]?.exit(1, null);
    const t0 = Date.now();
    await until(() => children.length === 3);
    expect(Date.now() - t0).toBeGreaterThanOrEqual(15);
    advance(5_000); // the third one ran long enough
    children[2]?.exit(1, null);
    const t1 = Date.now();
    await until(() => children.length === 4);
    expect(Date.now() - t1).toBeLessThan(200);
  });

  it("retries later when vaultd cannot start", async () => {
    let fail = true;
    const children: FakeChild[] = [];
    const { s } = setup({
      spawn: () => {
        if (fail) return Promise.reject(new Error("no binary"));
        const c = new FakeChild();
        children.push(c);
        return Promise.resolve(c);
      },
    });
    s.start();
    await until(() => s.state === "waiting");
    fail = false;
    await until(() => children.length === 1);
  });

  it("stops the child by closing its stdin", async () => {
    const { s, children } = setup();
    s.start();
    await until(() => children.length === 1);
    await s.stop();
    expect(children[0]?.exitCode).toBe(0);
    expect(children[0]?.signals).toEqual([]);
    expect(s.state).toBe("none");
    await sleep(40);
    expect(children).toHaveLength(1);
  });

  it("sends SIGTERM, then SIGKILL, to a child that ignores the closed pipe", async () => {
    const { s, children } = setup({ honoursEof: false });
    s.start();
    await until(() => children.length === 1);
    await s.stop();
    expect(children[0]?.signals).toEqual(["SIGTERM", "SIGKILL"]);
  });

  it("restarts at once on a new binary", async () => {
    const { s, children } = setup({ delays: [5_000] });
    s.start();
    await until(() => children.length === 1);
    await s.restart();
    await until(() => children.length === 2);
    expect(children[0]?.exitCode).toBe(0);
  });

  it("start is idempotent", async () => {
    const { s, children } = setup();
    s.start();
    s.start();
    await until(() => children.length === 1);
    s.start();
    await sleep(30);
    expect(children).toHaveLength(1);
  });
});
