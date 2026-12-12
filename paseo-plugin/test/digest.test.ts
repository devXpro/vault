import fs from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { sourceDigest } from "../server/digest";
import { checkout, scratch, write } from "./fakes";

let home: string;
let root: string;

beforeEach(() => {
  home = scratch("vd-");
  root = checkout(home).root;
});

afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe("sourceDigest", () => {
  it("is stable and hex", async () => {
    const a = await sourceDigest(root, "1.1.0");
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(await sourceDigest(root, "1.1.0")).toBe(a);
  });

  it("changes with the version, a source, an embedded file, go.sum and vendor/modules.txt", async () => {
    const base = await sourceDigest(root, "1.1.0");
    expect(await sourceDigest(root, "1.1.1")).not.toBe(base);
    for (const [file, text] of [
      ["internal/vaultd/backend/paseo/js/clear.js", "x"],
      ["go.sum", "example.com/x v1.0.0 h1:x\n"],
      ["vendor/modules.txt", "# example.com/x v1.0.1\n"],
      ["cmd/vaultd/main.go", "package main\n\nfunc main() { println() }\n"],
    ] as const) {
      const before = await sourceDigest(root, "1.1.0");
      write(path.join(root, file), text);
      expect(await sourceDigest(root, "1.1.0")).not.toBe(before);
    }
  });

  it("ignores tests, test data, node_modules, dotfiles, and everything outside the roots", async () => {
    const base = await sourceDigest(root, "1.1.0");
    write(path.join(root, "internal", "wire", "wire_test.go"), "package wire\n");
    write(path.join(root, "internal", "origin", "testdata", "vectors.json"), "{}");
    write(path.join(root, "internal", "vaultd", "backend", "paseo", "pagetest", "page.test.mjs"), "x");
    write(path.join(root, "internal", "x", "node_modules", "y.js"), "x");
    write(path.join(root, "internal", ".DS_Store"), "x");
    write(path.join(root, "paseo-plugin", "index.server.ts"), "x");
    write(path.join(root, "README.md"), "x");
    write(path.join(root, "vendor", "example.com", "x", "x.go"), "package x\n");
    expect(await sourceDigest(root, "1.1.0")).toBe(base);
  });

  it("tells a moved file from the same contents elsewhere", async () => {
    write(path.join(root, "internal", "a", "a.go"), "package a\n");
    const one = await sourceDigest(root, "1.1.0");
    fs.renameSync(path.join(root, "internal", "a", "a.go"), path.join(root, "internal", "a", "b.go"));
    expect(await sourceDigest(root, "1.1.0")).not.toBe(one);
  });

  it("does not follow symlinks", async () => {
    const base = await sourceDigest(root, "1.1.0");
    fs.symlinkSync("/etc", path.join(root, "internal", "link"));
    expect(await sourceDigest(root, "1.1.0")).toBe(base);
  });
});
