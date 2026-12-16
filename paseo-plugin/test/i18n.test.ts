import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { en } from "../client/i18n/en";
import { ru } from "../client/i18n/ru";
import { uk } from "../client/i18n/uk";
import { PREPARE_STATES } from "../shared/contracts";
import { ERRORS, FAILS, OUTCOMES, PROBLEMS } from "../shared/view";
import { PLUGIN_VERSION } from "../shared/version";

type Tree = { readonly [k: string]: string | Tree };

function flat(t: Tree, prefix = ""): Map<string, string> {
  const out = new Map<string, string>();
  for (const [k, v] of Object.entries(t)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (typeof v === "string") out.set(key, v);
    else for (const e of flat(v, key)) out.set(...e);
  }
  return out;
}

const placeholders = (s: string): string =>
  [...new Set([...s.matchAll(/{{-?\s*([^},\s]+)[^}]*}}/g)].map((m) => m[1]))].sort().join(",");

describe("translations", () => {
  const english = flat(en);

  it.each([
    ["ru", ru],
    ["uk", uk],
  ] as const)("%s has every key of en and the same placeholders (the SDK refuses otherwise)", (_, lang) => {
    const t = flat(lang);
    expect([...t.keys()].sort()).toEqual([...english.keys()].sort());
    for (const [k, v] of t) expect(placeholders(v), k).toBe(placeholders(english.get(k) ?? ""));
  });

  it("has a sentence for every problem, error, failure, outcome and builder state", () => {
    for (const p of PROBLEMS) expect(english.has(`problem.${p}`), p).toBe(true);
    for (const e of ERRORS) expect(english.has(`error.${e}`), e).toBe(true);
    for (const f of FAILS) expect(english.has(`fail.${f}`), f).toBe(true);
    for (const o of OUTCOMES) expect(english.has(`outcome.${o}`), o).toBe(true);
    for (const s of PREPARE_STATES) if (s !== "ready") expect(english.has(`prepare.${s}`), s).toBe(true);
  });

  it("words the three v1.1.1 outcomes", () => {
    expect(english.get("outcome.not_accepted")).toBe("not taken by the form");
    expect(english.get("outcome.login_rejected")).toBe("login refused");
    expect(english.get("outcome.login_sent")).toBe("login sent, no password asked");
  });

  it("says Connect and Disconnect, as the phone does, and quotes the phone's path", () => {
    const all = [...english.values(), ...flat(ru).values(), ...flat(uk).values()].join("\n");
    expect(all).not.toMatch(/\b(un)?pair(ed|ing)?\b|Pair|привяз|отвяз|прив'яз|відв'яз/i);
    expect(english.get("pairing.scan")).toBe("On your iPhone, open Vault → Connect a computer and point the camera at this code.");
    expect(flat(ru).get("pairing.scan")).toBe("На iPhone откройте Сейф → Подключить компьютер и наведите камеру на этот код.");
    expect(flat(ru).get("paired.unpair")).toBe("Отключить");
  });

  it("keeps English free of Cyrillic", () => {
    for (const [k, v] of english) expect(/[\u0400-\u04FF]/.test(v), k).toBe(false);
  });
});

describe("version", () => {
  it("package.json and the plugin agree", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, "..", "package.json"), "utf8")) as {
      version: string;
    };
    expect(pkg.version).toBe(PLUGIN_VERSION);
  });
});
