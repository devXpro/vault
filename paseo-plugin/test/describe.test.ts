import { describe, expect, it } from "vitest";
import type { VaultdStatus } from "../shared/contracts";
import { canPair, canUnpair, describeError, describeLastError, describeState, describeTime } from "../shared/describe";

const base: VaultdStatus = {
  state: "unpaired",
  mode: "keychain",
  name: "",
  hub: "",
  fingerprint: "",
  online: false,
  device_fingerprints: [],
  refused_device: "",
  last_error: "",
  version: "t",
  recent: [],
};

describe("describe", () => {
  it("offers pairing when unpaired or revoked, and unpairing when paired", () => {
    expect([canPair(base), canUnpair(base)]).toEqual([true, false]);
    expect([canPair({ ...base, state: "revoked" }), canUnpair({ ...base, state: "revoked" })]).toEqual([true, false]);
    expect([canPair({ ...base, state: "paired" }), canUnpair({ ...base, state: "paired" })]).toEqual([false, true]);
    expect([canPair({ ...base, state: "repairing" }), canUnpair({ ...base, state: "repairing" })]).toEqual([
      false,
      true,
    ]);
  });

  it("words the states", () => {
    expect(describeState({ ...base, state: "paired", online: true })).toBe("Paired, online");
    expect(describeState({ ...base, state: "paired" })).toBe("Paired, offline");
    expect(describeState({ ...base, state: "odd" })).toBe("odd");
  });

  it("words the errors, with a fallback", () => {
    expect(describeError("name_taken")).toMatch(/already used/);
    expect(describeError("weird")).toBe("vaultd answered: weird");
    expect(describeLastError("device_unpinned")).toMatch(/iPhone/);
  });

  it("formats a time", () => {
    expect(describeTime(0)).toMatch(/^\d\d:\d\d$/);
  });
});
