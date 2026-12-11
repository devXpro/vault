import { describe, expect, it } from "vitest";
import type { VaultdStatus } from "../shared/contracts";
import {
  canPair,
  canUnpair,
  confirmsFingerprint,
  describeError,
  describeLastError,
  describeState,
  describeTime,
  refusedHint,
} from "../shared/describe";

const base: VaultdStatus = {
  state: "unpaired",
  mode: "keychain",
  name: "",
  hub: "",
  fingerprint: "",
  online: false,
  device_fingerprints: [],
  unconfirmed_devices: [],
  expected_devices: [],
  pins_suspect: false,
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

describe("device confirmation", () => {
  it("wants the first four characters of the fingerprint, in any case and spacing", () => {
    expect(confirmsFingerprint("abcd", "ABCD EFGH IJKL MNOP")).toBe(true);
    expect(confirmsFingerprint(" A-B C D ", "ABCD EFGH IJKL MNOP")).toBe(true);
    expect(confirmsFingerprint("ABCE", "ABCD EFGH IJKL MNOP")).toBe(false);
    expect(confirmsFingerprint("", "ABCD EFGH IJKL MNOP")).toBe(false);
    expect(confirmsFingerprint("", "")).toBe(false);
  });

  it("explains suspect pins", () => {
    const s = { ...base, refused_device: "ABCD EFGH IJKL MNOP" };
    expect(refusedHint(s)).not.toMatch(/may not be your phone/);
    expect(refusedHint({ ...s, pins_suspect: true })).toMatch(/may not be your phone/);
  });
});
