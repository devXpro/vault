// Text for the settings screen: pure functions so they can be tested without a renderer.
import type { VaultdStatus } from "./contracts";

/** The hint under "vaultd is not running". */
export const NOT_RUNNING_HINT =
  "Start the vaultd LaunchAgent: launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/<label>.plist " +
  "(see deploy/launchd/vaultd.plist in the vault repository), or run vaultd run in a terminal.";

const ERRORS: Record<string, string> = {
  invalid: "Check the hub address, the name (lower case letters, digits and dashes) and the code.",
  name_taken: "That name is already used by another receiver. Pick another name or revoke the old one on the vault screen.",
  denied: "The code was not accepted. It works once and for 10 minutes: show a fresh one on the vault screen.",
  rate_limited: "Too many wrong codes. Pairing is paused for a while.",
  unreachable: "The hub could not be reached.",
  already_paired: "vaultd is already paired. Unpair it first.",
  not_paired: "vaultd is not paired.",
  unknown_device: "That device is not the one vaultd refused. Reload the status and compare again.",
  fingerprint_mismatch: "The hub answered with another key than vaultd's. Nothing was paired.",
  store: "vaultd could not read or write its Keychain item. Answer the Keychain prompt, then try again.",
  timeout: "vaultd did not answer in time.",
  bad_answer: "vaultd answered with something this plugin does not understand. Update the plugin or vaultd.",
  unknown_op: "This vaultd is too old for this action.",
  internal: "vaultd failed. See its log.",
};

/** A sentence for a socket or plugin error code. Unknown codes are shown as they are (they are short codes). */
export function describeError(code: string): string {
  return ERRORS[code] ?? `vaultd answered: ${code}`;
}

/** Last-error codes vaultd keeps in its status, in words. */
export function describeLastError(code: string): string {
  if (code === "device_unpinned") return "A phone key was refused. Compare its fingerprint below with the iPhone app.";
  if (code === "poll_superseded") return "Another copy of vaultd polls with this pairing.";
  return describeError(code);
}

/** `Online`, `Offline`, or the state when it is not paired. */
export function describeState(s: VaultdStatus): string {
  switch (s.state) {
    case "paired":
      return s.online ? "Paired, online" : "Paired, offline";
    case "repairing":
      return "Waiting for the re-pair approval on your phone";
    case "revoked":
      return "Revoked by vault. Pair again.";
    case "unpaired":
      return "Not paired";
    default:
      return s.state;
  }
}

/** True when the pairing form should be offered. */
export function canPair(s: VaultdStatus): boolean {
  return s.state === "unpaired" || s.state === "revoked";
}

/** True when "Unpair" makes sense. */
export function canUnpair(s: VaultdStatus): boolean {
  return s.state === "paired" || s.state === "repairing";
}

/** A fill's time as `HH:MM` in the viewer's zone. */
export function describeTime(unixSeconds: number): string {
  const d = new Date(unixSeconds * 1000);
  const p = (n: number): string => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}`;
}
