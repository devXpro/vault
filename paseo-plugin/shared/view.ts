// What the settings screen shows, as pure data: one card per state (PLAN section 10, "The plugin screen"). The
// screen turns it into text with the translations in client/i18n; tests check it without a renderer.
import type { Pairing, PluginStatus, PrepareState } from "./contracts";

/** The last-error codes vaultd reports (S35-SPEC C4) that have their own sentence. */
export const PROBLEMS = [
  "store",
  "keychain_denied",
  "device_changed",
  "revoked",
  "unreachable",
  "paseo_unavailable",
  "paseo_auth",
  "pair_expired",
  "pair_denied",
  "pair_invalid",
  "poll_superseded",
  "rate_limited",
] as const;
export type Problem = (typeof PROBLEMS)[number];

/** Error codes of an RPC answer (the socket's and the plugin's) that have their own sentence. */
export const ERRORS = [
  "invalid",
  "already_paired",
  "unreachable",
  "rate_limited",
  "store",
  "not_paired",
  "timeout",
  "bad_answer",
  "unknown_op",
  "internal",
  "clt_install",
] as const;
export type ErrorCode = (typeof ERRORS)[number];

/** Builder failures (server/builder.ts FailReason) that have their own sentence. */
export const FAILS = ["no_checkout", "unsupported_arch", "go_download", "go_checksum", "build", "sign", "io"] as const;

/** Login outcomes (wire.Outcome*) that have their own word. */
export const OUTCOMES = [
  "done",
  "needs_code",
  "login_sent",
  "rejected",
  "login_rejected",
  "not_accepted",
  "wrong_site",
  "no_login_form",
  "target_gone",
  "backend_unavailable",
  "timeout",
  "envelope_invalid",
] as const;

/** Problems whose fix is pairing again: the card offers that one button. */
const FIX_BY_PAIRING = new Set<string>(["device_changed"]);

export interface LastLogin {
  alias: string;
  at: number;
  outcome: string;
}

export type View =
  | { kind: "prepare"; state: Exclude<PrepareState, "ready">; reason: string; detail: string; buildLog: string }
  | { kind: "starting"; waiting: boolean; log: string }
  | { kind: "error"; code: string }
  | { kind: "unpaired"; hub: string; problem: string }
  | { kind: "pairing"; pairing: Pairing }
  | {
      kind: "paired";
      online: boolean;
      repairing: boolean;
      host: string;
      name: string;
      last: LastLogin | null;
      problem: string;
      /** The problem's fix is to pair again (the card's one button). */
      pairAgain: boolean;
      fingerprint: string;
      deviceFingerprint: string;
      version: string;
      pluginVersion: string;
      log: string;
    };

/** The host of the hub's address, or the address when it is not a URL. */
export function hostOf(hub: string): string {
  try {
    return new URL(hub).host || hub;
  } catch {
    return hub;
  }
}

/** The screen's state for a `vault.status` answer. */
export function viewOf(r: PluginStatus): View {
  const s = r.status;
  if (r.running && s) {
    switch (s.state) {
      case "unpaired":
        return { kind: "unpaired", hub: s.hub, problem: s.last_error };
      case "revoked":
        return { kind: "unpaired", hub: s.hub, problem: s.last_error || "revoked" };
      case "pairing":
        return s.pairing ? { kind: "pairing", pairing: s.pairing } : { kind: "unpaired", hub: s.hub, problem: "" };
      case "paired":
      case "repairing": {
        const recent = [...s.recent].sort((a, b) => b.at - a.at)[0];
        return {
          kind: "paired",
          online: s.online,
          repairing: s.state === "repairing",
          host: hostOf(s.hub),
          name: s.name,
          last: recent ? { alias: recent.alias || recent.req, at: recent.at, outcome: recent.outcome } : null,
          problem: s.last_error,
          pairAgain: FIX_BY_PAIRING.has(s.last_error),
          fingerprint: s.fingerprint,
          deviceFingerprint: s.device_fingerprint,
          version: s.version,
          pluginVersion: r.plugin_version,
          log: r.log,
        };
      }
      default:
        return { kind: "error", code: s.state };
    }
  }
  if (r.running) return { kind: "error", code: r.error ?? "bad_answer" };
  if (r.prepare.state !== "ready") {
    return {
      kind: "prepare",
      state: r.prepare.state,
      reason: r.prepare.reason ?? "",
      detail: r.prepare.detail,
      buildLog: r.build_log,
    };
  }
  return { kind: "starting", waiting: r.child === "waiting", log: r.log };
}

/** Seconds left until `expiresAt` (unix seconds), never below 0. */
export function secondsLeft(expiresAt: number, nowMs: number): number {
  return Math.max(0, Math.floor(expiresAt - nowMs / 1000));
}

/** `m:ss`. */
export function clock(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

/** A time as `HH:MM` in the viewer's zone. */
export function timeOf(unixSeconds: number): string {
  const d = new Date(unixSeconds * 1000);
  const p = (n: number): string => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** The translation key of a code from `list`, or `other`. */
export function keyOf<T extends string>(list: readonly T[], code: string): T | "other" {
  return (list as readonly string[]).includes(code) ? (code as T) : "other";
}

/** A pairing code as people read it: four groups of four, whatever spacing it came with. */
export function groupCode(code: string): string {
  return (code.replace(/\s+/g, "").match(/.{1,4}/g) ?? []).join(" ");
}
