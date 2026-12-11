// The target string vaultd expects for a Paseo tab (docs/PROTOCOL.md section 10). Pure and shared by the daemon
// side tool and its tests. The pattern is the same one vaultd's Paseo backend applies, so a value this module
// accepts is a value vaultd accepts.

/** Characters Paseo ids use; the same class vaultd accepts for the agent id and the browser id. */
export const ID_PATTERN = /^[A-Za-z0-9._:-]{1,96}$/;

export type TargetResult = { ok: true; target: string } | { ok: false; reason: "bad_agent_id" | "bad_browser_id" };

/** Builds `paseo:<agentId>/<browserId>`. Never throws. */
export function buildTarget(agentId: unknown, browserId: unknown): TargetResult {
  if (typeof agentId !== "string" || !ID_PATTERN.test(agentId)) return { ok: false, reason: "bad_agent_id" };
  if (typeof browserId !== "string" || !ID_PATTERN.test(browserId)) return { ok: false, reason: "bad_browser_id" };
  return { ok: true, target: `paseo:${agentId}/${browserId}` };
}

/** Code point ranges vaultd refuses in a label (wire.LabelSyntax): controls, bidirectional marks, U+FFFD. */
const LABEL_RANGES: readonly (readonly [number, number])[] = [
  [0x00, 0x1f],
  [0x7f, 0x9f],
  [0x200e, 0x200f],
  [0x2028, 0x202e],
  [0x2066, 0x2069],
  [0xfffd, 0xfffd],
];

const dropped = (c: string): boolean => {
  const n = c.codePointAt(0) ?? 0;
  return c === '"' || c === "<" || c === ">" || LABEL_RANGES.some(([lo, hi]) => n >= lo && n <= hi);
};

/** A name of the agent vaultd accepts as a target's label: at most 48 characters, "" for none. Never throws. */
export function targetLabel(s: unknown): string {
  if (typeof s !== "string") return "";
  const clean = Array.from(s, (c) => (dropped(c) ? " " : c)).join("").replace(/\s+/g, " ").trim();
  return Array.from(clean).slice(0, 48).join("").trim();
}
