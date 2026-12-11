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
