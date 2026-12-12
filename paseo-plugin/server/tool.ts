// The `vault_target` agent tool, attached to every Paseo agent when it opens. It composes the target from the calling
// agent's id and the tab id the agent passes, and tells vaultd (control socket op `target`) that this agent made it,
// with the agent's title for the confirmation on the phone. vaultd fills only targets made this way in the last 30
// minutes (docs/THREATS.md 4.14): another assistant of the person cannot aim a login at this agent's tab. The tool
// holds no secret and never talks to the hub.
import { z } from "zod";
import { defineAgentTool, type AgentToolDefinition, type PluginHookAgent } from "@getpaseo/plugin/server";
import { TARGET_TOOL_NAME, type ControlResult } from "../shared/contracts";
import { buildTarget, ID_PATTERN, targetLabel } from "../shared/target";
import { callControl, socketPath } from "./control";

const REASONS = {
  bad_agent_id: "This agent's id is not one vaultd accepts, so no target can be made for it.",
  bad_browser_id: "browserId must be the id of one of your browser tabs, as returned by browser_new_tab or browser_list_tabs.",
  not_running: "vaultd is not running on this machine, so no login can be filled. Ask the owner to start it.",
  refused: "vaultd did not accept this target. Check that the browserId is one of your tabs.",
} as const;

/** Tells vaultd that the target was made by the agent named label. */
export type Bind = (target: string, label: string) => Promise<ControlResult>;

const bindOverSocket: Bind = (target, label) => callControl(socketPath(), { op: "target", target, label });

/** Builds the tool with a binder (tests pass a fake). */
export function makeVaultTarget(bind: Bind = bindOverSocket): AgentToolDefinition {
  return defineAgentTool({
    name: TARGET_TOOL_NAME,
    title: "Vault target",
    description:
      "Returns the target string that identifies one of YOUR browser tabs for the vault_login tool of the vault " +
      "service, and lets vaultd fill a login there for the next 30 minutes. Open the login page in a browser tab " +
      "first (browser_new_tab), then call this with that tab's browserId and pass the returned string as the target " +
      "of vault_login. It contains no secret. vaultd fills the login in a tab of its own; when the login is done (or " +
      "the site asks for a one-time code) it closes your login tab and hands you its own tab instead: vault_wait " +
      "names it, and browser_list_tabs shows it. Continue there. " +
      "Never ask the person to type a password into the chat, and never read, print or copy the value of a password " +
      "field.",
    input: z.object({
      browserId: z.string().describe("The id of your browser tab, from browser_new_tab or browser_list_tabs"),
    }),
    async execute({ browserId }, { agent }) {
      // The text of an error never repeats the input.
      if (!ID_PATTERN.test(browserId)) return { isError: true, text: REASONS.bad_browser_id };
      const r = buildTarget(agent.id, browserId);
      if (!r.ok) return { isError: true, text: REASONS[r.reason] };
      let res: ControlResult;
      try {
        res = await bind(r.target, labelOf(agent));
      } catch {
        res = { running: true, error: "internal" };
      }
      if (!res.running) return { isError: true, text: REASONS.not_running };
      if (res.error) return { isError: true, text: REASONS.refused };
      return {
        text: `${r.target}\nUse it as the target of vault_login for this tab.`,
        structuredContent: { target: r.target },
      };
    },
  });
}

/** The agent's title for the phone, or its provider when it has none. */
function labelOf(agent: Pick<PluginHookAgent, "title" | "provider">): string {
  return targetLabel(agent.title) || targetLabel(agent.provider);
}

export const vaultTarget: AgentToolDefinition = makeVaultTarget();
