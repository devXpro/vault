// The `vault_target` agent tool, attached to every Paseo agent when it opens. It is pure: it composes a string from
// the calling agent's id and the tab id the agent passes. It holds no secret and never talks to vaultd or the hub.
import { z } from "zod";
import { defineAgentTool, type AgentToolDefinition } from "@getpaseo/plugin/server";
import { TARGET_TOOL_NAME } from "../shared/contracts";
import { buildTarget, ID_PATTERN } from "../shared/target";

const REASONS = {
  bad_agent_id: "This agent's id is not one vaultd accepts, so no target can be made for it.",
  bad_browser_id: "browserId must be the id of one of your browser tabs, as returned by browser_new_tab or browser_list_tabs.",
} as const;

export const vaultTarget: AgentToolDefinition = defineAgentTool({
  name: TARGET_TOOL_NAME,
  title: "Vault target",
  description:
    "Returns the target string that identifies one of YOUR browser tabs for the vault_login tool of the vault " +
    "service. Open the login page in a browser tab first (browser_new_tab), then call this with that tab's browserId " +
    "and pass the returned string as the target of vault_login. It contains no secret. " +
    "Never ask the person to type a password into the chat, and never read, print or copy the value of a password field.",
  input: z.object({
    browserId: z.string().describe("The id of your browser tab, from browser_new_tab or browser_list_tabs"),
  }),
  execute({ browserId }, { agent }) {
    // The text of an error never repeats the input.
    if (!ID_PATTERN.test(browserId)) return { isError: true, text: REASONS.bad_browser_id };
    const r = buildTarget(agent.id, browserId);
    if (!r.ok) return { isError: true, text: REASONS[r.reason] };
    return {
      text: `${r.target}\nUse it as the target of vault_login for this tab.`,
      structuredContent: { target: r.target },
    };
  },
});
