// The agent.open.before hook. A throwing hook fails the open of the agent (docs: a throw, an invalid result or a
// timeout fails the open), so this one cannot throw: on any problem the request goes on unchanged.
import type { AgentToolDefinition } from "@getpaseo/plugin/server";

/** The shape of the request this hook reads: only `tools`. Anything else is passed through untouched. */
interface OpenRequest {
  readonly tools: readonly AgentToolDefinition[];
}

/** Builds the hook function for `tool`. Generic over the request type so it returns the request it was given. */
export function attachTool<Request extends OpenRequest>(
  tool: AgentToolDefinition,
  warn: (message: string) => void = (m) => {
    console.error(m);
  },
): (args: { request: Request }) => Promise<Request> {
  // Hooks must be async (docs/plugins/hooks), though nothing here waits.
  // eslint-disable-next-line @typescript-eslint/require-await
  return async ({ request }) => {
    try {
      // A request whose tools are missing or not a list makes these lines throw, and the catch below lets it pass.
      const tools = request.tools;
      if (tools.some((t) => t.name === tool.name)) return request;
      return { ...request, tools: [...tools, tool] };
    } catch (e) {
      try {
        warn(`vault: could not attach ${tool.name}: ${e instanceof Error ? e.name : "error"}`);
      } catch {
        // Nothing more to do: the request goes on unchanged.
      }
      return request;
    }
  };
}
