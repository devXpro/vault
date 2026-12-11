import type { PluginServerContext } from "@getpaseo/plugin/server";
import { forgetDeviceRpc, pairRpc, statusRpc, trustDeviceRpc, unpairRpc } from "./shared/contracts";
import { attachTool } from "./server/hook";
import { createHandlers } from "./server/rpc";
import { vaultTarget } from "./server/tool";

/**
 * The daemon side of the vault plugin: the `vault_target` tool for every agent, and the RPCs behind the pairing
 * screen. Holds no secret; talks only to vaultd's control socket on this machine.
 */
export default function contribute(server: PluginServerContext) {
  const handlers = createHandlers();
  server.handle(statusRpc, handlers.status);
  server.handle(pairRpc, handlers.pair);
  server.handle(unpairRpc, handlers.unpair);
  server.handle(trustDeviceRpc, handlers.trustDevice);
  server.handle(forgetDeviceRpc, handlers.forgetDevice);
  const removeHook = server.addHook("agent.open.before", attachTool(vaultTarget));
  return () => {
    removeHook();
  };
}
