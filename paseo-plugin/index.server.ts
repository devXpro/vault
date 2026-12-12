import type { PluginServerContext } from "@getpaseo/plugin/server";
import {
  installCltRpc,
  pairCancelRpc,
  pairRpc,
  rebuildRpc,
  statusRpc,
  unpairRpc,
} from "./shared/contracts";
import { attachTool } from "./server/hook";
import { createHandlers } from "./server/rpc";
import { Runtime, realDeps, type RuntimeDeps } from "./server/runtime";
import { vaultTarget } from "./server/tool";

/**
 * The daemon side of the vault plugin: builds vaultd from this checkout and runs it as a child, gives every agent the
 * `vault_target` tool, and serves the RPCs behind the settings screen. Holds no secret; talks only to vaultd's control
 * socket on this machine.
 */
export function contributeWith(server: PluginServerContext, deps: RuntimeDeps) {
  const runtime = new Runtime(deps);
  const handlers = createHandlers(runtime);
  server.handle(statusRpc, handlers.status);
  server.handle(pairRpc, handlers.pair);
  server.handle(pairCancelRpc, handlers.pairCancel);
  server.handle(unpairRpc, handlers.unpair);
  server.handle(installCltRpc, handlers.installClt);
  server.handle(rebuildRpc, handlers.rebuild);
  const removeHook = server.addHook("agent.open.before", attachTool(vaultTarget));
  runtime.start();
  return async () => {
    removeHook();
    await runtime.stop();
  };
}

export default function contribute(server: PluginServerContext) {
  return contributeWith(server, realDeps());
}
