import type { PluginClientContext } from "@getpaseo/plugin/client";
import { VaultSettings } from "./client/settings";

/** The client side of the vault plugin: one settings screen for vaultd (build state, pairing with a QR, status). */
export default function contribute(client: PluginClientContext) {
  client.addSettingsScreen({
    id: "vaultd",
    title: "Vault",
    icon: "KeyRound",
    Component: VaultSettings,
  });
  return () => {};
}
