// The RPC contracts between the settings screen and the daemon side of the plugin, and the status of vaultd as
// the control socket reports it (docs/VAULTD.md, docs/PROTOCOL.md section 9.2). Nothing here is secret: the one
// sensitive input, a pairing code, goes in `vault.pair` and is never stored or logged.
import { defineRpc } from "@getpaseo/plugin";
import { z } from "zod";

/** Name of the agent tool every agent gets. */
export const TARGET_TOOL_NAME = "vault_target";

const fill = z.object({
  req: z.string(),
  outcome: z.string(),
  /** Unix seconds. */
  at: z.number(),
});

/** What the socket's `status` answers, with the lists never null. */
export const vaultdStatus = z.object({
  state: z.string(),
  mode: z.string(),
  name: z.string(),
  hub: z.string(),
  fingerprint: z.string(),
  online: z.boolean(),
  device_fingerprints: z.array(z.string()),
  /** Pinned on first use and not yet confirmed against the iPhone app. */
  unconfirmed_devices: z.array(z.string()),
  /** The phones named at pairing, while none is pinned. */
  expected_devices: z.array(z.string()),
  /** A device was refused while others are pinned: the pinned ones may not be the person's phone. */
  pins_suspect: z.boolean(),
  refused_device: z.string(),
  last_error: z.string(),
  version: z.string(),
  recent: z.array(fill),
});
export type VaultdStatus = z.infer<typeof vaultdStatus>;

/**
 * Every RPC answers with this and never fails: `running` is false when the socket is missing or refuses, `error` is
 * the socket's code (`name_taken`, `denied`, ...) or one of the plugin's (`timeout`, `bad_answer`, `invalid`).
 */
export const controlResult = z.object({
  running: z.boolean(),
  error: z.string().optional(),
  status: vaultdStatus.optional(),
});
export type ControlResult = z.infer<typeof controlResult>;

const none = z.object({});

export const statusRpc = defineRpc({ name: "vault.status", input: none, output: controlResult });

export const pairRpc = defineRpc({
  name: "vault.pair",
  input: z.object({ hub: z.string(), name: z.string(), code: z.string(), device: z.string().optional() }),
  output: controlResult,
});

export const unpairRpc = defineRpc({ name: "vault.unpair", input: none, output: controlResult });

export const trustDeviceRpc = defineRpc({
  name: "vault.trust_device",
  input: z.object({ fingerprint: z.string(), replace: z.boolean().optional() }),
  output: controlResult,
});

export const forgetDeviceRpc = defineRpc({
  name: "vault.forget_device",
  input: z.object({ fingerprint: z.string() }),
  output: controlResult,
});
