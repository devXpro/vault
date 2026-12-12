// The RPC contracts between the settings screen and the daemon side of the plugin, and the status of vaultd as
// the control socket reports it (docs/VAULTD.md, docs/PROTOCOL.md section 9.2). Nothing here is secret: a pairing
// code and its QR are a public key's fingerprint.
import { defineRpc } from "@getpaseo/plugin";
import { z } from "zod";

/** Name of the agent tool every agent gets. */
export const TARGET_TOOL_NAME = "vault_target";

const fill = z.object({
  req: z.string(),
  outcome: z.string(),
  /** Unix seconds. */
  at: z.number(),
  /** The bound alias, or the site's host. */
  alias: z.string(),
});

/** A pairing in progress (state `pairing`). */
export const pairing = z.object({
  /** The Mac key's fingerprint, grouped in fours. */
  code: z.string(),
  /** A base64 PNG of the QR that encodes the code. */
  qr_png: z.string(),
  /** Unix seconds. */
  expires_at: z.number(),
  /** `scan`: nobody entered the code yet; `confirm`: the phone's Face ID confirmation is out. */
  phase: z.string(),
});
export type Pairing = z.infer<typeof pairing>;

/** What the socket's `status` answers (S35-SPEC C4), with the lists never null and absent strings "". */
export const vaultdStatus = z.object({
  state: z.string(),
  mode: z.string(),
  version: z.string(),
  hub: z.string(),
  name: z.string(),
  fingerprint: z.string(),
  /** The fingerprint of the phone whose key this Mac pinned at pairing; "" when vaultd does not say. */
  device_fingerprint: z.string(),
  online: z.boolean(),
  pairing: pairing.nullable(),
  last_error: z.string(),
  recent: z.array(fill),
});
export type VaultdStatus = z.infer<typeof vaultdStatus>;

/**
 * Every socket RPC answers with this and never fails: `running` is false when the socket is missing or refuses,
 * `error` is the socket's code (`already_paired`, `unreachable`, ...) or one of the plugin's (`timeout`,
 * `bad_answer`, `invalid`, `internal`).
 */
export const controlResult = z.object({
  running: z.boolean(),
  error: z.string().optional(),
  status: vaultdStatus.optional(),
});
export type ControlResult = z.infer<typeof controlResult>;

/** The plugin's own work before vaultd can run: building it from the checkout (S35-SPEC D). */
export const PREPARE_STATES = ["checking", "building", "needs_clt", "downloading_go", "failed", "ready"] as const;
export type PrepareState = (typeof PREPARE_STATES)[number];

export const prepare = z.object({
  state: z.enum(PREPARE_STATES),
  /** A short English sentence (for logs and as a fallback). */
  detail: z.string(),
  /** A code for the screen's translated sentence when `failed`: see shared/view.ts. */
  reason: z.string().optional(),
});
export type Prepare = z.infer<typeof prepare>;

/**
 * Who runs vaultd: `own` (the plugin's child), `external` (another vaultd answers the socket, e.g. a LaunchAgent),
 * `starting` (the child is starting), `waiting` (the child stopped; it starts again after a pause), `none`.
 */
export const CHILD_STATES = ["own", "external", "starting", "waiting", "none"] as const;
export type ChildState = (typeof CHILD_STATES)[number];

/** `vault.status`: vaultd's status plus the plugin's own state and the paths the Details show. */
export const pluginStatus = controlResult.extend({
  prepare,
  child: z.enum(CHILD_STATES),
  /** vaultd's log (the child's output). */
  log: z.string(),
  /** The builder's log. */
  build_log: z.string(),
  /** The plugin's version. */
  plugin_version: z.string(),
});
export type PluginStatus = z.infer<typeof pluginStatus>;

const none = z.object({});

export const statusRpc = defineRpc({ name: "vault.status", input: none, output: pluginStatus });

export const pairRpc = defineRpc({ name: "vault.pair", input: z.object({ hub: z.string() }), output: controlResult });

export const pairCancelRpc = defineRpc({ name: "vault.pair_cancel", input: none, output: controlResult });

export const unpairRpc = defineRpc({ name: "vault.unpair", input: none, output: controlResult });

/** Opens Apple's installer of the Command Line Tools (`xcode-select --install`). */
export const installCltRpc = defineRpc({ name: "vault.install_clt", input: none, output: controlResult });

/** Runs the builder again (a no-op when vaultd is built from the current sources). */
export const rebuildRpc = defineRpc({ name: "vault.rebuild", input: none, output: controlResult });
