# vault Paseo plugin

A thin [Paseo](https://paseo.sh/docs/plugins) plugin for [`vaultd`](../docs/VAULTD.md), the receiver daemon of the
vault module. It holds no secret, never sees a login or a password, and never talks to the hub.

It does two things:

- **`vault_target(browserId)`**, an agent tool given to every Paseo agent when it opens. It returns the target string
  `paseo:<agentId>/<browserId>` that the `vault_login` tool of the hub's vault module expects. The agent id is the
  calling agent's own id as Paseo reports it, never an argument. The tool only composes a string: it does not check
  that the tab exists or belongs to the agent's workspace (the Paseo plugin API has no browser listing); `vaultd`
  validates the pair when it fills, so a wrong target fails safe with `target_gone`.
- **A settings screen** (Settings, Plugins, Vault, the cog) over `vaultd`'s control socket: its status (paired or not,
  receiver name, hub, key fingerprint, online, phone key fingerprints, last problem, recent logins), a Pair form
  (hub, name, code from the vault screen), Unpair, and "Trust this device" for a phone key `vaultd` refused (compare
  its fingerprint with the iPhone app first). A pairing code is passed straight through to `vaultd` and is never
  stored or logged; the field is emptied when you press Pair.

The plugin's daemon side runs in a Paseo subprocess on the machine where `vaultd` runs and connects to
`~/Library/Application Support/vaultd/control.sock`. Set `VAULTD_SOCKET` (an absolute path) in the Paseo daemon's
environment if `vaultd` runs with another `--socket`.

## Install

Plugins are trusted code that runs with the daemon user's access. Turn on **Enable plugins** under
**Settings, Plugins** on the Paseo host first (it is the global switch for every plugin). Then install from a checkout
of this repository:

```sh
paseo plugin install /absolute/path/to/vault/paseo-plugin
paseo plugin ls                      # vault: running
```

or straight from the repository subfolder:

```sh
paseo plugin install github:devXpro/vault:paseo-plugin
```

or paste either source into **Settings, Plugins, Plugin source** and select **Install plugin**. No `npm install` is
needed to run it: Paseo supplies the plugin SDK, React, React Native, TanStack Query and Zod. Requires Paseo 0.20 or
later.

Agents that are already open get `vault_target` before their next prompt (Paseo reopens the session when it is idle);
new agents have it from the start. Update with `paseo plugin update vault`, reload after editing with
`paseo plugin reload vault`, and read the daemon-side log with `paseo plugin logs vault`.

## Develop

```sh
npm ci
npm run check        # typecheck, lint and tests
```

- `index.server.ts`: the tool, the `agent.open.before` hook and the four RPCs. `index.client.tsx`: the settings screen.
- `server/`: the control-socket client (`control.ts`), the RPC handlers (`rpc.ts`), the tool (`tool.ts`), the hook
  (`hook.ts`). `client/`: the screen. `shared/`: the RPC contracts, the target builder, the screen's texts.
- The hook never throws: a throwing `agent.open.before` hook fails the open of every agent. On any problem it returns
  the request unchanged. RPC handlers never throw either; they answer `{ running, error?, status? }`.
- Tests run against a fake `vaultd` on a real Unix socket in a temporary directory. They never touch a Paseo daemon.
